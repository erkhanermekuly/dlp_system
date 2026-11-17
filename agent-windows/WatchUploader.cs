using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;

/// <summary>
/// Routes a spool unit to the right place: special-control orders go to .../recordings and .../watch-activity,
/// server logon sessions to .../session-frames and .../session-activity. It also decides whether a unit's entries
/// may be sent yet (a session's login must be acknowledged first) and what to do when the server says a unit is over.
/// </summary>
sealed class SpoolRouter(WatchState orders, SessionState sessions)
{
    public bool Deliverable(RecordingRef unit) => !unit.IsSession || sessions.Deliverable(unit.Id);

    public void Over(RecordingRef unit, DateTimeOffset now)
    {
        if (unit.IsSession)
            sessions.Reject(unit.Id, now);
        else
            orders.Reject(unit.Id, now);
    }

    public IReadOnlySet<string> FoldersInForce() =>
        orders
            .Orders.Select(o => RecordingRef.OfOrder(o.order_id).Folder)
            .Concat(sessions.OpenFolders())
            .ToHashSet();

    public string FramePath(RecordingRef unit) => unit.IsSession ? "api/v1/agents/session-frames" : "api/v1/agents/recordings";

    public string ActivityPath(RecordingRef unit) => unit.IsSession ? "api/v1/agents/session-activity" : "api/v1/agents/watch-activity";

    public string IdField(RecordingRef unit) => unit.IsSession ? "session_id" : "order_id";
}

/// <summary>
/// Sends what the capture helpers put into the spool, oldest first, each unit to the endpoint its kind names. It
/// runs beside the event delivery of the agent with its own connection and retry pause, so a slow or failing
/// upload never holds events back.
/// </summary>
sealed class WatchUploader(HttpClient client, WatchSpool spool, SpoolRouter router, Func<string?> agentToken, DurableQueue queue, ILogger log)
{
    const int PassLimit = 100;
    const int IdleMilliseconds = 3000;
    const int ReportMilliseconds = 600000;

    public async Task Run(CancellationToken stop)
    {
        int backoff = 5,
            dropped = 0;
        long retryAt = 0,
            reportAt = 0;
        while (!stop.IsCancellationRequested)
        {
            bool more = false;
            try
            {
                var now = DateTimeOffset.UtcNow;
                // The limits hold whether or not the server can be reached.
                dropped += spool.Enforce(now);
                spool.Tidy(router.FoldersInForce(), now);
                if (dropped > 0 && Environment.TickCount64 >= reportAt)
                {
                    log.LogWarning("Recording spool limit: {Count} unsent entries dropped", dropped);
                    queue.Add(
                        "agent.capability_error",
                        new
                        {
                            channel = "watch",
                            reason = "spool_limit",
                            dropped,
                        }
                    );
                    dropped = 0;
                    reportAt = Environment.TickCount64 + ReportMilliseconds;
                }
                if (Environment.TickCount64 >= retryAt && agentToken() is { } token)
                {
                    more = await SendPending(token, stop);
                    backoff = 5;
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                // Like the agent's own sync cycle: a failed pass (network, a server error, local I/O) is retried
                // with a growing pause and never ends the loop. Details that could hold content are not logged.
                log.LogWarning("Recording upload failed ({Type}); retry in {Seconds}s", ex.GetType().Name, backoff);
                retryAt = Environment.TickCount64 + backoff * 1000L;
                backoff = Math.Min(backoff * 2, 300);
            }
            try
            {
                await Task.Delay(more ? 100 : IdleMilliseconds, stop);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    /// <summary>
    /// One pass over the spool. Returns true when more is waiting than one pass takes. Throws when the server
    /// cannot be reached or answers with an error that may pass; the entry then stays for the next attempt.
    /// </summary>
    public async Task<bool> SendPending(string token, CancellationToken stop)
    {
        var entries = spool.Pending();
        var over = new HashSet<string>();
        int considered = 0;
        foreach (var entry in entries)
        {
            if (over.Contains(entry.Ref.Folder))
                continue;
            // A session's frames wait in the spool until the server has acknowledged its login.
            if (!router.Deliverable(entry.Ref))
                continue;
            if (considered++ >= PassLimit)
                break;
            HttpRequestMessage request;
            try
            {
                request = entry.Shadow
                    ? ShadowRequest(entry.Ref, spool.ReadShadow(entry.Path))
                    : entry.Frame
                        ? FrameRequest(router, entry.Ref, spool.ReadFrame(entry.Path))
                        : ActivityRequest(router, entry.Ref, spool.ReadActivity(entry.Path));
            }
            catch (Exception ex) when (ex is CryptographicException or JsonException or InvalidDataException)
            {
                // Damaged or written on another computer: it can never be sent.
                log.LogWarning("Unreadable recording entry dropped ({Type})", ex.GetType().Name);
                File.Delete(entry.Path);
                continue;
            }
            using (request)
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await client.SendAsync(request, stop);
                int status = (int)response.StatusCode;
                if (response.IsSuccessStatusCode)
                    File.Delete(entry.Path);
                else if (status == 409)
                {
                    // The unit is over for this computer or user: recording stops and what was collected is deleted.
                    log.LogInformation("Screen recording unit is over; its unsent entries are deleted");
                    over.Add(entry.Ref.Folder);
                    router.Over(entry.Ref, DateTimeOffset.UtcNow);
                    spool.Purge(entry.Ref);
                }
                else if (status is 400 or 413 or 422)
                {
                    // The server will never take this entry as it is; keeping it would block everything behind it.
                    log.LogWarning("Server refused a recording entry ({Status}); dropped", status);
                    File.Delete(entry.Path);
                }
                else
                    throw new HttpRequestException($"Recording upload answered {status}");
            }
        }
        return considered > PassLimit;
    }

    /// <summary>
    /// multipart/form-data in the plain form browsers send: bare boundary, quoted field names, no content type
    /// on text fields. Server-side form parsers differ in how much beyond that they accept.
    /// </summary>
    public static HttpRequestMessage FrameRequest(SpoolRouter router, RecordingRef unit, (FrameInfo Info, byte[] Jpeg) frame)
    {
        string boundary = "dlp-frame-" + Guid.NewGuid().ToString("N");
        var form = new MultipartFormDataContent(boundary);
        void Field(string name, string value)
        {
            var part = new ByteArrayContent(Encoding.UTF8.GetBytes(value));
            part.Headers.ContentDisposition = new ContentDispositionHeaderValue("form-data") { Name = $"\"{name}\"" };
            form.Add(part);
        }
        var info = frame.Info;
        Field(router.IdField(unit), unit.Id);
        Field("frame_id", info.frame_id);
        Field("captured_at", info.captured_at);
        Field("trigger", info.trigger);
        Field("monitor", info.monitor.ToString());
        Field("monitors", info.monitors.ToString());
        Field("username", info.username);
        Field("process", info.process);
        Field("window_title", info.window_title);
        Field("width", info.width.ToString());
        Field("height", info.height.ToString());
        var image = new ByteArrayContent(frame.Jpeg);
        image.Headers.ContentDisposition = new ContentDispositionHeaderValue("form-data") { Name = "\"frame\"", FileName = "\"frame.jpg\"" };
        image.Headers.ContentType = new MediaTypeHeaderValue("image/jpeg");
        form.Add(image);
        form.Headers.Remove("Content-Type");
        form.Headers.TryAddWithoutValidation("Content-Type", "multipart/form-data; boundary=" + boundary);
        return new HttpRequestMessage(HttpMethod.Post, router.FramePath(unit)) { Content = form };
    }

    /// <summary>A copy of a file that left while its person was under special control (WT-04).</summary>
    public static HttpRequestMessage ShadowRequest(RecordingRef unit, (ShadowInfo Info, byte[] Content) shadow)
    {
        string boundary = "dlp-shadow-" + Guid.NewGuid().ToString("N");
        var form = new MultipartFormDataContent(boundary);
        void Field(string name, string value)
        {
            var part = new ByteArrayContent(Encoding.UTF8.GetBytes(value));
            part.Headers.ContentDisposition = new ContentDispositionHeaderValue("form-data") { Name = $"\"{name}\"" };
            form.Add(part);
        }
        var info = shadow.Info;
        Field("order_id", unit.Id);
        Field("id", info.id);
        Field("at", info.at);
        Field("channel", info.channel);
        Field("filename", info.filename);
        Field("destination", info.destination);
        Field("username", info.username);
        Field("sha256", info.sha256);
        Field("size", info.size.ToString());
        Field("truncated", info.truncated ? "1" : "0");
        var file = new ByteArrayContent(shadow.Content);
        file.Headers.ContentDisposition = new ContentDispositionHeaderValue("form-data") { Name = "\"file\"", FileName = "\"copy.bin\"" };
        file.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        form.Add(file);
        form.Headers.Remove("Content-Type");
        form.Headers.TryAddWithoutValidation("Content-Type", "multipart/form-data; boundary=" + boundary);
        return new HttpRequestMessage(HttpMethod.Post, "api/v1/agents/shadow-copies") { Content = form };
    }

    public static HttpRequestMessage ActivityRequest(SpoolRouter router, RecordingRef unit, ActivityItem[] items)
    {
        var fields = new Dictionary<string, object> { [router.IdField(unit)] = unit.Id, ["items"] = items };
        var body = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(fields));
        body.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        return new HttpRequestMessage(HttpMethod.Post, router.ActivityPath(unit)) { Content = body };
    }
}
