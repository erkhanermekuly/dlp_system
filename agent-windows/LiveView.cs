using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;

/// <summary>
/// What the agent asks the capture helpers for while the officer watches this computer live. <c>session</c> is the
/// logon session to show (the one at the console, or the first active one); -1 lets any helper answer.
/// </summary>
sealed record LiveRequest(DateTimeOffset until, int interval_ms, bool show_indicator, WatchExclusions exclusions, int session = -1);

/// <summary>Fields of a live picture: the state ("streaming" with a picture; "locked", "paused" without one) and what was in front.</summary>
sealed record LiveFrameInfo(string state, string captured_at, string process, string window_title, int width, int height, int monitor, int monitors);

/// <summary>
/// Live control (the «Контроль» page of the console): the files through which the agent and the capture helper
/// exchange the live view, inside the protected "watch" folder (see <see cref="WatchSpool"/>).
///
///   watch\live.bin                     the request: watch until this moment, how often, the indicator, the
///                                      exclusions; written by the agent every few seconds while somebody watches
///   watch\live\{session}.{ticks}.frame  a picture of one logon session, DPAPI-protected; written by the helper
///
/// A picture is never overwritten in place: the helper writes each one under a new name and then removes its
/// older ones, so the agent reading a picture never makes the helper fail, and the reverse. Only the newest
/// picture or two exist at any time, and everything is deleted when the viewing ends.
/// </summary>
static class LiveFiles
{
    const FileShare Shared = FileShare.ReadWrite | FileShare.Delete;

    static string Request(string dataRoot) => Path.Combine(dataRoot, "watch", "live.bin");

    static string Folder(string dataRoot) => Path.Combine(dataRoot, "watch", "live");

    static byte[] Seal(byte[] clear) => ProtectedData.Protect(clear, null, DataProtectionScope.LocalMachine);

    static byte[] Open(byte[] sealedBytes) => ProtectedData.Unprotect(sealedBytes, null, DataProtectionScope.LocalMachine);

    static byte[] ReadShared(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, Shared);
        using var buffer = new MemoryStream();
        file.CopyTo(buffer);
        return buffer.ToArray();
    }

    static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>
    /// Replaces the request. A helper reading it at this very moment can make the replacement fail; the request
    /// in place then stays in force (it lasts several times longer than the pause between two writes).
    /// </summary>
    public static bool WriteRequest(string dataRoot, LiveRequest request)
    {
        string path = Request(dataRoot);
        try
        {
            File.WriteAllBytes(path + ".tmp", Seal(JsonSerializer.SerializeToUtf8Bytes(request)));
            File.Move(path + ".tmp", path, true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>
    /// The request in force; null when there is none or it has run out. When it exists but cannot be read at this
    /// moment (being replaced), the request known before is kept while its own term lasts.
    /// </summary>
    public static LiveRequest? ReadRequest(string dataRoot, DateTimeOffset now, LiveRequest? known = null)
    {
        string path = Request(dataRoot);
        if (!File.Exists(path))
            return null;
        try
        {
            var request = JsonSerializer.Deserialize<LiveRequest>(Open(ReadShared(path)));
            return request != null && request.until > now ? request : null;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            return known != null && known.until > now ? known : null;
        }
    }

    static List<(FileInfo File, int Session, long Ticks)> Frames(string dataRoot)
    {
        var found = new List<(FileInfo File, int Session, long Ticks)>();
        var folder = new DirectoryInfo(Folder(dataRoot));
        if (!folder.Exists)
            return found;
        foreach (var file in folder.EnumerateFiles("*.frame"))
        {
            var parts = file.Name.Split('.');
            if (parts.Length == 3 && int.TryParse(parts[0], out int session) && long.TryParse(parts[1], out long ticks))
                found.Add((file, session, ticks));
        }
        return found;
    }

    /// <summary>Writes a picture of a session and removes the older ones of that session. False when it could not be written.</summary>
    public static bool WriteFrame(string dataRoot, int session, LiveFrameInfo info, byte[]? jpeg)
    {
        try
        {
            string folder = Directory.CreateDirectory(Folder(dataRoot)).FullName;
            byte[] fields = JsonSerializer.SerializeToUtf8Bytes(info);
            jpeg ??= [];
            byte[] clear = new byte[4 + fields.Length + jpeg.Length];
            BitConverter.TryWriteBytes(clear, fields.Length);
            fields.CopyTo(clear, 4);
            jpeg.CopyTo(clear, 4 + fields.Length);
            long ticks = DateTime.UtcNow.Ticks;
            string path = Path.Combine(folder, $"{session}.{ticks:D19}.frame");
            File.WriteAllBytes(path + ".tmp", Seal(clear));
            File.Move(path + ".tmp", path);
            foreach (var older in Frames(dataRoot).Where(f => f.Session == session && f.Ticks < ticks))
                TryDelete(older.File.FullName);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            return false;
        }
    }

    public static void DeleteFrames(string dataRoot, int session)
    {
        try
        {
            foreach (var frame in Frames(dataRoot).Where(f => f.Session == session))
                TryDelete(frame.File.FullName);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>
    /// Where the newest picture of a session is and when it was written, told by the names of the files alone: nothing is
    /// read or decrypted. Any session when <paramref name="session"/> is negative; null when there is none.
    /// </summary>
    public static (string Path, long Ticks)? Latest(string dataRoot, int session = -1)
    {
        try
        {
            var newest = Frames(dataRoot).Where(f => session < 0 || f.Session == session).OrderByDescending(f => f.Ticks).FirstOrDefault();
            return newest.File == null ? null : (newest.File.FullName, newest.Ticks);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>The fields and the picture of one frame file; null when it is gone (replaced by the helper) or damaged.</summary>
    public static (LiveFrameInfo Info, byte[] Jpeg)? Read(string path)
    {
        try
        {
            byte[] clear = Open(ReadShared(path));
            int length = clear.Length >= 4 ? BitConverter.ToInt32(clear, 0) : -1;
            if (length <= 0 || length > clear.Length - 4)
                return null;
            var info = JsonSerializer.Deserialize<LiveFrameInfo>(clear.AsSpan(4, length));
            return info == null ? null : (info, clear[(4 + length)..]);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            return null;
        }
    }

    /// <summary>The newest picture of a session with the moment it was written; null when there is none.</summary>
    public static (LiveFrameInfo Info, byte[] Jpeg, DateTime Written)? Newest(string dataRoot, int session = -1)
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            if (Latest(dataRoot, session) is not { } latest)
                return null;
            // Removed by the helper in between: the next look finds the one that replaced it.
            if (Read(latest.Path) is { } frame)
                return (frame.Info, frame.Jpeg, new DateTime(latest.Ticks, DateTimeKind.Utc));
        }
        return null;
    }

    /// <summary>The viewing is over: no request, no picture left on the disk.</summary>
    public static void Clear(string dataRoot)
    {
        TryDelete(Request(dataRoot));
        var folder = new DirectoryInfo(Folder(dataRoot));
        if (!folder.Exists)
            return;
        try
        {
            foreach (var file in folder.EnumerateFiles())
                TryDelete(file.FullName);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}

/// <summary>
/// The agent's side of live control. It keeps one request to the server open (GET api/v1/agents/live): the
/// server answers it at once when the officer starts watching this computer. While somebody watches, the agent
/// asks the capture helper for pictures (live.bin) and sends the newest one about twice a second; the answer to
/// every picture says whether anybody still watches. When nobody does, the request and the pictures are deleted
/// and the helper stops taking them. Nothing is kept or sent while nobody watches.
/// </summary>
sealed class LiveChannel(HttpClient client, string root, Func<string?> agentToken, ILogger log)
{
    const int StaleMilliseconds = 5000;
    const int StateEveryMilliseconds = 2000;
    const int NoSessionMilliseconds = 20000;
    const int RequestSeconds = 15;

    volatile bool watching;
    volatile int shownSession = -1;

    /// <summary>True while the officer watches: the supervisor keeps a capture helper in the active session.</summary>
    public bool Watching => watching;

    /// <summary>
    /// The logon session shown while the officer watches, null otherwise. On a computer with several sessions (remote
    /// desktop, fast user switching) one is shown: the one at the console, or the first active one.
    /// </summary>
    public int? WatchedSession => watching && shownSession >= 0 ? shownSession : null;

    /// <summary>The session to show now: the active session at the physical console, else the first active one; -1 for none.</summary>
    static int ChooseSession()
    {
        try
        {
            var active = Sessions.Enumerate(WindowsServiceHelpers.IsWindowsService()).Where(s => s.Active).ToList();
            int console = Sessions.ConsoleSession;
            return active.Any(s => s.Wts == console) ? console : active.Select(s => s.Wts).DefaultIfEmpty(-1).First();
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return -1;
        }
    }

    /// <summary>The settings of an answer (agents/live or live-frame), or the ones known when the answer has none.</summary>
    static Offer Settings(JsonElement body, Offer known)
    {
        bool indicator =
            body.TryGetProperty("show_indicator", out var shown) ? shown.ValueKind != JsonValueKind.False : known.ShowIndicator;
        var exclusions = body.TryGetProperty("exclusions", out var given) ? WatchOrders.ReadExclusions(given) : known.Exclusions;
        return known with { ShowIndicator = indicator, Exclusions = exclusions };
    }

    static string Key(Offer offer) =>
        $"{offer.ShowIndicator}|{string.Join("\u0001", offer.Exclusions.processes)}|{string.Join("\u0001", offer.Exclusions.titles)}";

    sealed record Offer(bool Watching, int IntervalMs, bool ShowIndicator, WatchExclusions Exclusions);

    public async Task Run(CancellationToken stop)
    {
        int backoff = 5;
        LiveFiles.Clear(root);
        while (!stop.IsCancellationRequested)
        {
            try
            {
                if (agentToken() is not { } token)
                {
                    await Task.Delay(5000, stop);
                    continue;
                }
                var offer = await Ask(token, stop);
                if (offer == null)
                {
                    // A server without live control: look again in a minute, it may be updated meanwhile.
                    await Task.Delay(TimeSpan.FromMinutes(1), stop);
                    continue;
                }
                if (offer.Watching)
                {
                    log.LogInformation("Live view started");
                    await Stream(token, offer, stop);
                    log.LogInformation("Live view ended");
                }
                backoff = 5;
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                // Network, a server error, local I/O: the channel is opened again after a pause and never ends the agent.
                log.LogWarning("Live control channel failed ({Type}); retry in {Seconds}s", Failure.Describe(ex), backoff);
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(backoff), stop);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                // One light request: after a server restart the channel is back within half a minute.
                backoff = Math.Min(backoff * 2, 30);
            }
        }
        watching = false;
        LiveFiles.Clear(root);
    }

    async Task<Offer?> Ask(string token, CancellationToken stop)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "api/v1/agents/live");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request, stop);
        if ((int)response.StatusCode == 404)
            return null;
        response.EnsureSuccessStatusCode();
        using var answer = JsonDocument.Parse(await response.Content.ReadAsStringAsync(stop));
        var body = answer.RootElement;
        bool Flag(string name, bool fallback) =>
            body.TryGetProperty(name, out var value) ? value.ValueKind == JsonValueKind.True || (value.ValueKind != JsonValueKind.False && fallback) : fallback;
        int interval = body.TryGetProperty("interval_ms", out var ms) && ms.TryGetInt32(out int given) ? Math.Clamp(given, 200, 5000) : 500;
        body.TryGetProperty("exclusions", out var exclusions);
        // The indicator is hidden only on an explicit "false", as for special control.
        return new Offer(Flag("watching", false), interval, Flag("show_indicator", true), WatchOrders.ReadExclusions(exclusions));
    }

    async Task Stream(string token, Offer offer, CancellationToken stop)
    {
        shownSession = ChooseSession();
        watching = true;
        long sent = 0;
        long started = Environment.TickCount64,
            posted = 0;
        try
        {
            long requested = long.MinValue / 2;
            while (!stop.IsCancellationRequested)
            {
                long now = Environment.TickCount64;
                // The request lasts 15 s and is renewed every 2 s (and at once when the settings change); a renewal
                // that fails is simply tried again. The session shown is chosen anew with it.
                if (now - requested >= StateEveryMilliseconds)
                {
                    shownSession = ChooseSession();
                    var wanted = new LiveRequest(DateTimeOffset.UtcNow.AddSeconds(RequestSeconds), offer.IntervalMs, offer.ShowIndicator, offer.Exclusions, shownSession);
                    if (LiveFiles.WriteRequest(root, wanted))
                        requested = now;
                }
                // Only the names of the frame files are looked at here; a picture is read when it is newer than the last one sent.
                var latest = shownSession >= 0 ? LiveFiles.Latest(root, shownSession) : null;
                bool fresh = latest is { } l && (DateTime.UtcNow - new DateTime(l.Ticks, DateTimeKind.Utc)).TotalMilliseconds < StaleMilliseconds;
                HttpRequestMessage? request = null;
                if (fresh && latest!.Value.Ticks > sent && LiveFiles.Read(latest.Value.Path) is { } frame)
                {
                    sent = latest.Value.Ticks;
                    request = FrameRequest(frame.Info, frame.Jpeg);
                }
                else if (!fresh && now - posted >= StateEveryMilliseconds)
                {
                    // No picture yet: the helper is starting. Still none after a while: nobody is logged on, or the
                    // helper cannot take pictures in the session that is (the supervisor reports why as an event).
                    string state =
                        now - started < NoSessionMilliseconds ? "starting"
                        : SomebodyWorking() ? "failed"
                        : "no_session";
                    request = FrameRequest(new LiveFrameInfo(state, DateTimeOffset.UtcNow.ToString("O"), "", "", 0, 0, 0, 0), []);
                }
                if (request != null)
                {
                    using (request)
                    {
                        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                        using var response = await client.SendAsync(request, stop);
                        if ((int)response.StatusCode is 400 or 413 or 422)
                            log.LogWarning("Server refused a live picture ({Status})", (int)response.StatusCode);
                        else
                        {
                            response.EnsureSuccessStatusCode();
                            using var answer = JsonDocument.Parse(await response.Content.ReadAsStringAsync(stop));
                            if (!(answer.RootElement.TryGetProperty("watching", out var still) && still.ValueKind == JsonValueKind.True))
                                return;
                            // The indicator or the exclusions changed meanwhile: the helper hears it with the next request, now.
                            var current = Settings(answer.RootElement, offer);
                            if (Key(current) != Key(offer))
                            {
                                offer = current;
                                requested = long.MinValue / 2;
                            }
                        }
                    }
                    posted = Environment.TickCount64;
                }
                await Task.Delay(100, stop);
            }
        }
        finally
        {
            watching = false;
            LiveFiles.Clear(root);
        }
    }

    /// <summary>Whether a user works in an active logon session of this computer (that the agent may see).</summary>
    static bool SomebodyWorking()
    {
        try
        {
            return Sessions.Enumerate(WindowsServiceHelpers.IsWindowsService()).Any(session => session.Active);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return false;
        }
    }

    static HttpRequestMessage FrameRequest(LiveFrameInfo info, byte[] jpeg)
    {
        string boundary = "dlp-live-" + Guid.NewGuid().ToString("N");
        var form = new MultipartFormDataContent(boundary);
        void Field(string name, string value)
        {
            var part = new ByteArrayContent(Encoding.UTF8.GetBytes(value));
            part.Headers.ContentDisposition = new ContentDispositionHeaderValue("form-data") { Name = $"\"{name}\"" };
            form.Add(part);
        }
        Field("state", info.state);
        Field("captured_at", info.captured_at);
        Field("process", info.process);
        Field("window_title", info.window_title);
        Field("width", info.width.ToString());
        Field("height", info.height.ToString());
        Field("monitor", info.monitor.ToString());
        Field("monitors", info.monitors.ToString());
        if (jpeg.Length > 0)
        {
            var image = new ByteArrayContent(jpeg);
            image.Headers.ContentDisposition = new ContentDispositionHeaderValue("form-data") { Name = "\"frame\"", FileName = "\"frame.jpg\"" };
            image.Headers.ContentType = new MediaTypeHeaderValue("image/jpeg");
            form.Add(image);
        }
        form.Headers.Remove("Content-Type");
        form.Headers.TryAddWithoutValidation("Content-Type", "multipart/form-data; boundary=" + boundary);
        return new HttpRequestMessage(HttpMethod.Post, "api/v1/agents/live-frame") { Content = form };
    }
}
