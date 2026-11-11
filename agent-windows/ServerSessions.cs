using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;

/// <summary>
/// Settings for recording administrators' logon sessions on a protected server (docs/server-sessions.md, 7.17).
/// Null when the device is not a protected server, recording is off, the approving document is not entered or the
/// device lacks the capability. The scope decides who is recorded; the rest is the same as a special-control order.
/// </summary>
sealed record SessionPolicy(string scope, string[] accounts, int interval_seconds, bool show_indicator, WatchExclusions exclusions)
{
    public const string All = "all";
    public const string Privileged = "privileged";
    const int DefaultIntervalSeconds = 5;

    /// <summary>WT-07 analogue: whether a logon of this account is recorded. Empty user (no one logged on) matches nothing.</summary>
    public bool InScope(string username)
    {
        string user = WatchOrders.AccountName(username);
        return user.Length > 0 && (scope == All || accounts.Contains(user));
    }

    /// <summary>Reads the "sessions" field of a policy reply. Anything the agent cannot act on safely becomes null.</summary>
    public static SessionPolicy? Parse(JsonElement sessions)
    {
        if (sessions.ValueKind != JsonValueKind.Object)
            return null;
        string scope =
            sessions.TryGetProperty("scope", out var scopeValue) && scopeValue.ValueKind == JsonValueKind.String
                ? scopeValue.GetString() ?? ""
                : "";
        if (scope is not (All or Privileged))
            return null;
        string[] accounts =
            scope == Privileged && sessions.TryGetProperty("accounts", out var list) && list.ValueKind == JsonValueKind.Array
                ? list.EnumerateArray()
                    .Where(a => a.ValueKind == JsonValueKind.String)
                    .Select(a => WatchOrders.AccountName(a.GetString() ?? ""))
                    .Where(a => a.Length > 0)
                    .Distinct()
                    .ToArray()
                : [];
        // "privileged" with no accounts records nobody; without a list it would be the same as "all", which is not what was asked.
        int interval =
            sessions.TryGetProperty("interval_seconds", out var seconds) && seconds.ValueKind == JsonValueKind.Number && seconds.TryGetInt32(out int ordered)
                ? Math.Clamp(ordered, 2, 300)
                : DefaultIntervalSeconds;
        bool indicator = !(sessions.TryGetProperty("show_indicator", out var shown) && shown.ValueKind == JsonValueKind.False);
        sessions.TryGetProperty("exclusions", out var exclusions);
        return new SessionPolicy(scope, accounts, interval, indicator, WatchOrders.ReadExclusions(exclusions));
    }
}

/// <summary>A logon session as the agent sees it on the computer, before it decides whether to record it.</summary>
sealed record LogonSession(
    int Wts,
    long LogonTicks,
    bool Active,
    string Username,
    string Protocol,
    string ClientAddress,
    string ClientName
)
{
    /// <summary>Stable across agent restarts for one logon, different for a new logon that reuses a session id.</summary>
    public string Key => $"{Wts}:{LogonTicks}";
}

/// <summary>One line of POST /api/v1/agents/sessions.</summary>
sealed record SessionReport(
    string id,
    string username,
    string protocol,
    string client_address,
    string client_name,
    string started_at,
    string ended_at,
    string end_reason
);

/// <summary>
/// The agent's record of the logon sessions it is recording: the stable session id of each (kept across restarts),
/// whether the server has acknowledged the login, and the reports still to deliver. Kept DPAPI-protected in
/// sessions.bin, which the capture helper reads to learn its session id and settings. The agent writes; the helper
/// only reads, like watch.bin for orders.
/// </summary>
sealed class SessionState
{
    const string FileName = "sessions.bin";
    static readonly TimeSpan RejectionPause = TimeSpan.FromMinutes(10);

    /// <summary>What the agent keeps about one logon session.</summary>
    public sealed class Stored
    {
        public string key { get; set; } = "";
        public string id { get; set; } = "";
        public int wts { get; set; }
        public long logon_ticks { get; set; }
        public string username { get; set; } = "";
        public string protocol { get; set; } = "";
        public string client_address { get; set; } = "";
        public string client_name { get; set; } = "";
        public string started_at { get; set; } = "";
        public bool open { get; set; }
        public string ended_at { get; set; } = "";
        public string end_reason { get; set; } = "";
        public bool confirmed { get; set; }
        public bool end_reported { get; set; }
        public DateTimeOffset last_report { get; set; }
    }

    sealed class Snapshot
    {
        public SessionPolicy? policy { get; set; }
        public List<Stored> sessions { get; set; } = [];
        public Dictionary<string, DateTimeOffset> rejected_ids { get; set; } = [];
        public Dictionary<string, DateTimeOffset> rejected_keys { get; set; } = [];
    }

    readonly string path;
    readonly object gate = new();
    SessionPolicy? policy;
    readonly Dictionary<string, Stored> byKey = new();
    readonly Dictionary<string, DateTimeOffset> rejectedIds = new();
    readonly Dictionary<string, DateTimeOffset> rejectedKeys = new();
    string? saved;

    public SessionState(string root, DateTimeOffset now)
    {
        path = Path.Combine(root, FileName);
        var snapshot = TryLoad(root);
        if (snapshot != null)
        {
            policy = snapshot.policy;
            foreach (var stored in snapshot.sessions)
                byKey[stored.key] = stored;
            Keep(rejectedIds, snapshot.rejected_ids, now);
            Keep(rejectedKeys, snapshot.rejected_keys, now);
        }
    }

    static void Keep(Dictionary<string, DateTimeOffset> into, Dictionary<string, DateTimeOffset> from, DateTimeOffset now)
    {
        foreach (var (key, when) in from)
            if (now - when < RejectionPause)
                into[key] = when;
    }

    public SessionPolicy? Policy
    {
        get
        {
            lock (gate)
                return policy;
        }
    }

    static Snapshot? TryLoad(string root)
    {
        try
        {
            using var file = new FileStream(
                Path.Combine(root, FileName),
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete
            );
            using var buffer = new MemoryStream();
            file.CopyTo(buffer);
            return JsonSerializer.Deserialize<Snapshot>(ProtectedData.Unprotect(buffer.ToArray(), null, DataProtectionScope.LocalMachine));
        }
        catch (Exception ex)
            when (ex
                    is FileNotFoundException
                        or DirectoryNotFoundException
                        or CryptographicException
                        or JsonException
                        or IOException
                        or UnauthorizedAccessException
            )
        {
            return null;
        }
    }

    /// <summary>
    /// What the capture helper of one session records, or null: the session id and the recording settings, when a
    /// matching open session is in force and not rejected. Read-only; it never writes sessions.bin.
    /// </summary>
    public static (RecordingRef Ref, RecordingUnit Unit)? ForHelper(string root, int wts, long logonTicks, DateTimeOffset now)
    {
        var snapshot = TryLoad(root);
        if (snapshot?.policy is not { } current)
            return null;
        string key = $"{wts}:{logonTicks}";
        var stored = snapshot.sessions.FirstOrDefault(s => s.open && s.key == key);
        if (
            stored == null
            || (snapshot.rejected_ids.TryGetValue(stored.id, out var when) && now - when < RejectionPause)
        )
            return null;
        var reference = RecordingRef.OfSession(stored.id);
        return (reference, new RecordingUnit(reference, current.interval_seconds, current.show_indicator, current.exclusions));
    }

    public void SetPolicy(SessionPolicy? next, DateTimeOffset now)
    {
        lock (gate)
        {
            // When recording is switched off every open session is closed with policy_off.
            if (next == null && policy != null)
                foreach (var stored in byKey.Values.Where(s => s.open))
                    Close(stored, now, "policy_off");
            policy = next;
            Save();
        }
    }

    /// <summary>
    /// Brings the store in line with the logon sessions present now (those in scope of the policy). New sessions get
    /// an id; a session gone or disconnected is closed; a reconnected one is reopened under its old id.
    /// </summary>
    public void Observe(IReadOnlyList<LogonSession> inScope, DateTimeOffset now)
    {
        lock (gate)
        {
            if (policy == null)
                return;
            foreach (string stale in rejectedIds.Where(r => now - r.Value >= RejectionPause).Select(r => r.Key).ToList())
                rejectedIds.Remove(stale);
            foreach (string stale in rejectedKeys.Where(r => now - r.Value >= RejectionPause).Select(r => r.Key).ToList())
                rejectedKeys.Remove(stale);
            var present = inScope.ToDictionary(s => s.Key);
            foreach (var session in inScope)
            {
                if (rejectedKeys.ContainsKey(session.Key))
                    continue;
                if (!byKey.TryGetValue(session.Key, out var stored))
                {
                    byKey[session.Key] = stored = new Stored
                    {
                        key = session.Key,
                        id = Guid.NewGuid().ToString(),
                        wts = session.Wts,
                        logon_ticks = session.LogonTicks,
                        username = session.Username,
                        protocol = session.Protocol,
                        client_address = session.ClientAddress,
                        client_name = session.ClientName,
                        started_at =
                            session.LogonTicks > 0 ? new DateTimeOffset(DateTime.FromFileTimeUtc(session.LogonTicks)).ToString("O") : now.ToString("O"),
                        open = false,
                    };
                }
                // The address and name are learned on connection; keep the latest non-empty values.
                if (session.ClientAddress.Length > 0)
                    stored.client_address = session.ClientAddress;
                if (session.ClientName.Length > 0)
                    stored.client_name = session.ClientName;
                stored.protocol = session.Protocol;
                if (session.Active && !stored.open)
                {
                    // A new or reconnected session: record it, and report the login before the first frame is delivered.
                    stored.open = true;
                    stored.ended_at = "";
                    stored.end_reason = "";
                    stored.confirmed = false;
                    stored.last_report = DateTimeOffset.MinValue;
                }
                else if (!session.Active && stored.open)
                    Close(stored, now, "disconnect");
            }
            foreach (var stored in byKey.Values.Where(s => s.open && !present.ContainsKey(s.key)).ToList())
                Close(stored, now, "logoff");
            Save();
        }
    }

    static void Close(Stored stored, DateTimeOffset now, string reason)
    {
        stored.open = false;
        stored.ended_at = now.ToString("O");
        stored.end_reason = reason;
        stored.end_reported = false;
    }

    /// <summary>On a graceful stop every open session is closed; the reporter then sends its end if it still can.</summary>
    public void CloseAll(DateTimeOffset now, string reason)
    {
        lock (gate)
        {
            foreach (var stored in byKey.Values.Where(s => s.open))
                Close(stored, now, reason);
            Save();
        }
    }

    /// <summary>Reports still to deliver: open sessions not yet acknowledged or due for a heartbeat, and ends not yet sent.</summary>
    public List<SessionReport> PendingReports(DateTimeOffset now, TimeSpan heartbeat, int limit = 50)
    {
        lock (gate)
        {
            var reports = new List<SessionReport>();
            foreach (var stored in byKey.Values)
            {
                bool due = stored.open ? !stored.confirmed || now - stored.last_report >= heartbeat : !stored.end_reported;
                if (!due)
                    continue;
                reports.Add(
                    new SessionReport(
                        stored.id,
                        stored.username,
                        stored.protocol,
                        stored.client_address,
                        stored.client_name,
                        stored.started_at,
                        stored.open ? "" : stored.ended_at,
                        stored.open ? "" : stored.end_reason
                    )
                );
                if (reports.Count >= limit)
                    break;
            }
            return reports;
        }
    }

    /// <summary>Takes in the answer to a reports batch. Returns the session references the server refused, to purge.</summary>
    public List<RecordingRef> Reported(IReadOnlyCollection<string> sentIds, IReadOnlyCollection<string> refusedIds, DateTimeOffset now)
    {
        lock (gate)
        {
            var refused = new List<RecordingRef>();
            foreach (string id in sentIds)
            {
                var stored = byKey.Values.FirstOrDefault(s => s.id == id);
                if (stored == null)
                    continue;
                if (refusedIds.Contains(id))
                {
                    refused.Add(RecordingRef.OfSession(id));
                    RejectLocked(id, now);
                    continue;
                }
                stored.confirmed = true;
                stored.last_report = now;
                if (!stored.open)
                    stored.end_reported = true;
            }
            Save();
            return refused;
        }
    }

    /// <summary>The server answered 409 for a frame of this session, or refused it: stop recording it at once.</summary>
    public void Reject(string sessionId, DateTimeOffset now)
    {
        lock (gate)
        {
            RejectLocked(sessionId, now);
            Save();
        }
    }

    void RejectLocked(string sessionId, DateTimeOffset now)
    {
        rejectedIds[sessionId] = now;
        var stored = byKey.Values.FirstOrDefault(s => s.id == sessionId);
        if (stored != null)
        {
            rejectedKeys[stored.key] = now;
            byKey.Remove(stored.key);
        }
    }

    /// <summary>Whether a session frame may be sent now: not rejected, and the login has been acknowledged.</summary>
    public bool Deliverable(string sessionId)
    {
        lock (gate)
        {
            if (rejectedIds.ContainsKey(sessionId))
                return false;
            var stored = byKey.Values.FirstOrDefault(s => s.id == sessionId);
            return stored == null || stored.confirmed;
        }
    }

    /// <summary>Folders of sessions still being recorded; everything else in the spool may be tidied once drained.</summary>
    public IEnumerable<string> OpenFolders()
    {
        lock (gate)
            return byKey.Values.Where(s => s.open).Select(s => RecordingRef.OfSession(s.id).Folder).ToList();
    }

    /// <summary>Drops a closed session whose end has been reported and whose spool is empty.</summary>
    public void Forget(string sessionId)
    {
        lock (gate)
        {
            var stored = byKey.Values.FirstOrDefault(s => s.id == sessionId && !s.open && s.end_reported);
            if (stored != null)
            {
                byKey.Remove(stored.key);
                Save();
            }
        }
    }

    /// <summary>Ids of closed sessions whose end is reported; the reporter forgets them once their spool has drained.</summary>
    public List<string> Drainable()
    {
        lock (gate)
            return byKey.Values.Where(s => !s.open && s.end_reported).Select(s => s.id).ToList();
    }

    void Save()
    {
        var snapshot = new Snapshot
        {
            policy = policy,
            sessions = byKey.Values.ToList(),
            rejected_ids = rejectedIds,
            rejected_keys = rejectedKeys,
        };
        string json = JsonSerializer.Serialize(snapshot);
        if (json == saved)
            return;
        File.WriteAllBytes(path + ".tmp", ProtectedData.Protect(System.Text.Encoding.UTF8.GetBytes(json), null, DataProtectionScope.LocalMachine));
        File.Move(path + ".tmp", path, true);
        saved = json;
    }
}

/// <summary>
/// Delivers the session reports (POST /api/v1/agents/sessions) with its own retry, so the login of an
/// administrator reaches the information security officer even while frames cannot be uploaded. Runs beside the
/// frame uploader; a refused session is stopped and its spool purged.
/// </summary>
sealed class SessionReporter(HttpClient client, SessionState state, WatchSpool spool, Func<string?> agentToken, ILogger log)
{
    const int CycleMilliseconds = 2000;

    public async Task Run(TimeSpan heartbeat, CancellationToken stop)
    {
        int backoff = 5;
        long retryAt = 0;
        while (!stop.IsCancellationRequested)
        {
            try
            {
                var now = DateTimeOffset.UtcNow;
                // A closed session whose end is acknowledged and whose frames have drained is dropped from the store.
                foreach (string id in state.Drainable())
                    if (!spool.HasPending(RecordingRef.OfSession(id)))
                        state.Forget(id);
                if (Environment.TickCount64 >= retryAt && agentToken() is { } token)
                {
                    while (await SendOnce(token, heartbeat, now, stop))
                        now = DateTimeOffset.UtcNow;
                    backoff = 5;
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                log.LogWarning("Session report failed ({Type}); retry in {Seconds}s", ex.GetType().Name, backoff);
                retryAt = Environment.TickCount64 + backoff * 1000L;
                backoff = Math.Min(backoff * 2, 300);
            }
            try
            {
                await Task.Delay(CycleMilliseconds, stop);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    /// <summary>Sends one batch of session reports; returns true when more are waiting than one batch holds.</summary>
    public async Task<bool> SendOnce(string token, TimeSpan heartbeat, DateTimeOffset now, CancellationToken stop)
    {
        var reports = state.PendingReports(now, heartbeat);
        if (reports.Count == 0)
            return false;
        using var request = new HttpRequestMessage(HttpMethod.Post, "api/v1/agents/sessions")
        {
            Content = Json(new { sessions = reports }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request, stop);
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"Session report answered {(int)response.StatusCode}");
        using var answer = JsonDocument.Parse(await response.Content.ReadAsStringAsync(stop));
        var refused =
            answer.RootElement.TryGetProperty("refused", out var list) && list.ValueKind == JsonValueKind.Array
                ? list.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!).ToHashSet()
                : [];
        foreach (var reference in state.Reported(reports.Select(r => r.id).ToList(), refused, DateTimeOffset.UtcNow))
        {
            log.LogInformation("Server session recording is not allowed; its unsent entries are deleted");
            spool.Purge(reference);
        }
        return reports.Count >= 50;
    }

    static HttpContent Json(object value)
    {
        var content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(value));
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        return content;
    }
}
