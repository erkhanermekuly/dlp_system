using System.Collections.Concurrent;
using System.Management;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

if (args.Length == 2 && args[0] == "--inspect-file")
{
    Console.WriteLine(JsonSerializer.Serialize(ContentInspection.Extract(args[1])));
    return;
}

// Screen recording under an order of special control: the agent starts this mode of itself inside a user session.
if (args.Length == 2 && args[0] == "--capture-session" && int.TryParse(args[1], out int agentProcess))
{
    Environment.ExitCode = CaptureSession.Run(agentProcess);
    return;
}

// Visible, ordinarily administered Windows service. Observation only; never claims blocking.
if (args.Contains("--self-test"))
{
    var folder = Path.Combine(Path.GetTempPath(), "dlp-agent-test-" + Guid.NewGuid());
    Directory.CreateDirectory(folder);
    try
    {
        var q = new DurableQueue(Path.Combine(folder, "queue.db"), 3);
        for (int n = 0; n < 5; n++)
            q.Add("file.created", new { path = "test.txt" });
        if (q.Read(100).Count != 3 || q.Dropped != 2)
            throw new Exception("Queue bound failed");
        var batch = q.Read(100);
        var reloaded = new DurableQueue(Path.Combine(folder, "queue.db"), 3);
        if (reloaded.Read(100).Count != 3)
            throw new Exception("Queue persistence failed");
        reloaded.Ack(batch.Select(e => e.event_id));
        if (reloaded.Read(100).Count != 0)
            throw new Exception("Queue ACK failed");
        var secret = Encoding.UTF8.GetBytes("test-secret");
        var encrypted = ProtectedData.Protect(secret, null, DataProtectionScope.CurrentUser);
        if (!ProtectedData.Unprotect(encrypted, null, DataProtectionScope.CurrentUser).SequenceEqual(secret))
            throw new Exception("DPAPI failed");
        var sample = Path.Combine(folder, "sample.txt");
        File.WriteAllText(sample, "конфиденциально; password=synthetic123");
        var inspected = await ContentInspection.InspectIsolated(sample, CancellationToken.None);
        if (
            inspected.GetProperty("status").GetString() != "inspected"
            || ContentInspection.Classify(inspected.GetProperty("text").GetString()!).Count < 2
        )
            throw new Exception("Content inspection failed");
        await UpdateSelfTest.Run(folder);
        var auditUsb = JsonSerializer.SerializeToElement(new { channel = "usb", mode = "audit" });
        var blockUsb = JsonSerializer.SerializeToElement(new { channel = "usb", mode = "block" });
        if (PolicyFeedback.Status(auditUsb, "conflict") != "failed" || PolicyFeedback.Status(auditUsb, "restore_required") != "failed")
            throw new Exception("USB rollback failure was hidden by Audit feedback");
        if (
            PolicyFeedback.Status(blockUsb, "configured_pending_test") != "configured_pending_test"
            || PolicyFeedback.Status(blockUsb, "unsupported") != "unsupported"
        )
            throw new Exception("USB configuration was misreported");
        string? priorEnforcement = Environment.GetEnvironmentVariable("DLP_USB_ENFORCEMENT_ENABLED");
        try
        {
            Environment.SetEnvironmentVariable("DLP_USB_ENFORCEMENT_ENABLED", "false");
            File.WriteAllText(Path.Combine(folder, "usb-policy-original.bin"), "synthetic pending restore marker");
            if (UsbControl.Apply([], folder) != "restore_required")
                throw new Exception("Pending restore was hidden when enforcement was disabled");
        }
        finally
        {
            Environment.SetEnvironmentVariable("DLP_USB_ENFORCEMENT_ENABLED", priorEnforcement);
        }
        // Overflow policy: routine file noise is dropped before USB observations and agent errors.
        var ranked = new DurableQueue(Path.Combine(folder, "ranked.db"), 3);
        ranked.Add("usb.volume_connected", new { serial = "S1" });
        ranked.Add("file.created", new { path = "a" });
        ranked.Add("file.created", new { path = "b" });
        ranked.Add("agent.queue_overflow", new { dropped_total = 1 });
        ranked.Add("agent.watcher_error", new { reason = "x" });
        ranked.Add("file.modified", new { path = "c" });
        var kept = ranked.Read(100).Select(e => e.event_type).ToArray();
        if (!kept.SequenceEqual(new[] { "usb.volume_connected", "agent.queue_overflow", "agent.watcher_error" }) || ranked.Dropped != 3)
            throw new Exception("Queue priority policy failed: " + string.Join(",", kept));
        // A queue file written by agent 0.2.1 (no priority column) is upgraded in place.
        string legacy = Path.Combine(folder, "legacy.db");
        using (var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = legacy }.ToString()))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText =
                "CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,payload BLOB NOT NULL); CREATE TABLE counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL); INSERT INTO counters VALUES('dropped',0);";
            cmd.ExecuteNonQuery();
        }
        var upgraded = new DurableQueue(legacy, 3) { UserProvider = () => "DOMAIN\\tester" };
        upgraded.Add("file.created", new { path = "legacy" });
        if (upgraded.Read(10).Single().username != "DOMAIN\\tester")
            throw new Exception("Legacy queue upgrade or session user attribution failed");
        // One report and one inspection per burst of change notifications.
        var debounce = new ChangeDebouncer(2000);
        if (
            !debounce.ShouldReport("file.created", "f", 1000)
            || debounce.ShouldReport("file.modified", "f", 1100)
            || debounce.ShouldReport("file.modified", "f", 2900)
            || !debounce.ShouldReport("file.modified", "f", 5000)
        )
            throw new Exception("Change debounce failed");
        if (!debounce.TryBeginInspection("f") || debounce.TryBeginInspection("F") || debounce.QuietFor("f", 5400) != 400)
            throw new Exception("Inspection coalescing failed");
        debounce.EndInspection("f");
        debounce.Forget(60000, 100000);
        if (debounce.QuietFor("f", 100000) != long.MaxValue)
            throw new Exception("Debounce state was not pruned");
        string? priorNotices = Environment.GetEnvironmentVariable("DLP_USER_NOTICES_ENABLED");
        try
        {
            Environment.SetEnvironmentVariable("DLP_USER_NOTICES_ENABLED", null);
            if (UserNotice.Show("t", "must stay hidden"))
                throw new Exception("User notice shown without local opt-in");
        }
        finally
        {
            Environment.SetEnvironmentVariable("DLP_USER_NOTICES_ENABLED", priorNotices);
        }
        if (UserNotice.Clip(new string('x', 900), 500).Length != 500)
            throw new Exception("Notice text is not bounded");
        // Files written to a removable volume: baseline is silent, a copy is reported once after it settles.
        string stick = Path.Combine(folder, "stick");
        Directory.CreateDirectory(Path.Combine(stick, "docs"));
        File.WriteAllText(Path.Combine(stick, "already-there.txt"), "old");
        var scanner = new RemovableVolumeScanner(stick + "\\");
        if (scanner.Scan().Count != 0)
            throw new Exception("Baseline scan reported existing files");
        string copied = Path.Combine(stick, "docs", "copied.txt");
        File.WriteAllText(copied, "part");
        if (scanner.Scan().Count != 0)
            throw new Exception("Unsettled file was reported");
        File.WriteAllText(copied, "part and the rest");
        if (scanner.Scan().Count != 0)
            throw new Exception("File still being written was reported");
        var settled = scanner.Scan();
        if (settled.Count != 1 || settled[0].Operation != "created" || settled[0].Path != copied || settled[0].Size != 17)
            throw new Exception("Settled copy was not reported exactly once");
        if (scanner.Scan().Count != 0)
            throw new Exception("Unchanged file was reported again");
        File.AppendAllText(Path.Combine(stick, "already-there.txt"), " plus");
        scanner.Scan();
        var edited = scanner.Scan();
        if (edited.Count != 1 || edited[0].Operation != "modified")
            throw new Exception("Modification of an existing file was not reported");
        var limited = new RemovableVolumeScanner(stick + "\\", maxEntries: 1);
        limited.Scan();
        File.WriteAllText(Path.Combine(stick, "beyond-limit.txt"), "x");
        limited.Scan();
        if (!limited.Truncated || limited.Scan().Any(c => c.Operation == "created"))
            throw new Exception("Partial listing invented a created file or hid the limit");
        Directory.Delete(stick, true);
        if (scanner.Scan().Count != 0)
            throw new Exception("Unplugged volume produced events");
        // Removable-storage policy values, exercised in a per-user sandbox key (never the real policy location).
        string sandbox = @"Software\UniversityDlpSelfTest\" + Guid.NewGuid();
        string usbState = Path.Combine(folder, "usb");
        Directory.CreateDirectory(usbState);
        JsonElement[] Rule(string mode, string action) =>
            [
                JsonSerializer.SerializeToElement(
                    new
                    {
                        channel = "usb",
                        mode,
                        usb_action = action,
                    }
                ),
            ];
        int? Value(string name)
        {
            using var k = Registry.CurrentUser.OpenSubKey(sandbox);
            return k?.GetValue(name) as int?;
        }
        try
        {
            using (var seed = Registry.CurrentUser.CreateSubKey(sandbox))
                seed.SetValue("Deny_Write", 0, RegistryValueKind.DWord); // a value set earlier by an administrator
            if (
                UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("block", "deny_write"), usbState) != "configured_pending_test"
                || Value("Deny_Write") != 1
                || Value("Deny_Read") != null
            )
                throw new Exception("deny_write was not configured");
            if (
                UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("block", "deny_all"), usbState) != "configured_pending_test"
                || Value("Deny_Write") != 1
                || Value("Deny_Read") != 1
            )
                throw new Exception("deny_all was not configured");
            if (
                UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("block", "deny_write"), usbState) != "configured_pending_test"
                || Value("Deny_Write") != 1
                || Value("Deny_Read") != null
            )
                throw new Exception("Narrowing deny_all to deny_write did not restore Deny_Read");
            if (
                UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("audit", "observe"), usbState) != "audit"
                || Value("Deny_Write") != 0
                || File.Exists(Path.Combine(usbState, "usb-policy-original.bin"))
            )
                throw new Exception("Rollback did not restore the administrator's original value");
            UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("block", "deny_all"), usbState);
            using (var other = Registry.CurrentUser.OpenSubKey(sandbox, true))
                other!.SetValue("Deny_Read", 0, RegistryValueKind.DWord); // another management plane intervenes
            if (
                UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("audit", "observe"), usbState) != "conflict"
                || Value("Deny_Write") != 1
                || Value("Deny_Read") != 0
            )
                throw new Exception("Conflicting value was overwritten on rollback");
            using (var other = Registry.CurrentUser.OpenSubKey(sandbox, true))
                other!.SetValue("Deny_Write", "text");
            if (UsbControl.ApplyTo(Registry.CurrentUser, sandbox, Rule("block", "deny_write"), usbState) != "conflict")
                throw new Exception("Foreign value type was not treated as a conflict");
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(@"Software\UniversityDlpSelfTest", false);
        }
        string screenCapture = await WatchSelfTest.Run(folder);
        Console.WriteLine(
            "PASS: durable queue, ACK, DPAPI, bounded parser/classification, signed update staging/tamper rejection, truthful USB rollback feedback, priority overflow, legacy queue upgrade, change debounce, opt-in user notices, removable-volume write detection and removable-storage policy apply/narrow/rollback/conflict in a sandbox key; special control: order matching by user, offline expiry and 409 pause, exclusions, CPU throttle, encrypted spool with size/age limits, abandoned-recording journal entry, recordings/watch-activity requests against a loopback stub (200/409/422/500); server sessions: scope matching, session-id persistence across restart, refusal pause, kind-tagged spool survives restart, login-before-frame delivery gating, session-frames/session-activity/sessions request shapes with refused handling against a loopback stub, "
                + screenCapture
        );
    }
    finally
    {
        SqliteConnection.ClearAllPools();
        Directory.Delete(folder, true);
    }
    return;
}
if (args.Contains("--test-notice"))
{
    // Administrator check on a workstation: shows one short notice in the active console session.
    Environment.SetEnvironmentVariable("DLP_USER_NOTICES_ENABLED", "true");
    bool shown = UserNotice.Show("University DLP", "Проверка уведомлений агента. Это сообщение закроется автоматически.", 4);
    Console.WriteLine(
        shown ? "PASS: notice sent to the active console session" : "FAIL: no active console session or the message API refused the request"
    );
    Environment.ExitCode = shown ? 0 : 1;
    return;
}
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "University DLP Agent");
builder.Services.AddHostedService<AgentWorker>();
await builder.Build().RunAsync();

record AgentIdentity(string endpoint_id, string agent_token);

record Telemetry(string event_id, string event_type, string occurred_at, string username, JsonElement details);

sealed class DurableQueue
{
    readonly string connectionString;
    readonly int limit;
    readonly object gate = new();
    public long Dropped { get; private set; }

    /// <summary>User of the interactive session at the time of the event. The watcher APIs do not identify the
    /// initiating process, so this is the logged-on user, never the service account and never a proven actor.</summary>
    public Func<string>? UserProvider { get; set; }

    public DurableQueue(string path, int maxEvents = 10000)
    {
        connectionString = new SqliteConnectionStringBuilder { DataSource = path }.ToString();
        limit = maxEvents;
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText =
            "PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,payload BLOB NOT NULL,priority INTEGER NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL); INSERT OR IGNORE INTO counters VALUES('dropped',0);";
        cmd.ExecuteNonQuery();
        // Queue files created by agent 0.2.1 have no priority column.
        cmd.CommandText = "SELECT COUNT(*) FROM pragma_table_info('events') WHERE name='priority'";
        if (Convert.ToInt64(cmd.ExecuteScalar()) == 0)
        {
            cmd.CommandText = "ALTER TABLE events ADD COLUMN priority INTEGER NOT NULL DEFAULT 0";
            cmd.ExecuteNonQuery();
        }
        cmd.CommandText = "SELECT value FROM counters WHERE name='dropped'";
        Dropped = Convert.ToInt64(cmd.ExecuteScalar());
    }

    SqliteConnection Open()
    {
        var c = new SqliteConnection(connectionString);
        c.Open();
        return c;
    }

    /// <summary>2: agent errors and USB observations; 1: content inspection results; 0: routine file notifications.</summary>
    public static int DefaultPriority(string type) =>
        type.StartsWith("agent.") || type.StartsWith("usb.") ? 2
        : type.StartsWith("file.inspect") ? 1
        : 0;

    public void Add(string type, object details, int? priority = null)
    {
        lock (gate)
        {
            var e = new Telemetry(
                Guid.NewGuid().ToString(),
                type,
                DateTimeOffset.UtcNow.ToString("O"),
                UserProvider?.Invoke() ?? "",
                JsonSerializer.SerializeToElement(details)
            );
            int rank = priority ?? DefaultPriority(type);
            var bytes = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(e), null, DataProtectionScope.LocalMachine);
            using var c = Open();
            using var t = c.BeginTransaction();
            using var cmd = c.CreateCommand();
            cmd.Transaction = t;
            cmd.CommandText = "SELECT COUNT(*) FROM events";
            var count = Convert.ToInt64(cmd.ExecuteScalar());
            if (count >= limit)
            {
                // Documented overflow policy: the oldest event of the lowest priority goes first. A new event that
                // ranks below everything already queued is the one that is dropped. Every drop is counted.
                cmd.CommandText = "SELECT MIN(priority) FROM events";
                bool dropIncoming = Convert.ToInt32(cmd.ExecuteScalar()) > rank;
                cmd.CommandText =
                    (dropIncoming ? "" : "DELETE FROM events WHERE seq=(SELECT seq FROM events ORDER BY priority ASC, seq ASC LIMIT 1); ")
                    + "UPDATE counters SET value=value+1 WHERE name='dropped';";
                cmd.ExecuteNonQuery();
                Dropped++;
                if (dropIncoming)
                {
                    t.Commit();
                    return;
                }
            }
            cmd.CommandText = "INSERT INTO events(id,payload,priority) VALUES($id,$payload,$priority)";
            cmd.Parameters.AddWithValue("$id", e.event_id);
            cmd.Parameters.AddWithValue("$payload", bytes);
            cmd.Parameters.AddWithValue("$priority", rank);
            cmd.ExecuteNonQuery();
            t.Commit();
        }
    }

    public List<Telemetry> Read(int count)
    {
        lock (gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT payload FROM events ORDER BY seq LIMIT $count";
            cmd.Parameters.AddWithValue("$count", count);
            using var reader = cmd.ExecuteReader();
            var result = new List<Telemetry>();
            while (reader.Read())
                result.Add(
                    JsonSerializer.Deserialize<Telemetry>(
                        ProtectedData.Unprotect((byte[])reader[0], null, DataProtectionScope.LocalMachine)
                    )!
                );
            return result;
        }
    }

    public void Ack(IEnumerable<string> ids)
    {
        lock (gate)
        {
            using var c = Open();
            using var t = c.BeginTransaction();
            foreach (var id in ids)
            {
                using var cmd = c.CreateCommand();
                cmd.Transaction = t;
                cmd.CommandText = "DELETE FROM events WHERE id=$id";
                cmd.Parameters.AddWithValue("$id", id);
                cmd.ExecuteNonQuery();
            }
            t.Commit();
        }
    }
}

sealed class AgentWorker : BackgroundService
{
    readonly ILogger<AgentWorker> log;
    readonly List<FileSystemWatcher> watchers = [];
    ManagementEventWatcher? usb;

    public AgentWorker(ILogger<AgentWorker> logger)
    {
        log = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        string agentVersion = typeof(AgentWorker).Assembly.GetName().Version?.ToString(3) ?? "unknown";
        var root =
            Environment.GetEnvironmentVariable("DLP_AGENT_DATA")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "UniversityDlp");
        Directory.CreateDirectory(root);
        var server = Environment.GetEnvironmentVariable("DLP_SERVER_URL") ?? throw new InvalidOperationException("Set DLP_SERVER_URL");
        var uri = new Uri(server);
        if (uri.Scheme != "https" && !(uri.IsLoopback && uri.Scheme == "http"))
            throw new InvalidOperationException("HTTPS required for non-loopback server");
        using var client = new HttpClient { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(30) };
        var queue = new DurableQueue(Path.Combine(root, "queue.db"));
        var pollSeconds = int.TryParse(Environment.GetEnvironmentVariable("DLP_POLL_SECONDS"), out var poll)
            ? Math.Clamp(poll, 5, 300)
            : 60;
        var identityPath = Path.Combine(root, "identity.bin");
        var pendingPath = Path.Combine(root, "pending-enrollment.bin");
        var policyPath = Path.Combine(root, "policy.bin");
        string sessionUser = InteractiveUser();
        queue.UserProvider = () => sessionUser;
        var debouncer = new ChangeDebouncer();
        // Removable volumes attached right now: a scanner for written files plus what is known about the medium.
        var removable = new ConcurrentDictionary<string, (RemovableVolumeScanner Scanner, Dictionary<string, object> Device)>(
            StringComparer.OrdinalIgnoreCase
        );
        void TrackVolume(string volume, Dictionary<string, object> device)
        {
            string key = volume.TrimEnd('\\') + "\\";
            removable[key] = (new RemovableVolumeScanner(key), device);
        }
        (RemovableVolumeScanner Scanner, Dictionary<string, object> Device)? VolumeOf(string path)
        {
            foreach (var item in removable)
                if (path.StartsWith(item.Key, StringComparison.OrdinalIgnoreCase))
                    return item.Value;
            return null;
        }
        static void AddMedium(Dictionary<string, object?> details, Dictionary<string, object> device)
        {
            details["removable"] = true;
            foreach (string name in new[] { "serial", "model", "pnp_device_id", "transport", "lab_volume" })
                if (device.TryGetValue(name, out var value))
                    details[name] = value;
        }
        AgentIdentity? identity = null;
        if (File.Exists(identityPath))
        {
            try
            {
                identity = JsonSerializer.Deserialize<AgentIdentity>(
                    ProtectedData.Unprotect(File.ReadAllBytes(identityPath), null, DataProtectionScope.LocalMachine)
                );
            }
            catch (Exception ex) when (ex is CryptographicException or JsonException)
            {
                log.LogError("Stored agent identity is unreadable; a new enrollment token is required");
            }
        }
        JsonElement[] policies = [];
        if (File.Exists(policyPath))
        {
            try
            {
                policies =
                    JsonSerializer.Deserialize<JsonElement[]>(
                        ProtectedData.Unprotect(File.ReadAllBytes(policyPath), null, DataProtectionScope.LocalMachine)
                    ) ?? [];
            }
            catch (CryptographicException)
            {
                log.LogError("Policy integrity check failed; refusing altered policy cache");
                queue.Add("agent.policy_error", new { reason = "cache_integrity" });
            }
        }
        // Special control (WT-08): the orders are cached like the policies, so they survive a restart and loss of
        // connection, and an order past its term is dropped here without any word from the server.
        var watchState = new WatchState(root, DateTimeOffset.UtcNow);
        // Server logon sessions (7.17): the session policy and the session ids are cached the same way, so
        // recording of an administrator's session continues across a restart and a loss of connection.
        var sessionState = new SessionState(root, DateTimeOffset.UtcNow);
        var watchSpool = new WatchSpool(root);
        bool canWatch = WatchSupervisor.Available;
        // WT-03 / PV: an extra frame at the moment the agent itself sees a policy match or a removable medium,
        // for whichever recording is in force (a special-control order or a server session).
        void WatchFrame(string trigger)
        {
            if (watchState.Orders.Length > 0 || sessionState.Policy != null)
                watchSpool.Signal(trigger);
        }
        bool Observe(string channel) => policies.Any(p => p.GetProperty("channel").GetString() == channel);
        var inspectionQueue = Channel.CreateBounded<(string type, string path)>(
            new BoundedChannelOptions(200)
            {
                FullMode = BoundedChannelFullMode.Wait,
                SingleReader = true,
                SingleWriter = false,
            }
        );
        var approvedRoots = (Environment.GetEnvironmentVariable("DLP_WATCH_DIRECTORIES") ?? "")
            .Split(';', StringSplitOptions.RemoveEmptyEntries)
            .Select(Path.GetFullPath)
            .ToArray();
        var inspectionTask = Task.Run(
            async () =>
            {
                await foreach (var item in inspectionQueue.Reader.ReadAllAsync(stoppingToken))
                {
                    if (
                        !policies.Any(p =>
                            p.GetProperty("channel").GetString() == "file"
                            && p.TryGetProperty("inspect_content", out var consent)
                            && consent.GetBoolean()
                        )
                    )
                    {
                        debouncer.EndInspection(item.path);
                        continue;
                    }
                    try
                    {
                        // Inspect the settled content once: wait (bounded) until the writer has been quiet for a moment.
                        for (int waited = 0; waited < 20 && debouncer.QuietFor(item.path, Environment.TickCount64) < 700; waited++)
                            await Task.Delay(250, stoppingToken);
                        debouncer.EndInspection(item.path);
                        // Content may be read only inside the directories chosen at installation and on attached removable volumes.
                        if (!ApprovedPath(item.path, approvedRoots.Concat(removable.Keys).ToArray()))
                        {
                            queue.Add(
                                "file.inspection_failed",
                                new
                                {
                                    path = item.path,
                                    inspection_status = "not_inspected",
                                    reason = "outside_scope_or_reparse_point",
                                }
                            );
                            continue;
                        }
                        var result = await ContentInspection.InspectIsolated(item.path, stoppingToken);
                        var status = result.GetProperty("status").GetString();
                        var classifications =
                            status == "inspected" ? ContentInspection.Classify(result.GetProperty("text").GetString() ?? "") : [];
                        var ruleMatches = new List<object>();
                        var ruleErrors = new List<string>();
                        if (status == "inspected")
                        {
                            string content = result.GetProperty("text").GetString() ?? "";
                            foreach (
                                var policy in policies.Where(p =>
                                    p.GetProperty("channel").GetString() == "file"
                                    && p.TryGetProperty("inspect_content", out var consent)
                                    && consent.GetBoolean()
                                )
                            )
                            {
                                string condition = policy.GetProperty("condition").GetString() ?? "";
                                string value = policy.GetProperty("value").GetString() ?? "";
                                bool matched = false;
                                if (condition == "keyword")
                                    matched = value
                                        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                                        .Any(term => content.Contains(term, StringComparison.OrdinalIgnoreCase));
                                if (condition == "regex")
                                    try
                                    {
                                        matched = System.Text.RegularExpressions.Regex.IsMatch(
                                            content,
                                            value,
                                            System.Text.RegularExpressions.RegexOptions.IgnoreCase,
                                            TimeSpan.FromMilliseconds(30)
                                        );
                                    }
                                    catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
                                    {
                                        ruleErrors.Add("timeout");
                                    }
                                    catch (ArgumentException)
                                    {
                                        ruleErrors.Add("invalid_regex");
                                    }
                                if (matched)
                                    ruleMatches.Add(
                                        new
                                        {
                                            policy_id = policy.GetProperty("id").GetString(),
                                            version = policy.GetProperty("version").GetInt32(),
                                        }
                                    );
                            }
                        }
                        var inspected = new Dictionary<string, object?>
                        {
                            ["path"] = item.path,
                            ["inspection_status"] = ruleErrors.Count > 0 ? "not_inspected" : status,
                            ["classifications"] = classifications,
                            ["local_rule_matches"] = ruleMatches,
                            ["rule_errors"] = ruleErrors,
                            ["enforcement_status"] = "audit",
                            ["reason"] = result.GetProperty("reason").GetString(),
                        };
                        if (VolumeOf(item.path) is { } medium)
                            AddMedium(inspected, medium.Device);
                        queue.Add("file.inspected", inspected, classifications.Count > 0 || ruleMatches.Count > 0 ? 2 : 1);
                        if (ruleMatches.Count > 0)
                            WatchFrame("policy");
                    }
                    catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
                    {
                        debouncer.EndInspection(item.path);
                        queue.Add(
                            "file.inspection_failed",
                            new
                            {
                                path = item.path,
                                inspection_status = "not_inspected",
                                reason = ex.GetType().Name,
                            }
                        );
                    }
                }
            },
            stoppingToken
        );
        var directories = (Environment.GetEnvironmentVariable("DLP_WATCH_DIRECTORIES") ?? "").Split(
            ';',
            StringSplitOptions.RemoveEmptyEntries
        );
        foreach (var directory in directories)
        {
            if (!Directory.Exists(directory))
            {
                log.LogWarning("Configured directory does not exist");
                continue;
            }
            var watcher = new FileSystemWatcher(directory)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
            };
            void Emit(string type, string path)
            {
                if (!Observe("file"))
                    return;
                // Writing a file also changes its parent directory; a directory is not a document to report or inspect.
                if (type != "file.deleted" && Directory.Exists(path))
                    return;
                // A save raises several Changed notifications: report the burst once and inspect the file once.
                if (debouncer.ShouldReport(type, path, Environment.TickCount64))
                    queue.Add(
                        type,
                        new
                        {
                            path,
                            inspection_status = "not_inspected",
                            enforcement_status = "audit",
                        }
                    );
                if (type != "file.deleted" && debouncer.TryBeginInspection(path) && !inspectionQueue.Writer.TryWrite((type, path)))
                {
                    debouncer.EndInspection(path);
                    queue.Add("agent.inspection_overflow", new { inspection_status = "not_inspected", reason = "inspection_queue_full" });
                }
            }
            watcher.Created += (_, e) => Emit("file.created", e.FullPath);
            watcher.Changed += (_, e) => Emit("file.modified", e.FullPath);
            watcher.Deleted += (_, e) => Emit("file.deleted", e.FullPath);
            watcher.Renamed += (_, e) =>
            {
                if (Observe("file"))
                    queue.Add(
                        "file.renamed",
                        new
                        {
                            path = e.FullPath,
                            old_path = e.OldFullPath,
                            enforcement_status = "audit",
                        }
                    );
            };
            watcher.Error += (_, _) => queue.Add("agent.watcher_error", new { reason = "filesystem_watcher_overflow" });
            watcher.EnableRaisingEvents = true;
            watchers.Add(watcher);
        }
        try
        {
            var removableVolumes = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
            foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable))
            {
                removableVolumes.TryAdd(d.Name.TrimEnd('\\'), 0);
                TrackVolume(d.Name, UsbControl.Inventory(d.Name));
            }
            usb = new ManagementEventWatcher(
                new WqlEventQuery("SELECT * FROM Win32_VolumeChangeEvent WHERE EventType = 2 OR EventType = 3")
            );
            usb.EventArrived += (_, e) =>
            {
                string driveName = e.NewEvent["DriveName"]?.ToString() ?? "";
                bool connected = Convert.ToInt32(e.NewEvent["EventType"]) == 2;
                if (!connected)
                {
                    removable.TryRemove(driveName.TrimEnd('\\') + "\\", out var detached);
                    if (removableVolumes.TryRemove(driveName.TrimEnd('\\'), out var removed) && Observe("usb"))
                        queue.Add(
                            "usb.volume_removed",
                            new
                            {
                                path = driveName,
                                enforcement_status = "audit",
                                transport = "unknown",
                            }
                        );
                    return;
                }
                var drive = DriveInfo.GetDrives().FirstOrDefault(d => d.Name.TrimEnd('\\') == driveName.TrimEnd('\\'));
                if (drive?.DriveType != DriveType.Removable)
                    return;
                removableVolumes.TryAdd(driveName.TrimEnd('\\'), 0);
                var inventory = UsbControl.Inventory(driveName);
                // Files written to the volume are watched whether or not a USB rule is assigned; a file rule decides.
                TrackVolume(driveName, inventory);
                // Under special control the connection is a moment to record even when no USB rule reports it.
                WatchFrame("media");
                // Removable volume is an observation; transport/serial/trust are not inferred.
                if (Observe("usb"))
                    queue.Add("usb.volume_connected", inventory);
            };
            usb.Start();
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException)
        {
            log.LogWarning("Volume observation unavailable");
            usb?.Dispose();
            usb = null;
            queue.Add("agent.capability_error", new { channel = "usb" });
        }
        // Laboratory only: listed directories stand in for removable volumes so the pipeline can be exercised
        // without hardware ("C:\lab\stick=SERIAL;C:\lab\unknown"). Ignored when running as a Windows service;
        // every event from such a directory carries lab_volume=true.
        if (!Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService())
            foreach (
                var entry in (Environment.GetEnvironmentVariable("DLP_LAB_REMOVABLE_ROOTS") ?? "").Split(
                    ';',
                    StringSplitOptions.RemoveEmptyEntries
                )
            )
            {
                var parts = entry.Split('=', 2);
                string directory = Path.GetFullPath(parts[0]);
                if (!Directory.Exists(directory))
                    continue;
                var device = new Dictionary<string, object>
                {
                    { "path", directory },
                    { "device_type", "removable_storage" },
                    { "transport", "lab" },
                    { "lab_volume", true },
                };
                if (parts.Length == 2 && parts[1].Length > 0)
                    device["serial"] = parts[1];
                TrackVolume(directory, device);
            }
        int scanSeconds = int.TryParse(Environment.GetEnvironmentVariable("DLP_REMOVABLE_SCAN_SECONDS"), out var scan)
            ? Math.Clamp(scan, 2, 60)
            : 5;
        var removableTask = Task.Run(
            async () =>
            {
                var limitReported = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                while (!stoppingToken.IsCancellationRequested)
                {
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(scanSeconds), stoppingToken);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    if (!Observe("file"))
                        continue;
                    bool inspect = policies.Any(p =>
                        p.GetProperty("channel").GetString() == "file"
                        && p.TryGetProperty("inspect_content", out var consent)
                        && consent.GetBoolean()
                    );
                    foreach (var volume in removable.Values)
                    {
                        try
                        {
                            foreach (var change in volume.Scanner.Scan().Take(500))
                            {
                                var written = new Dictionary<string, object?>
                                {
                                    ["path"] = change.Path,
                                    ["operation"] = change.Operation,
                                    ["size"] = change.Size,
                                    ["inspection_status"] = "not_inspected",
                                    ["enforcement_status"] = "audit",
                                };
                                AddMedium(written, volume.Device);
                                queue.Add("file.removable_write", written, 2);
                                if (
                                    inspect
                                    && debouncer.TryBeginInspection(change.Path)
                                    && !inspectionQueue.Writer.TryWrite(("file.removable_write", change.Path))
                                )
                                {
                                    debouncer.EndInspection(change.Path);
                                    queue.Add(
                                        "agent.inspection_overflow",
                                        new { inspection_status = "not_inspected", reason = "inspection_queue_full" }
                                    );
                                }
                            }
                            if (volume.Scanner.Truncated && limitReported.Add(volume.Scanner.Root))
                                queue.Add(
                                    "agent.capability_error",
                                    new
                                    {
                                        channel = "file",
                                        reason = "removable_scan_limit",
                                        path = volume.Scanner.Root,
                                    }
                                );
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                    }
                }
            },
            stoppingToken
        );
        // Recording runs beside the event delivery: uploads have their own connection, helpers their own supervision.
        using var watchClient = new HttpClient { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(30) };
        using var sessionClient = new HttpClient { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(30) };
        var router = new SpoolRouter(watchState, sessionState);
        var sessionHeartbeat = TimeSpan.FromSeconds(pollSeconds);
        Task[] watchTasks = canWatch
            ?
            [
                Task.Run(() => new WatchUploader(watchClient, watchSpool, router, () => identity?.agent_token, queue, log).Run(stoppingToken)),
                Task.Run(() => new WatchSupervisor(root, watchState, sessionState, watchSpool, queue, log).Run(stoppingToken)),
                // The login of an administrator reaches the server on its own connection, before any frame of that session.
                Task.Run(() => new SessionReporter(sessionClient, sessionState, watchSpool, () => identity?.agent_token, log).Run(sessionHeartbeat, stoppingToken)),
            ]
            : [];
        int backoff = 5;
        long reportedDrops = queue.Dropped;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    sessionUser = InteractiveUser();
                    debouncer.Forget(60000, Environment.TickCount64);
                    if (identity is null)
                    {
                        var enrollmentToken =
                            Environment.GetEnvironmentVariable("DLP_ENROLLMENT_TOKEN")
                            ?? throw new InvalidOperationException("Set DLP_ENROLLMENT_TOKEN for enrollment");
                        string clientKey;
                        if (File.Exists(pendingPath))
                            clientKey = Encoding.UTF8.GetString(
                                ProtectedData.Unprotect(File.ReadAllBytes(pendingPath), null, DataProtectionScope.LocalMachine)
                            );
                        else
                        {
                            clientKey = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
                            AtomicWrite(
                                pendingPath,
                                ProtectedData.Protect(Encoding.UTF8.GetBytes(clientKey), null, DataProtectionScope.LocalMachine)
                            );
                        }
                        var enrollment = await client.PostAsJsonAsync(
                            "api/v1/agents/enroll",
                            new
                            {
                                token = enrollmentToken,
                                agent_key = clientKey,
                                hostname = Environment.MachineName,
                                username = sessionUser,
                                os = Environment.OSVersion.VersionString,
                                agent_version = agentVersion,
                            },
                            stoppingToken
                        );
                        enrollment.EnsureSuccessStatusCode();
                        identity =
                            await enrollment.Content.ReadFromJsonAsync<AgentIdentity>(stoppingToken)
                            ?? throw new InvalidOperationException("Empty enrollment response");
                        AtomicWrite(
                            identityPath,
                            ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(identity), null, DataProtectionScope.LocalMachine)
                        );
                        if (File.Exists(pendingPath))
                            File.Delete(pendingPath);
                        Environment.SetEnvironmentVariable("DLP_ENROLLMENT_TOKEN", null);
                    }
                    client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", identity.agent_token);
                    try
                    {
                        await UpdateClient.Check(client, root, stoppingToken);
                    }
                    catch (Exception ex) when (ex is CryptographicException or JsonException or IOException)
                    {
                        queue.Add("agent.update_failed", new { reason = ex.GetType().Name });
                    }
                    var policyResponse = await client.GetAsync("api/v1/agents/policy", stoppingToken);
                    policyResponse.EnsureSuccessStatusCode();
                    using var policyDoc = JsonDocument.Parse(await policyResponse.Content.ReadAsStringAsync(stoppingToken));
                    policies = policyDoc.RootElement.GetProperty("policies").EnumerateArray().Select(p => p.Clone()).ToArray();
                    string usbState = "unsupported",
                        usbErrorReason = "";
                    try
                    {
                        usbState = UsbControl.Apply(policies, root);
                    }
                    catch (Exception ex)
                        when (ex
                                is UnauthorizedAccessException
                                    or IOException
                                    or CryptographicException
                                    or System.Security.SecurityException
                        )
                    {
                        usbState = "failed";
                        usbErrorReason = ex.GetType().Name;
                    }
                    if (usbState is "failed" or "conflict" or "restore_required")
                        queue.Add(
                            "agent.enforcement_failed",
                            new
                            {
                                mechanism = "windows.removable_storage.deny_write",
                                state = usbState,
                                reason = string.IsNullOrEmpty(usbErrorReason) ? usbState : usbErrorReason,
                            }
                        );
                    AtomicWrite(
                        policyPath,
                        ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(policies), null, DataProtectionScope.LocalMachine)
                    );
                    // An order that is no longer in the reply stops being recorded; a server without special control sends no list.
                    watchState.Replace(
                        policyDoc.RootElement.TryGetProperty("watch", out var watchOrders) ? WatchOrders.Parse(watchOrders) : [],
                        DateTimeOffset.UtcNow
                    );
                    // The server-session policy is cached too; null (not a protected server, or recording off) ends any session recording.
                    sessionState.SetPolicy(
                        policyDoc.RootElement.TryGetProperty("sessions", out var sessionsPolicy)
                            ? SessionPolicy.Parse(sessionsPolicy)
                            : null,
                        DateTimeOffset.UtcNow
                    );
                    var state = policies.ToDictionary(
                        p => p.GetProperty("id").GetString()!,
                        p => new
                        {
                            version = p.GetProperty("version").GetInt32(),
                            status = PolicyFeedback.Status(p, usbState),
                            note = "Configuration is not proof of a prevented operation",
                        }
                    );
                    var capabilities = new List<string>();
                    if (usb != null)
                        capabilities.Add("usb.audit");
                    if (watchers.Count > 0)
                    {
                        capabilities.Add("file.audit");
                        capabilities.Add("file.classification");
                    }
                    if (Environment.GetEnvironmentVariable("DLP_USB_ENFORCEMENT_ENABLED") == "true")
                        capabilities.Add("usb.policy");
                    if (UserNotice.Enabled)
                        capabilities.Add("user.notice");
                    if (usb != null || !removable.IsEmpty)
                        capabilities.Add("removable.write.audit");
                    if (canWatch)
                    {
                        capabilities.Add("watch.screen");
                        capabilities.Add("session.screen");
                    }
                    var heartbeat = await client.PostAsJsonAsync(
                        "api/v1/agents/heartbeat",
                        new
                        {
                            username = sessionUser,
                            agent_version = agentVersion,
                            policy_state = state,
                            capabilities,
                        },
                        stoppingToken
                    );
                    heartbeat.EnsureSuccessStatusCode();
                    string updateStatus = Path.Combine(root, "update-status.json");
                    if (File.Exists(updateStatus))
                    {
                        using var report = JsonDocument.Parse(await File.ReadAllTextAsync(updateStatus, stoppingToken));
                        var reported = await client.PostAsJsonAsync("api/v1/agents/update-status", report.RootElement, stoppingToken);
                        if (reported.IsSuccessStatusCode)
                            File.Delete(updateStatus);
                    }
                    if (queue.Dropped > reportedDrops)
                    {
                        log.LogWarning("Queue overflow: {Count} oldest events dropped", queue.Dropped - reportedDrops);
                        reportedDrops = queue.Dropped;
                        queue.Add("agent.queue_overflow", new { dropped_total = queue.Dropped });
                    }
                    for (int n = 0; n < 10; n++)
                    {
                        var batch = queue.Read(100);
                        if (batch.Count == 0)
                            break;
                        var response = await client.PostAsJsonAsync("api/v1/agents/events:batch", new { events = batch }, stoppingToken);
                        response.EnsureSuccessStatusCode();
                        using var ack = JsonDocument.Parse(await response.Content.ReadAsStringAsync(stoppingToken));
                        var ids = ack
                            .RootElement.GetProperty("accepted")
                            .EnumerateArray()
                            .Concat(ack.RootElement.GetProperty("duplicates").EnumerateArray())
                            .Select(x => x.GetString()!)
                            .ToHashSet();
                        queue.Ack(batch.Where(e => ids.Contains(e.event_id)).Select(e => e.event_id));
                        // Policies with «уведомлять пользователя» return a short notice; it is shown only after local opt-in.
                        if (ack.RootElement.TryGetProperty("notices", out var notices) && notices.ValueKind == JsonValueKind.Array)
                            foreach (var notice in notices.EnumerateArray())
                                UserNotice.Show(
                                    notice.TryGetProperty("title", out var title) ? title.GetString() ?? "" : "",
                                    notice.TryGetProperty("text", out var text) ? text.GetString() ?? "" : ""
                                );
                    }
                    backoff = 5;
                    log.LogInformation("Heartbeat and queue sync successful at {Time}", DateTimeOffset.UtcNow);
                    await Task.Delay(TimeSpan.FromSeconds(pollSeconds), stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    // A failed cycle (network, malformed reply, local I/O, missing token) is retried with backoff.
                    // The service never exits because of one bad response; details that could hold secrets are not logged.
                    log.LogWarning(
                        "Server sync failed ({Type}); retry in {Seconds}s",
                        ex is InvalidOperationException ? ex.Message : ex.GetType().Name,
                        backoff
                    );
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(backoff), stoppingToken);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    backoff = Math.Min(backoff * 2, 300);
                }
            }
        }
        finally
        {
            inspectionQueue.Writer.TryComplete();
            foreach (var w in watchers)
                w.Dispose();
            usb?.Stop();
            usb?.Dispose();
            try
            {
                await inspectionTask;
            }
            catch (OperationCanceledException) { }
            try
            {
                await removableTask;
            }
            catch (OperationCanceledException) { }
            // The supervisor ends the capture helpers before the agent process goes away.
            await Task.WhenAll(watchTasks);
        }
    }

    static void AtomicWrite(string path, byte[] bytes)
    {
        File.WriteAllBytes(path + ".tmp", bytes);
        File.Move(path + ".tmp", path, true);
    }

    static string InteractiveUser()
    {
        try
        {
            using var search = new ManagementObjectSearcher("SELECT UserName FROM Win32_ComputerSystem");
            using var results = search.Get();
            foreach (ManagementObject computer in results)
                using (computer)
                    return computer["UserName"]?.ToString() ?? "";
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException) { }
        return "";
    }

    static bool ApprovedPath(string path, string[] roots)
    {
        string full = Path.GetFullPath(path);
        var root = roots.FirstOrDefault(r =>
            full.StartsWith(r.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
        );
        if (root == null)
            return false;
        if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0)
            return false;
        for (var directory = new FileInfo(full).Directory; directory != null; directory = directory.Parent)
        {
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                return false;
            if (
                string.Equals(
                    directory.FullName.TrimEnd(Path.DirectorySeparatorChar),
                    root.TrimEnd(Path.DirectorySeparatorChar),
                    StringComparison.OrdinalIgnoreCase
                )
            )
                return true;
        }
        return false;
    }
}
