using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Data.Sqlite;

/// <summary>
/// Search for protected data at rest (ТЗ 2.1, DS-01 … DS-03). The server names the places (all local disks, folders,
/// network shares) and when to look; the agent walks them at low priority, pauses while the person works at the
/// computer, inspects each document, archive, picture and key file the way it inspects a file written to a removable
/// medium, and reports where something was found, who owns the file and who may read it — never its content.
///
/// A file not changed since the last scan is not read again: its result is kept in a small index on this computer.
/// Cloud placeholders (OneDrive files not on the disk), links and system folders are left out.
/// </summary>
sealed class DiscoveryScanner
{
    public sealed record TaskInfo(string Id, string Name, string[] Paths, string Schedule, int Weekday, int Hour, int IdleMinutes, string RunNowAt, string UpdatedAt);

    public sealed record Finding(
        string path,
        long size,
        string modified_at,
        string owner,
        string[] readers,
        bool open_to_all,
        string format,
        object[] classifications,
        string[] key_containers
    );

    /// <summary>Kinds of file worth reading; inside, the type is told by the bytes.</summary>
    static readonly HashSet<string> Candidates = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".csv", ".log", ".json", ".xml", ".html", ".htm", ".md", ".sql",
        ".pdf", ".rtf", ".doc", ".docx", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".odt", ".ods", ".odp",
        ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz",
        ".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp", ".webp", ".heic",
        ".p12", ".pfx", ".jks", ".pem", ".key", ".ppk", ".cer",
    };

    /// <summary>Folders of Windows and programs: no documents of people live there.</summary>
    static readonly string[] SkippedFolders =
    [
        @"\Windows\",
        @"\Program Files\",
        @"\Program Files (x86)\",
        @"\ProgramData\",
        @"\$Recycle.Bin\",
        @"\System Volume Information\",
        @"\AppData\Local\Microsoft\",
        @"\AppData\Local\Packages\",
        @"\AppData\Local\Temp\",
        @"\node_modules\",
        @"\.git\",
    ];

    const FileAttributes RecallOnDataAccess = (FileAttributes)0x00400000;
    const FileAttributes RecallOnOpen = (FileAttributes)0x00040000;
    const long MaxDocument = DocumentReader.MaxDocumentBytes;
    const long MaxArchive = 200L * 1024 * 1024;

    readonly string root;
    readonly Func<TimeSpan?> userIdle;
    readonly Func<string, CancellationToken, Task<JsonElement>> inspect;
    readonly string indexPath;

    public DiscoveryScanner(string root, Func<TimeSpan?>? userIdle = null, Func<string, CancellationToken, Task<JsonElement>>? inspect = null)
    {
        this.root = root;
        this.userIdle = userIdle ?? UserIdle;
        this.inspect = inspect ?? ((path, token) => ContentInspection.InspectIsolated(path, token, lowPriority: true));
        indexPath = Path.Combine(root, "discovery-index.db");
    }

    public static TaskInfo[] Parse(JsonElement answer)
    {
        if (!answer.TryGetProperty("discovery", out var list) || list.ValueKind != JsonValueKind.Array)
            return [];
        string Text(JsonElement item, string name) => item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : "";
        int Number(JsonElement item, string name) => item.TryGetProperty(name, out var value) && value.TryGetInt32(out int n) ? n : 0;
        return list.EnumerateArray()
            .Select(item => new TaskInfo(
                Text(item, "id"),
                Text(item, "name"),
                item.TryGetProperty("paths", out var paths) && paths.ValueKind == JsonValueKind.Array
                    ? paths.EnumerateArray().Select(p => p.GetString() ?? "").Where(p => p.Length > 0).ToArray()
                    : [],
                Text(item, "schedule"),
                Number(item, "weekday"),
                Number(item, "hour"),
                Number(item, "idle_minutes"),
                Text(item, "run_now_at"),
                Text(item, "updated_at")
            ))
            .Where(t => t.Id.Length > 0)
            .ToArray();
    }

    // ---------------------------------------------------------------- when to run

    /// <summary>
    /// The moment of the slot a task asks for that last passed (local time of the computer), or null when nothing is due:
    /// once — at once; daily — today at the hour; weekly — on the weekday (0 Sunday … 6 Saturday) at the hour.
    /// </summary>
    public static DateTime? LastSlot(TaskInfo task, DateTime localNow)
    {
        var today = localNow.Date.AddHours(task.Hour);
        switch (task.Schedule)
        {
            case "once":
                return DateTime.MinValue;
            case "daily":
                return localNow >= today ? today : today.AddDays(-1);
            case "weekly":
                int back = ((int)localNow.DayOfWeek - task.Weekday + 7) % 7;
                var slot = today.AddDays(-back);
                return localNow >= slot ? slot : slot.AddDays(-7);
        }
        return null;
    }

    /// <summary>Whether a task is due: its slot passed after its last run, or the officer asked to run it now.</summary>
    public static bool Due(TaskInfo task, DateTime localNow, DateTimeOffset? lastStart)
    {
        if (DateTimeOffset.TryParse(task.RunNowAt, out var asked) && (lastStart == null || asked > lastStart))
            return true;
        if (LastSlot(task, localNow) is not { } slot)
            return false;
        if (task.Schedule == "once")
            return lastStart == null;
        return lastStart == null || lastStart.Value.LocalDateTime < slot;
    }

    // ---------------------------------------------------------------- the person at the computer

    [StructLayout(LayoutKind.Sequential)]
    struct LastInput
    {
        public uint Size;
        public uint Time;
    }

    [DllImport("user32.dll")]
    static extern bool GetLastInputInfo(ref LastInput info);

    [DllImport("kernel32.dll")]
    static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", SetLastError = true)]
    static extern bool WTSQuerySessionInformationW(IntPtr server, uint session, int infoClass, out IntPtr buffer, out uint bytes);

    [DllImport("wtsapi32.dll")]
    static extern void WTSFreeMemory(IntPtr memory);

    /// <summary>
    /// How long the person has not touched the keyboard or the mouse; null when it cannot be told. In the session of the
    /// person (the agent as a plain process) Windows says it directly; the service asks Remote Desktop Services about
    /// the console session (WTSSessionInfoEx: last input and current time of that session).
    /// </summary>
    public static TimeSpan? UserIdle()
    {
        try
        {
            if (Environment.ProcessId > 0 && System.Diagnostics.Process.GetCurrentProcess().SessionId != 0)
            {
                var info = new LastInput { Size = (uint)Marshal.SizeOf<LastInput>() };
                if (GetLastInputInfo(ref info))
                    return TimeSpan.FromMilliseconds(unchecked((uint)Environment.TickCount - info.Time));
                return null;
            }
            uint session = WTSGetActiveConsoleSessionId();
            if (session == 0xFFFFFFFF || !WTSQuerySessionInformationW(IntPtr.Zero, session, 25, out var buffer, out uint size))
                return null;
            try
            {
                if (size < 208)
                    return null;
                long lastInput = Marshal.ReadInt64(buffer, 192),
                    current = Marshal.ReadInt64(buffer, 200);
                if (lastInput <= 0 || current <= 0)
                    return null;
                return TimeSpan.FromTicks(Math.Max(0, current - lastInput));
            }
            finally
            {
                WTSFreeMemory(buffer);
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or InvalidOperationException)
        {
            return null;
        }
    }

    // ---------------------------------------------------------------- owner and readers

    static readonly SecurityIdentifier[] Everybody =
    [
        new(WellKnownSidType.WorldSid, null),
        new(WellKnownSidType.AuthenticatedUserSid, null),
        new(WellKnownSidType.BuiltinUsersSid, null),
    ];

    /// <summary>The owner of a file and who may read it (allow rules with read rights).</summary>
    public static (string Owner, string[] Readers, bool OpenToAll) Access(string path)
    {
        try
        {
            var security = new FileInfo(path).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            string owner = Name(security.GetOwner(typeof(SecurityIdentifier)));
            var readers = new List<string>();
            bool open = false;
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow || (rule.FileSystemRights & FileSystemRights.ReadData) == 0)
                    continue;
                var sid = (SecurityIdentifier)rule.IdentityReference;
                // Domain Users (RID 513) of any domain reads as «everybody of the organisation».
                open |= Everybody.Contains(sid) || sid.Value.EndsWith("-513", StringComparison.Ordinal);
                string name = Name(sid);
                if (!readers.Contains(name))
                    readers.Add(name);
            }
            return (owner, readers.Take(50).ToArray(), open);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or InvalidOperationException or PlatformNotSupportedException)
        {
            return ("", [], false);
        }
    }

    static string Name(IdentityReference? identity)
    {
        if (identity == null)
            return "";
        try
        {
            return identity.Translate(typeof(NTAccount)).Value;
        }
        catch (IdentityNotMappedException)
        {
            return identity.Value;
        }
        catch (SystemException)
        {
            return identity.Value;
        }
    }

    // ---------------------------------------------------------------- walking

    /// <summary>The places of a task: every fixed disk for «fixed_drives», the folders and shares named otherwise.</summary>
    public IEnumerable<string> Places(TaskInfo task)
    {
        foreach (string place in task.Paths)
        {
            if (place == "fixed_drives")
            {
                foreach (var drive in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady))
                    yield return drive.RootDirectory.FullName;
            }
            else
                yield return place;
        }
    }

    /// <summary>
    /// The data folder of the agent, and system folders inside a place (a place named on purpose inside one, such as a
    /// folder in Temp, is still walked).
    /// </summary>
    bool Skipped(string place, string path)
    {
        if (path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            return true;
        char slash = Path.DirectorySeparatorChar;
        string inside = slash + path[Math.Min(place.TrimEnd(slash).Length, path.Length)..].TrimStart(slash);
        return SkippedFolders.Any(folder => inside.Contains(folder, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The files of the places worth reading, without links, cloud placeholders and system folders.</summary>
    public IEnumerable<FileInfo> Files(TaskInfo task)
    {
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = true,
            ReturnSpecialDirectories = false,
            AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.Device | RecallOnDataAccess | RecallOnOpen,
        };
        foreach (string place in Places(task))
        {
            if (!Directory.Exists(place))
                continue;
            IEnumerator<string> files;
            try
            {
                files = Directory.EnumerateFiles(place, "*", options).GetEnumerator();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                continue;
            }
            using (files)
                while (true)
                {
                    string path;
                    try
                    {
                        if (!files.MoveNext())
                            break;
                        path = files.Current;
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        break;
                    }
                    if (!Candidates.Contains(Path.GetExtension(path)) || Skipped(place, path))
                        continue;
                    FileInfo info;
                    try
                    {
                        info = new FileInfo(path);
                        if (info.Length == 0 || info.Length > (IsArchiveName(path) ? MaxArchive : MaxDocument))
                            continue;
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        continue;
                    }
                    yield return info;
                }
        }
    }

    static bool IsArchiveName(string path) => Path.GetExtension(path).ToLowerInvariant() is ".zip" or ".rar" or ".7z" or ".tar" or ".gz" or ".tgz" or ".bz2" or ".xz";

    // ---------------------------------------------------------------- the index of files already read

    SqliteConnection OpenIndex()
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = indexPath, Pooling = false }.ToString());
        connection.Open();
        using var create = connection.CreateCommand();
        create.CommandText =
            "CREATE TABLE IF NOT EXISTS files (task TEXT NOT NULL, path TEXT NOT NULL, size INTEGER NOT NULL, modified INTEGER NOT NULL, finding TEXT NOT NULL, PRIMARY KEY (task, path));"
            + "CREATE TABLE IF NOT EXISTS runs (task TEXT NOT NULL PRIMARY KEY, started TEXT NOT NULL);";
        create.ExecuteNonQuery();
        return connection;
    }

    /// <summary>When the task last started on this computer.</summary>
    public DateTimeOffset? LastStart(string task)
    {
        using var connection = OpenIndex();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT started FROM runs WHERE task=$task";
        command.Parameters.AddWithValue("$task", task);
        return command.ExecuteScalar() is string text && DateTimeOffset.TryParse(text, out var started) ? started : null;
    }

    public void Started(string task, DateTimeOffset when)
    {
        using var connection = OpenIndex();
        using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO runs (task, started) VALUES ($task, $started) ON CONFLICT(task) DO UPDATE SET started=$started";
        command.Parameters.AddWithValue("$task", task);
        command.Parameters.AddWithValue("$started", when.ToString("O"));
        command.ExecuteNonQuery();
    }

    public sealed record Progress(long Scanned, long Bytes, long PausedSeconds, string State, string Note);

    /// <summary>How long the scan waits before it looks again whether the person still works.</summary>
    public TimeSpan PauseStep { get; init; } = TimeSpan.FromSeconds(30);

    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentThread();

    [DllImport("kernel32.dll")]
    static extern bool SetThreadPriority(IntPtr thread, int priority);

    /// <summary>
    /// Runs a scan on a thread of its own in the background mode of Windows: the lowest processor, disk and memory
    /// priority, so the person working at the computer does not feel it (DS-03).
    /// </summary>
    public Task<Progress> ScanInBackground(TaskInfo task, Action<Finding> report, CancellationToken token)
    {
        var done = new TaskCompletionSource<Progress>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            const int BackgroundBegin = 0x00010000,
                BackgroundEnd = 0x00020000;
            SetThreadPriority(GetCurrentThread(), BackgroundBegin);
            try
            {
                done.SetResult(Scan(task, report, token));
            }
            catch (Exception ex)
            {
                done.SetException(ex);
            }
            finally
            {
                SetThreadPriority(GetCurrentThread(), BackgroundEnd);
            }
        })
        {
            IsBackground = true,
            Name = "DLP discovery",
            Priority = ThreadPriority.Lowest,
        };
        thread.Start();
        return done.Task;
    }

    /// <summary>
    /// Scans the places of a task, handing each finding to <paramref name="report"/> as it is found. Stops when the
    /// token is cancelled («stopped»); pauses while the person works when the task asks for it.
    /// </summary>
    public Progress Scan(TaskInfo task, Action<Finding> report, CancellationToken token)
    {
        Started(task.Id, DateTimeOffset.UtcNow);
        long scanned = 0,
            bytes = 0,
            paused = 0;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var connection = OpenIndex();
        try
        {
            foreach (var file in Files(task))
            {
                token.ThrowIfCancellationRequested();
                // DS-03: a person at the computer comes first.
                while (task.IdleMinutes > 0 && userIdle() is { } idle && idle < TimeSpan.FromMinutes(task.IdleMinutes))
                {
                    if (token.WaitHandle.WaitOne(PauseStep))
                        token.ThrowIfCancellationRequested();
                    paused += (long)PauseStep.TotalSeconds;
                }
                seen.Add(file.FullName);
                long modified = file.LastWriteTimeUtc.Ticks;
                Finding? finding = null;
                using (var cached = connection.CreateCommand())
                {
                    cached.CommandText = "SELECT finding FROM files WHERE task=$task AND path=$path AND size=$size AND modified=$modified";
                    cached.Parameters.AddWithValue("$task", task.Id);
                    cached.Parameters.AddWithValue("$path", file.FullName);
                    cached.Parameters.AddWithValue("$size", file.Length);
                    cached.Parameters.AddWithValue("$modified", modified);
                    if (cached.ExecuteScalar() is string json)
                    {
                        finding = json.Length > 0 ? JsonSerializer.Deserialize<Finding>(json) : null;
                        if (finding != null)
                        {
                            // Who may read the file can change without the file changing.
                            var (owner, readers, open) = Access(file.FullName);
                            finding = finding with { owner = owner, readers = readers, open_to_all = open };
                            report(finding);
                        }
                        scanned++;
                        continue;
                    }
                }
                var result = inspect(file.FullName, token).GetAwaiter().GetResult();
                scanned++;
                bytes += file.Length;
                var counts = ContentInspection.CountsOf(result);
                if (result.TryGetProperty("status", out var status) && status.GetString() == "inspected")
                    ContentSets.Current.AddMatches(result.TryGetProperty("text", out var text) ? text.GetString() ?? "" : "", counts);
                var keys = ContentInspection.KeyContainersOf(result);
                if (counts.Count > 0)
                {
                    var (owner, readers, open) = Access(file.FullName);
                    finding = new Finding(
                        file.FullName,
                        file.Length,
                        file.LastWriteTimeUtc.ToString("O"),
                        owner,
                        readers,
                        open,
                        result.TryGetProperty("format", out var format) ? format.GetString() ?? "" : "",
                        counts.Where(c => c.Key != ContentInspection.KeyClassifier).Select(c => (object)new { id = c.Key, count = c.Value }).ToArray(),
                        keys
                    );
                    report(finding);
                }
                using (var store = connection.CreateCommand())
                {
                    store.CommandText =
                        "INSERT INTO files (task, path, size, modified, finding) VALUES ($task, $path, $size, $modified, $finding) "
                        + "ON CONFLICT(task, path) DO UPDATE SET size=$size, modified=$modified, finding=$finding";
                    store.Parameters.AddWithValue("$task", task.Id);
                    store.Parameters.AddWithValue("$path", file.FullName);
                    store.Parameters.AddWithValue("$size", file.Length);
                    store.Parameters.AddWithValue("$modified", modified);
                    store.Parameters.AddWithValue("$finding", finding == null ? "" : JsonSerializer.Serialize(finding));
                    store.ExecuteNonQuery();
                }
                // Low priority: a short rest between files keeps the processor and the disk free for the person.
                if (token.WaitHandle.WaitOne(20))
                    token.ThrowIfCancellationRequested();
            }
        }
        catch (OperationCanceledException)
        {
            return new Progress(scanned, bytes, paused, "stopped", "");
        }
        // Files that are gone are forgotten.
        using (var forget = connection.CreateCommand())
        {
            forget.CommandText = "SELECT path FROM files WHERE task=$task";
            forget.Parameters.AddWithValue("$task", task.Id);
            var gone = new List<string>();
            using (var reader = forget.ExecuteReader())
                while (reader.Read())
                    if (!seen.Contains(reader.GetString(0)))
                        gone.Add(reader.GetString(0));
            foreach (string path in gone)
            {
                using var delete = connection.CreateCommand();
                delete.CommandText = "DELETE FROM files WHERE task=$task AND path=$path";
                delete.Parameters.AddWithValue("$task", task.Id);
                delete.Parameters.AddWithValue("$path", path);
                delete.ExecuteNonQuery();
            }
        }
        return new Progress(scanned, bytes, paused, "done", "");
    }
}

/// <summary>
/// Runs the tasks of the search for data at rest when they are due, one at a time, and reports to the server: the start
/// of a run, its findings in batches, its end. A task withdrawn by the server stops the run in progress.
/// </summary>
sealed class DiscoveryRunner
{
    readonly DiscoveryScanner scanner;
    readonly HttpClient client;
    readonly Action<string, object> journal;
    volatile DiscoveryScanner.TaskInfo[] tasks = [];
    CancellationTokenSource? current;
    string? currentTask;

    public DiscoveryRunner(DiscoveryScanner scanner, HttpClient client, Action<string, object> journal)
    {
        this.scanner = scanner;
        this.client = client;
        this.journal = journal;
    }

    /// <summary>The tasks the server gave with the policies; a run of a task no longer given is stopped.</summary>
    public void Update(DiscoveryScanner.TaskInfo[] next)
    {
        tasks = next;
        var running = currentTask;
        var match = next.FirstOrDefault(t => t.Id == running);
        if (running != null && (match == null || match.IdleMinutes < 0))
            current?.Cancel();
    }

    public async Task Loop(CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(20), stop);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            DiscoveryScanner.TaskInfo? due;
            try
            {
                due = tasks.FirstOrDefault(t => DiscoveryScanner.Due(t, DateTime.Now, scanner.LastStart(t.Id)));
            }
            catch (Exception ex) when (ex is SqliteException or IOException)
            {
                continue;
            }
            if (due != null)
                await Run(due, stop);
        }
    }

    async Task Run(DiscoveryScanner.TaskInfo task, CancellationToken stop)
    {
        string runId;
        try
        {
            var started = await client.PostAsJsonAsync("api/v1/agents/discovery/runs", new { task_id = task.Id }, stop);
            if ((int)started.StatusCode is 404 or 409)
            {
                // The task is not for this computer (any more): wait for its next slot.
                scanner.Started(task.Id, DateTimeOffset.UtcNow);
                return;
            }
            started.EnsureSuccessStatusCode();
            using var answer = JsonDocument.Parse(await started.Content.ReadAsStringAsync(stop));
            runId = answer.RootElement.GetProperty("run_id").GetString() ?? "";
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or KeyNotFoundException)
        {
            return; // no server now: tried again soon
        }
        var pending = new List<DiscoveryScanner.Finding>();
        var gate = new object();
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(stop);
        current = cancel;
        currentTask = task.Id;
        async Task<bool> Flush(bool all)
        {
            while (true)
            {
                DiscoveryScanner.Finding[] batch;
                lock (gate)
                {
                    if (pending.Count == 0 || (!all && pending.Count < 50))
                        return true;
                    batch = pending.Take(200).ToArray();
                }
                try
                {
                    var sent = await client.PostAsJsonAsync($"api/v1/agents/discovery/runs/{runId}/findings", new { findings = batch }, CancellationToken.None);
                    if (!sent.IsSuccessStatusCode)
                        return false;
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
                {
                    return false;
                }
                lock (gate)
                    pending.RemoveRange(0, batch.Length);
            }
        }
        var sender = Task.Run(async () =>
        {
            while (!cancel.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(10), cancel.Token);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                await Flush(false);
            }
        });
        DiscoveryScanner.Progress progress;
        try
        {
            progress = await scanner.ScanInBackground(task, finding => { lock (gate) pending.Add(finding); }, cancel.Token);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SqliteException or InvalidOperationException)
        {
            progress = new DiscoveryScanner.Progress(0, 0, 0, "failed", ex.GetType().Name);
        }
        finally
        {
            current = null;
            currentTask = null;
        }
        cancel.Cancel();
        await sender;
        bool delivered = false;
        for (int attempt = 0; attempt < 3 && !(delivered = await Flush(true)); attempt++)
            await Task.Delay(TimeSpan.FromSeconds(5), CancellationToken.None);
        string state = delivered ? progress.State : "failed";
        string note = delivered ? progress.Note : "findings_not_delivered";
        try
        {
            await client.PostAsJsonAsync(
                $"api/v1/agents/discovery/runs/{runId}/finish",
                new { state, files_scanned = progress.Scanned, bytes_scanned = progress.Bytes, paused_seconds = progress.PausedSeconds, note },
                CancellationToken.None
            );
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            journal("agent.discovery_unreported", new { task_id = task.Id, run_id = runId, state });
        }
    }
}
