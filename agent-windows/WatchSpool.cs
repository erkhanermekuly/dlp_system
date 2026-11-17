using System.Globalization;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

/// <summary>
/// What a spool folder records for: a special-control order (docs/special-control.md) or a server logon session
/// (docs/server-sessions.md). The kind is part of the folder name, so after a restart a leftover is still sent
/// to the right endpoint. Id is the order id or the session id, a UUID either way.
/// </summary>
sealed record RecordingRef(string Kind, string Id)
{
    public const string Order = "order";
    public const string Session = "session";

    public string Folder => Kind + "-" + Id;
    public bool IsSession => Kind == Session;

    public static RecordingRef OfOrder(string id) => new(Order, id);

    public static RecordingRef OfSession(string id) => new(Session, id);

    /// <summary>Reads a folder name back into a reference; false for a name no helper of this agent wrote.</summary>
    public static bool TryParse(string folder, out RecordingRef reference)
    {
        foreach (string kind in (string[])[Order, Session])
            if (folder.StartsWith(kind + "-", StringComparison.Ordinal))
            {
                string id = folder[(kind.Length + 1)..];
                if (Guid.TryParseExact(id, "D", out _))
                {
                    reference = new RecordingRef(kind, id);
                    return true;
                }
            }
        reference = null!;
        return false;
    }
}

/// <summary>One thing to record now: its reference plus the settings that decide how (interval, indicator, exclusions).</summary>
sealed record RecordingUnit(RecordingRef Ref, int IntervalSeconds, bool ShowIndicator, WatchExclusions Exclusions);

/// <summary>Fields of a frame that travel with it: the same for an order and a session frame.</summary>
sealed record FrameInfo(
    string frame_id,
    string captured_at,
    string trigger,
    int monitor,
    int monitors,
    string username,
    string process,
    string window_title,
    int width,
    int height
);

/// <summary>One entry of a frame/window journal batch.</summary>
sealed record ActivityItem(string id, string at, string kind, string process, string title);

/// <summary>
/// A copy of a file that left by a controlled channel while a person was under special control (WT-04): written to
/// a removable medium (channel usb) or sent to a site (channel web). destination: the medium or the site.
/// </summary>
sealed record ShadowInfo(string id, string at, string channel, string filename, string destination, string username, string sha256, long size, bool truncated);

/// <summary>
/// The folder through which the capture helper in a user session and the agent exchange everything
/// (the "watch" folder in the agent data directory). Nothing else connects the two processes.
///
///   spool\{kind}-{id}\{ticks}-{frame}.frame     one frame: its fields and the JPEG, DPAPI-protected; written by the helper
///   spool\{kind}-{id}\{ticks}-{uuid}.activity   up to 200 journal entries, DPAPI-protected; written by the helper
///   spool\{kind}-{id}\{ticks}-{uuid}.shadow     a copy of a file that left (WT-04), DPAPI-protected; written by the agent
///   active\{kind}-{id}.{session}                "this session is recording this unit", refreshed by the helper
///   signal-{kind}                               touched by the agent: take a frame now (policy, media) or stop
///
/// In the spool the helper only adds entries and the agent only sends and removes them, so neither waits for
/// the other; the one entry the agent adds itself is the "stopped" of a recording whose helper vanished.
/// Settings travel the other way in watch.bin / sessions.bin. The folder is created readable by LocalSystem,
/// administrators and the account the agent runs under, whatever its parent allows.
/// </summary>
sealed class WatchSpool
{
    public const long MaxBytes = 500L * 1024 * 1024;
    public static readonly TimeSpan MaxAge = TimeSpan.FromDays(7);
    public const int ActivityBatch = 200;

    public sealed record Entry(string Path, RecordingRef Ref, bool Frame, long Ticks, long Length)
    {
        public bool Shadow => Path.EndsWith(".shadow", StringComparison.Ordinal);
    }

    /// <summary>The largest copy of a file kept (WT-04): what is larger is copied up to this size and marked cut.</summary>
    public const int MaxShadowBytes = 25 * 1024 * 1024;

    readonly string root,
        spool,
        active;

    public WatchSpool(string dataRoot)
    {
        root = Path.Combine(dataRoot, "watch");
        spool = Path.Combine(root, "spool");
        active = Path.Combine(root, "active");
        if (!Directory.Exists(root))
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            var allowed = new[]
            {
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                WindowsIdentity.GetCurrent().User!,
            };
            foreach (var account in allowed.Distinct())
                security.AddAccessRule(
                    new FileSystemAccessRule(
                        account,
                        FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AccessControlType.Allow
                    )
                );
            new DirectoryInfo(root).Create(security);
        }
        Directory.CreateDirectory(spool);
        Directory.CreateDirectory(active);
    }

    static byte[] Seal(byte[] clear) => ProtectedData.Protect(clear, null, DataProtectionScope.LocalMachine);

    static byte[] Open(string path) => ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.LocalMachine);

    void Write(RecordingRef unit, string name, byte[] clear)
    {
        // The agent removes the folder of a unit that is over; a helper that is still finishing recreates it.
        string directory = Directory.CreateDirectory(Path.Combine(spool, unit.Folder)).FullName;
        string path = Path.Combine(directory, name);
        File.WriteAllBytes(path + ".tmp", Seal(clear));
        File.Move(path + ".tmp", path, true);
    }

    public void AddFrame(RecordingRef unit, FrameInfo info, byte[] jpeg)
    {
        byte[] fields = JsonSerializer.SerializeToUtf8Bytes(info);
        byte[] clear = new byte[4 + fields.Length + jpeg.Length];
        BitConverter.TryWriteBytes(clear, fields.Length);
        fields.CopyTo(clear, 4);
        jpeg.CopyTo(clear, 4 + fields.Length);
        long ticks = DateTimeOffset.Parse(info.captured_at, CultureInfo.InvariantCulture).UtcTicks;
        Write(unit, $"{ticks:D19}-{info.frame_id}.frame", clear);
    }

    public (FrameInfo Info, byte[] Jpeg) ReadFrame(string path)
    {
        byte[] clear = Open(path);
        int length = clear.Length >= 4 ? BitConverter.ToInt32(clear, 0) : -1;
        if (length <= 0 || length > clear.Length - 4)
            throw new InvalidDataException("frame_layout");
        var info = JsonSerializer.Deserialize<FrameInfo>(clear.AsSpan(4, length)) ?? throw new InvalidDataException("frame_fields");
        return (info, clear[(4 + length)..]);
    }

    public void AddActivity(RecordingRef unit, IReadOnlyList<ActivityItem> items)
    {
        for (int from = 0; from < items.Count; from += ActivityBatch)
        {
            var batch = items.Skip(from).Take(ActivityBatch).ToArray();
            long ticks = DateTimeOffset.Parse(batch[0].at, CultureInfo.InvariantCulture).UtcTicks;
            Write(unit, $"{ticks:D19}-{Guid.NewGuid()}.activity", JsonSerializer.SerializeToUtf8Bytes(batch));
        }
    }

    public void AddShadow(RecordingRef unit, ShadowInfo info, byte[] content)
    {
        byte[] fields = JsonSerializer.SerializeToUtf8Bytes(info);
        byte[] clear = new byte[4 + fields.Length + content.Length];
        BitConverter.TryWriteBytes(clear, fields.Length);
        fields.CopyTo(clear, 4);
        content.CopyTo(clear, 4 + fields.Length);
        long ticks = DateTimeOffset.Parse(info.at, CultureInfo.InvariantCulture).UtcTicks;
        Write(unit, $"{ticks:D19}-{info.id}.shadow", clear);
    }

    public (ShadowInfo Info, byte[] Content) ReadShadow(string path)
    {
        byte[] clear = Open(path);
        int length = clear.Length >= 4 ? BitConverter.ToInt32(clear, 0) : -1;
        if (length <= 0 || length > clear.Length - 4)
            throw new InvalidDataException("shadow_layout");
        var info = JsonSerializer.Deserialize<ShadowInfo>(clear.AsSpan(4, length)) ?? throw new InvalidDataException("shadow_fields");
        return (info, clear[(4 + length)..]);
    }

    public ActivityItem[] ReadActivity(string path) =>
        JsonSerializer.Deserialize<ActivityItem[]>(Open(path)) ?? throw new InvalidDataException("activity_entries");

    /// <summary>Everything waiting to be sent, oldest first across all units.</summary>
    public List<Entry> Pending()
    {
        var entries = new List<Entry>();
        foreach (var directory in new DirectoryInfo(spool).EnumerateDirectories())
        {
            if (!RecordingRef.TryParse(directory.Name, out var reference))
                continue;
            foreach (var file in directory.EnumerateFiles())
                if (
                    file.Extension is ".frame" or ".activity" or ".shadow"
                    && file.Name.Length > 19
                    && long.TryParse(file.Name.AsSpan(0, 19), NumberStyles.None, CultureInfo.InvariantCulture, out long ticks)
                )
                    entries.Add(new Entry(file.FullName, reference, file.Extension == ".frame", ticks, file.Length));
        }
        entries.Sort((a, b) => a.Ticks != b.Ticks ? a.Ticks.CompareTo(b.Ticks) : string.CompareOrdinal(a.Path, b.Path));
        return entries;
    }

    /// <summary>True while anything of this unit is still waiting to be sent.</summary>
    public bool HasPending(RecordingRef unit)
    {
        var directory = new DirectoryInfo(Path.Combine(spool, unit.Folder));
        return directory.Exists && directory.EnumerateFiles().Any(f => f.Extension is ".frame" or ".activity" or ".shadow");
    }

    /// <summary>
    /// Keeps the spool within its limits: entries older than the age limit go, then the oldest ones until the
    /// rest fits into the size limit. Returns how many entries were dropped unsent.
    /// </summary>
    public int Enforce(DateTimeOffset now, long maxBytes = MaxBytes, TimeSpan? maxAge = null)
    {
        var entries = Pending();
        long oldest = (now - (maxAge ?? MaxAge)).UtcTicks,
            total = entries.Sum(e => e.Length);
        int dropped = 0;
        foreach (var entry in entries)
        {
            if (entry.Ticks >= oldest && total <= maxBytes)
                break;
            File.Delete(entry.Path);
            total -= entry.Length;
            dropped++;
        }
        return dropped;
    }

    /// <summary>Removes what an interrupted helper left behind and the empty folders of units that are over.</summary>
    public void Tidy(IReadOnlySet<string> foldersInForce, DateTimeOffset now)
    {
        foreach (var directory in new DirectoryInfo(spool).EnumerateDirectories())
        {
            foreach (var unfinished in directory.EnumerateFiles("*.tmp"))
                if (now.UtcDateTime - unfinished.LastWriteTimeUtc > TimeSpan.FromHours(1))
                    unfinished.Delete();
            if (foldersInForce.Contains(directory.Name) || directory.EnumerateFileSystemInfos().Any())
                continue;
            try
            {
                directory.Delete();
            }
            catch (IOException)
            {
                // A helper that is still finishing added an entry in between; the folder goes on a later pass.
            }
        }
    }

    /// <summary>Deletes everything recorded for a unit (the server answered 409 / refused it).</summary>
    public void Purge(RecordingRef unit)
    {
        string directory = Path.Combine(spool, unit.Folder);
        if (Directory.Exists(directory))
            Directory.Delete(directory, true);
    }

    string SignalPath(string kind) => Path.Combine(root, "signal-" + kind);

    /// <summary>Asks every capture helper for a frame now ("policy", "media") or to end ("stop").</summary>
    public void Signal(string kind)
    {
        try
        {
            File.WriteAllText(SignalPath(kind), DateTimeOffset.UtcNow.ToString("O"));
        }
        catch (IOException)
        {
            // Two events at the same instant: the other writer's signal is the same request.
        }
    }

    /// <summary>When the signal was last given; the helper compares this with what it saw on its previous look.</summary>
    public DateTime SignalTime(string kind) => File.GetLastWriteTimeUtc(SignalPath(kind));

    /// <summary>Notes that a session is recording a unit right now. The time is the last moment this was known to be true.</summary>
    public void MarkActive(RecordingRef unit, int session, DateTimeOffset now) =>
        File.WriteAllText(Path.Combine(active, $"{unit.Folder}.{session}"), now.ToString("O"));

    public void Unmark(RecordingRef unit, int session) => File.Delete(Path.Combine(active, $"{unit.Folder}.{session}"));

    /// <summary>
    /// A marker without a live helper means the capture process went away without saying so: the user logged
    /// off, the computer lost power, an administrator ended the process. The journal then gets the "stopped"
    /// entry the helper could not write, dated by the last refresh of the marker.
    /// </summary>
    public void CloseAbandoned(Func<int, bool> sessionHasHelper)
    {
        foreach (string marker in Directory.EnumerateFiles(active))
        {
            string name = Path.GetFileName(marker);
            int dot = name.LastIndexOf('.');
            if (dot < 0 || !RecordingRef.TryParse(name[..dot], out var reference) || !int.TryParse(name.AsSpan(dot + 1), out int session))
            {
                File.Delete(marker);
                continue;
            }
            if (sessionHasHelper(session))
                continue;
            if (!DateTimeOffset.TryParse(File.ReadAllText(marker), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var last))
                last = File.GetLastWriteTimeUtc(marker);
            AddActivity(reference, [new ActivityItem(Guid.NewGuid().ToString(), last.ToString("O"), "stopped", "", "")]);
            File.Delete(marker);
        }
    }
}
