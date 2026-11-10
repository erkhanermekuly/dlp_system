/// <summary>
/// Detects files written to a removable volume («запись на съёмный носитель») by comparing short directory
/// listings taken a few seconds apart. Nothing stays open between scans, so «Безопасное извлечение» keeps
/// working — a FileSystemWatcher on the volume would hold it busy.
///
/// A file is reported once its size and write time have stayed the same for one whole scan interval, which
/// turns a long copy into a single observation. The first scan is only a baseline: files that were already on
/// the medium when it was connected are not "written now".
///
/// Limits (entries, depth) bound the work on very large media; <see cref="Truncated"/> tells the caller that
/// part of the volume was not looked at.
/// </summary>
sealed class RemovableVolumeScanner
{
    public sealed record Change(string Path, string Operation, long Size);

    readonly string root;
    readonly int maxEntries,
        maxDepth;
    Dictionary<string, (long Size, long Written)>? snapshot;
    readonly Dictionary<string, ((long Size, long Written) Signature, string Operation)> unsettled = new(StringComparer.OrdinalIgnoreCase);

    public RemovableVolumeScanner(string root, int maxEntries = 20000, int maxDepth = 8)
    {
        this.root = root;
        this.maxEntries = maxEntries;
        this.maxDepth = maxDepth;
    }

    public string Root => root;
    public bool Truncated { get; private set; }

    public List<Change> Scan()
    {
        var changes = new List<Change>();
        // An unplugged or unreadable volume must not look like "everything was deleted and created again".
        if (!Directory.Exists(root))
            return changes;
        var current = new Dictionary<string, (long Size, long Written)>(StringComparer.OrdinalIgnoreCase);
        bool truncated = false;
        var pending = new Queue<(string Directory, int Depth)>();
        pending.Enqueue((root, 0));
        var options = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = false,
            ReturnSpecialDirectories = false,
            AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.System,
        };
        while (pending.Count > 0 && current.Count < maxEntries)
        {
            var (directory, depth) = pending.Dequeue();
            try
            {
                foreach (var entry in new DirectoryInfo(directory).EnumerateFileSystemInfos("*", options))
                {
                    if (current.Count >= maxEntries)
                    {
                        truncated = true;
                        break;
                    }
                    if (entry is DirectoryInfo sub)
                    {
                        if (depth < maxDepth)
                            pending.Enqueue((sub.FullName, depth + 1));
                        else
                            truncated = true;
                    }
                    else if (entry is FileInfo file)
                        current[file.FullName] = (file.Length, file.LastWriteTimeUtc.Ticks);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (directory == root)
                    return changes; // the volume went away mid-scan: keep the previous picture
            }
        }
        if (pending.Count > 0)
            truncated = true;
        bool partial = truncated || Truncated;
        Truncated = truncated;
        if (snapshot != null)
        {
            foreach (var item in current)
            {
                bool existed = snapshot.TryGetValue(item.Key, out var before);
                // With a partial listing a file can simply have moved into view; only changes of known files count.
                if (!existed && partial)
                    continue;
                if (!existed || before != item.Value)
                {
                    // Still being written: remember it and wait for the content to settle.
                    string operation =
                        unsettled.TryGetValue(item.Key, out var earlier) ? earlier.Operation
                        : existed ? "modified"
                        : "created";
                    unsettled[item.Key] = (item.Value, operation);
                }
                else if (unsettled.TryGetValue(item.Key, out var settled) && settled.Signature == item.Value)
                {
                    changes.Add(new Change(item.Key, settled.Operation, item.Value.Size));
                    unsettled.Remove(item.Key);
                }
            }
            foreach (string gone in unsettled.Keys.Where(path => !current.ContainsKey(path)).ToList())
                unsettled.Remove(gone);
        }
        snapshot = current;
        return changes;
    }
}
