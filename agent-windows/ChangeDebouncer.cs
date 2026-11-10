using System.Collections.Concurrent;

/// <summary>
/// Collapses bursts of file notifications. FileSystemWatcher raises several Changed events for one save;
/// the agent reports the burst once and inspects the settled content once.
/// Times are Environment.TickCount64 milliseconds supplied by the caller, which keeps the class testable.
/// </summary>
sealed class ChangeDebouncer
{
    readonly ConcurrentDictionary<string, long> last = new(StringComparer.OrdinalIgnoreCase);
    readonly ConcurrentDictionary<string, byte> pending = new(StringComparer.OrdinalIgnoreCase);
    readonly long window;

    public ChangeDebouncer(long windowMilliseconds = 2000)
    {
        window = windowMilliseconds;
    }

    /// <summary>False for a "file.modified" notification that continues a burst on the same path.</summary>
    public bool ShouldReport(string type, string path, long now)
    {
        bool known = last.TryGetValue(path, out long previous);
        last[path] = now;
        return type != "file.modified" || !known || now - previous >= window;
    }

    /// <summary>True when no inspection of this path is queued yet.</summary>
    public bool TryBeginInspection(string path) => pending.TryAdd(path, 0);

    public void EndInspection(string path) => pending.TryRemove(path, out _);

    /// <summary>Milliseconds since the last notification for the path; long.MaxValue when unknown.</summary>
    public long QuietFor(string path, long now) => last.TryGetValue(path, out long seen) ? now - seen : long.MaxValue;

    /// <summary>Drops state of paths that have been quiet for longer than the given age.</summary>
    public void Forget(long olderThanMilliseconds, long now)
    {
        foreach (var item in last)
            if (now - item.Value > olderThanMilliseconds && !pending.ContainsKey(item.Key))
                last.TryRemove(item.Key, out _);
    }
}
