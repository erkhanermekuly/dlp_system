using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

/// <summary>What must not be recorded: executable names and words in window titles (WT-06).</summary>
sealed record WatchExclusions(string[] processes, string[] titles);

/// <summary>
/// One order of special control as the server sends it in "watch" of GET api/v1/agents/policy
/// (docs/special-control.md). The user name is kept the way it is compared: no domain, lower case.
/// </summary>
sealed record WatchOrder(
    string order_id,
    string username,
    int interval_seconds,
    DateTimeOffset expires_at,
    bool show_indicator,
    WatchExclusions exclusions
);

/// <summary>Decisions about orders that depend on nothing but their arguments; the self-test covers each of them.</summary>
static class WatchOrders
{
    public const double CpuLimitPercent = 8;
    public const int WindowFrameGapMilliseconds = 2000;
    const int DefaultIntervalSeconds = 15;
    const int LongestIntervalSeconds = 3600;

    /// <summary>Windows account name the way the server compares it: without domain or UPN suffix, in lower case.</summary>
    public static string AccountName(string value)
    {
        value = value.Trim();
        int slash = value.LastIndexOfAny(['\\', '/']);
        if (slash >= 0)
            value = value[(slash + 1)..];
        int at = value.IndexOf('@');
        if (at > 0)
            value = value[..at];
        return value.ToLowerInvariant();
    }

    /// <summary>
    /// Reads the "watch" list of a policy response. An order without a usable identifier or term is ignored:
    /// the identifier names a folder of the spool, and without a term the order could not end offline.
    /// </summary>
    public static WatchOrder[] Parse(JsonElement list)
    {
        var orders = new List<WatchOrder>();
        if (list.ValueKind != JsonValueKind.Array)
            return [];
        foreach (var item in list.EnumerateArray().Where(i => i.ValueKind == JsonValueKind.Object))
        {
            string id = Text(item, "order_id").ToLowerInvariant();
            if (
                !Guid.TryParseExact(id, "D", out _)
                || !DateTimeOffset.TryParse(
                    Text(item, "expires_at"),
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal,
                    out var expires
                )
            )
                continue;
            int interval =
                item.TryGetProperty("interval_seconds", out var seconds)
                && seconds.ValueKind == JsonValueKind.Number
                && seconds.TryGetInt32(out int ordered)
                    ? Math.Clamp(ordered, 1, LongestIntervalSeconds)
                    : DefaultIntervalSeconds;
            // The indicator is hidden only on an explicit "false": a reply without the field must not make recording covert.
            bool indicator = !(item.TryGetProperty("show_indicator", out var shown) && shown.ValueKind == JsonValueKind.False);
            item.TryGetProperty("exclusions", out var exclusions);
            orders.Add(
                new WatchOrder(
                    id,
                    AccountName(Text(item, "username")),
                    interval,
                    expires,
                    indicator,
                    ReadExclusions(exclusions)
                )
            );
        }
        return orders.ToArray();
    }

    /// <summary>The processes/titles of an "exclusions" object; an absent or malformed object yields empty lists.</summary>
    public static WatchExclusions ReadExclusions(JsonElement exclusions) =>
        new(Strings(exclusions, "processes"), Strings(exclusions, "titles"));

    static string Text(JsonElement item, string name) =>
        item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : "";

    static string[] Strings(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var list) && list.ValueKind == JsonValueKind.Array
            ? list.EnumerateArray()
                .Where(v => v.ValueKind == JsonValueKind.String)
                .Select(v => v.GetString()!.Trim())
                .Where(v => v.Length > 0)
                .ToArray()
            : [];

    /// <summary>
    /// WT-07, WT-08: orders that may record in the session of this user at this moment. An empty user name in
    /// the order means any user of the computer; a session nobody is logged on to matches nothing. The term is
    /// checked against the local clock, so an order ends on time without any contact with the server.
    /// </summary>
    public static WatchOrder[] Matching(IEnumerable<WatchOrder> orders, string sessionUser, DateTimeOffset now)
    {
        string user = AccountName(sessionUser);
        return user.Length == 0
            ? []
            : orders.Where(o => o.expires_at > now && (o.username.Length == 0 || o.username == user)).ToArray();
    }

    /// <summary>
    /// WT-06: true while the active window must not be recorded. Programs are compared by file name
    /// ("KeePass.exe", "keepass" and a full path name the same program), titles by substring; case is ignored.
    /// </summary>
    public static bool Excluded(WatchExclusions exclusions, string process, string title)
    {
        static string Program(string name)
        {
            name = Path.GetFileName(name.Trim());
            return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
        }
        string program = Program(process);
        return (program.Length > 0 && exclusions.processes.Any(p => Program(p).Equals(program, StringComparison.OrdinalIgnoreCase)))
            || exclusions.titles.Any(t => t.Trim().Length > 0 && title.Contains(t.Trim(), StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Overload for an order; the session policy carries its exclusions directly.</summary>
    public static bool Excluded(WatchOrder order, string process, string title) => Excluded(order.exclusions, process, title);

    /// <summary>
    /// WT-13: the next capture interval from the ordered one, the one in use and the average processor share of
    /// the capture process over the last measuring period. Above the limit the interval grows in proportion to
    /// the excess; well below it the interval returns towards the ordered one, never under it. The aim is three
    /// quarters of the limit, so that the average settles under the limit instead of swinging around it.
    /// </summary>
    public static int NextInterval(int ordered, int current, double cpuPercent, double limitPercent = CpuLimitPercent)
    {
        double target = limitPercent * 0.75;
        if (cpuPercent > limitPercent)
            return Math.Min(
                Math.Max(ordered, LongestIntervalSeconds),
                Math.Max(current + 1, (int)Math.Ceiling(current * cpuPercent / target))
            );
        if (cpuPercent < limitPercent / 2 && current > ordered)
            return Math.Max(ordered, Math.Min(current - 1, (int)Math.Ceiling(current * Math.Max(cpuPercent / target, 0.5))));
        return current;
    }

    /// <summary>Shortest time between two frames taken because the active window changed; stretched together with the interval.</summary>
    public static long WindowFrameGap(int ordered, int current) => (long)WindowFrameGapMilliseconds * current / ordered;
}

/// <summary>
/// The last list of orders received from the server, kept DPAPI-protected next to the cached policies
/// (watch.bin). The agent writes it; the capture helper in a user session only reads it, which is how it learns
/// its settings and that an order has ended.
/// </summary>
sealed class WatchState
{
    const string FileName = "watch.bin";

    // After a 409 the order is left alone for a while even if the server still lists it: without the pause a
    // disagreement about the order (for example a workstation clock that is behind) would repeat every poll.
    static readonly TimeSpan RejectionPause = TimeSpan.FromMinutes(10);

    readonly string path;
    readonly object gate = new();
    readonly Dictionary<string, DateTimeOffset> rejected = new();
    WatchOrder[] orders;
    string? saved;

    public WatchState(string root, DateTimeOffset now)
    {
        path = Path.Combine(root, FileName);
        orders = TryLoad(root, now) ?? [];
    }

    public WatchOrder[] Orders
    {
        get
        {
            lock (gate)
                return orders;
        }
    }

    /// <summary>
    /// Orders of the cache that are still in force. A missing or altered cache yields none: no recording without
    /// a valid order. Null means the file exists but could not be read at this moment.
    /// </summary>
    public static WatchOrder[]? TryLoad(string root, DateTimeOffset now)
    {
        try
        {
            // The agent replaces the file by renaming a new one over it; sharing for delete keeps a reader from blocking that.
            using var file = new FileStream(
                Path.Combine(root, FileName),
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete
            );
            using var buffer = new MemoryStream();
            file.CopyTo(buffer);
            var cached = JsonSerializer.Deserialize<WatchOrder[]>(
                ProtectedData.Unprotect(buffer.ToArray(), null, DataProtectionScope.LocalMachine)
            );
            return (cached ?? []).Where(o => o.expires_at > now).ToArray();
        }
        catch (Exception ex)
            when (ex is FileNotFoundException or DirectoryNotFoundException or CryptographicException or JsonException)
        {
            return [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Takes over the list of a policy response; an order absent from it stops being recorded.</summary>
    public void Replace(WatchOrder[] received, DateTimeOffset now)
    {
        lock (gate)
        {
            foreach (string id in rejected.Where(r => now - r.Value >= RejectionPause).Select(r => r.Key).ToList())
                rejected.Remove(id);
            orders = received.Where(o => o.expires_at > now && !rejected.ContainsKey(o.order_id)).ToArray();
            Save();
        }
    }

    /// <summary>WT-08: removes orders whose term has passed; works without the server.</summary>
    public void DropExpired(DateTimeOffset now)
    {
        lock (gate)
        {
            if (orders.All(o => o.expires_at > now))
                return;
            orders = orders.Where(o => o.expires_at > now).ToArray();
            Save();
        }
    }

    /// <summary>The server answered 409 for this order: it is over for this computer or user.</summary>
    public void Reject(string orderId, DateTimeOffset now)
    {
        lock (gate)
        {
            rejected[orderId] = now;
            orders = orders.Where(o => o.order_id != orderId).ToArray();
            Save();
        }
    }

    void Save()
    {
        string json = JsonSerializer.Serialize(orders);
        if (json == saved)
            return;
        File.WriteAllBytes(
            path + ".tmp",
            ProtectedData.Protect(System.Text.Encoding.UTF8.GetBytes(json), null, DataProtectionScope.LocalMachine)
        );
        File.Move(path + ".tmp", path, true);
        saved = json;
    }
}
