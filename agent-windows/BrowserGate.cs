using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

/// <summary>
/// The gate for files a browser is about to send to a site (web messengers, web mail, cloud storage, AI chats).
/// The browser extension of University DLP holds every file a page receives from a file dialog, a drop or a paste,
/// and asks this gate first: the file comes here over the loopback address, is inspected like a file written to a
/// removable medium, and the policies of the channel «web» decide. A policy in the mode Block refuses the file; the
/// extension then never hands it to the page.
///
/// Only the extension is answered: the request must carry the Origin of a browser extension, which a web page
/// cannot forge. Nothing is kept: the bytes live in a temporary file for the time of the inspection.
/// </summary>
sealed class BrowserGate
{
    public const int DefaultPort = 47600;
    public const long MaxBody = 26L * 1024 * 1024;

    static readonly Dictionary<string, string> ClassifierNames = new()
    {
        ["kz_iin"] = "ИИН",
        ["iban_kz"] = "банковский счёт (IBAN)",
        ["payment_card"] = "номер платёжной карты",
        ["credentials"] = "пароли или ключи доступа",
        ["eds_key"] = "ключ ЭЦП",
        ["student_records"] = "учебная ведомость",
        ["confidential_marker"] = "гриф конфиденциальности",
    };

    readonly TcpListener listener;
    readonly string root;
    readonly Func<JsonElement[]> policies;
    readonly Action<string, object, int> report;
    readonly SemaphoreSlim slots = new(3);
    long lastSeenTicks;

    public BrowserGate(int port, string root, Func<JsonElement[]> policies, Action<string, object, int> report)
    {
        this.root = root;
        this.policies = policies;
        this.report = report;
        listener = new TcpListener(IPAddress.Loopback, port);
        listener.Start();
    }

    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

    /// <summary>The extension of a browser on this computer talked to the gate within the last minutes.</summary>
    public bool ExtensionPresent => DateTimeOffset.UtcNow.Ticks - Interlocked.Read(ref lastSeenTicks) < TimeSpan.FromMinutes(5).Ticks;

    static string Text(JsonElement policy, string name) =>
        policy.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : "";

    public static bool ForWeb(JsonElement policy) => Text(policy, "channel") == "web";

    public static bool Blocks(JsonElement policy) => ForWeb(policy) && Text(policy, "mode") == "block";

    /// <summary>
    /// Decides a rule of the channel «web» for a file on its way to a site, as the server decides it for the event:
    /// exceptions by file name and site, then the condition. <paramref name="content"/> is null when it was not read.
    /// </summary>
    public static bool Matches(JsonElement policy, string filename, string site, IReadOnlyDictionary<string, int> classifications, string? content)
    {
        if (!ForWeb(policy))
            return false;
        string haystack = (filename + " " + site).ToLowerInvariant();
        if (policy.TryGetProperty("exceptions", out var exceptions) && exceptions.ValueKind == JsonValueKind.Array)
            foreach (var exception in exceptions.EnumerateArray())
            {
                string value = exception.ValueKind == JsonValueKind.String ? exception.GetString() ?? "" : "";
                if (value.Length > 0 && haystack.Contains(value.ToLowerInvariant()))
                    return false;
            }
        string rule = Text(policy, "value");
        switch (Text(policy, "condition"))
        {
            case "any":
                return true;
            case "extension":
                return rule.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(e => e.TrimStart('.').ToLowerInvariant())
                    .Any(e => e.Length > 0 && filename.EndsWith("." + e, StringComparison.OrdinalIgnoreCase));
            case "classifier":
                int minimum = policy.TryGetProperty("minimum_matches", out var m) && m.TryGetInt32(out int n) ? Math.Max(n, 1) : 1;
                return classifications.TryGetValue(rule, out int count) && count >= minimum;
            case "keyword":
                return rule.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Any(term => haystack.Contains(term.ToLowerInvariant()) || (content?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false));
            case "regex":
                try
                {
                    var options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
                    var limit = TimeSpan.FromMilliseconds(30);
                    return Regex.IsMatch(haystack, rule, options, limit) || (content != null && Regex.IsMatch(content, rule, options, limit));
                }
                catch (Exception ex) when (ex is RegexMatchTimeoutException or ArgumentException)
                {
                    return false;
                }
        }
        return false;
    }

    public sealed record Answer(bool Allowed, string Status, string[] Findings, string[] Policies, string Message);

    /// <summary>Inspects the file kept at <paramref name="path"/> and decides; reports the event when a rule is concerned.</summary>
    public async Task<Answer> Decide(string path, string filename, string site, string how, long size, bool truncated, CancellationToken token)
    {
        var web = policies().Where(ForWeb).ToArray();
        if (web.Length == 0)
            return new Answer(true, "off", [], [], "");
        var result = await ContentInspection.InspectIsolated(path, token);
        string status = result.GetProperty("status").GetString() ?? "not_inspected";
        string reason = result.TryGetProperty("reason", out var why) ? why.GetString() ?? "" : "";
        string content = status == "inspected" ? result.GetProperty("text").GetString() ?? "" : "";
        var counts = status == "inspected" ? ContentInspection.Counts(content) : new Dictionary<string, int>();
        var keyContainers =
            status == "inspected" && result.TryGetProperty("key_containers", out var kinds) && kinds.ValueKind == JsonValueKind.Array
                ? kinds.EnumerateArray().Select(k => k.GetString() ?? "").Where(k => k.Length > 0).ToArray()
                : [];
        if (keyContainers.Length > 0)
            counts[ContentInspection.KeyClassifier] = keyContainers.Length;
        if (truncated && keyContainers.Length == 0)
        {
            // Only the beginning of a large file came: enough to know a key container, not to read a document.
            status = "not_inspected";
            reason = "size_limit";
            counts.Clear();
            content = "";
        }
        string? read = status == "inspected" ? content : null;
        var matched = web.Where(p => Matches(p, filename, site, counts, read)).ToArray();
        var blocking = matched.Where(Blocks).ToArray();
        // Rules on words or expressions that matched in the content: the server cannot see the content, so it is told.
        var local = matched
            .Where(p => Text(p, "condition") is "keyword" or "regex")
            .Select(p => new { policy_id = Text(p, "id"), version = p.GetProperty("version").GetInt32() })
            .ToArray();
        if (matched.Length > 0 || status != "inspected")
            report(
                "web.upload",
                new Dictionary<string, object?>
                {
                    ["filename"] = filename,
                    ["domain"] = site,
                    ["how"] = how,
                    ["size"] = size,
                    ["inspection_status"] = status,
                    ["reason"] = reason,
                    ["classifications"] = counts.Select(c => new { id = c.Key, count = c.Value }).ToArray(),
                    ["key_containers"] = keyContainers,
                    ["local_rule_matches"] = local,
                    ["enforcement_status"] = blocking.Length > 0 ? "blocked" : "audit",
                    ["enforcement_mechanism"] = "browser.extension",
                    ["blocked_by"] = blocking.Select(p => new { policy_id = Text(p, "id"), version = p.GetProperty("version").GetInt32() }).ToArray(),
                },
                matched.Length > 0 ? 2 : 1
            );
        string[] findings = counts.Keys.Select(id => ClassifierNames.GetValueOrDefault(id, id)).ToArray();
        if (blocking.Length == 0)
            return new Answer(true, status == "inspected" ? "clean" : "not_inspected", findings, [], "");
        string what = findings.Length > 0 ? " Найдено: " + string.Join(", ", findings) + "." : "";
        return new Answer(
            false,
            "blocked",
            findings,
            blocking.Select(p => Text(p, "name")).ToArray(),
            $"Файл «{filename}» не отправлен: это запрещено политикой «{Text(blocking[0], "name")}».{what} Обратитесь в службу информационной безопасности."
        );
    }

    public async Task Run(CancellationToken token)
    {
        using var stop = token.Register(listener.Stop);
        while (!token.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(token);
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                break;
            }
            _ = Task.Run(() => Serve(client, token), token);
        }
    }

    async Task Serve(TcpClient client, CancellationToken token)
    {
        using var connection = client;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(TimeSpan.FromSeconds(60));
        string? temporary = null;
        try
        {
            var stream = client.GetStream();
            var head = await ReadHead(stream, limit.Token);
            if (head == null)
                return;
            var (method, path, headers, leftover) = head.Value;
            // A web page cannot give itself the Origin of an extension; anything else is not answered.
            string origin = headers.GetValueOrDefault("origin", "");
            if (!origin.StartsWith("chrome-extension://", StringComparison.Ordinal) && !origin.StartsWith("moz-extension://", StringComparison.Ordinal))
            {
                await Reply(stream, 403, new { error = "extension_only" }, limit.Token);
                return;
            }
            Interlocked.Exchange(ref lastSeenTicks, DateTimeOffset.UtcNow.Ticks);
            if (method == "POST" && path == "/v1/hello")
            {
                await Reply(stream, 200, new { agent = typeof(BrowserGate).Assembly.GetName().Version?.ToString(3), inspect = policies().Any(ForWeb), max_bytes = MaxBody - 1024 * 1024 }, limit.Token);
                return;
            }
            if (method != "POST" || path != "/v1/inspect")
            {
                await Reply(stream, 404, new { error = "not_found" }, limit.Token);
                return;
            }
            if (!long.TryParse(headers.GetValueOrDefault("content-length", ""), out long length) || length < 0 || length > MaxBody)
            {
                await Reply(stream, 413, new { error = "too_large" }, limit.Token);
                return;
            }
            string filename = Clean(Uri.UnescapeDataString(headers.GetValueOrDefault("x-dlp-name", "")), 260);
            if (filename.Length == 0)
                filename = "file";
            string site = Clean(headers.GetValueOrDefault("x-dlp-site", ""), 255).ToLowerInvariant();
            string how = headers.GetValueOrDefault("x-dlp-how", "") is "drop" or "paste" ? headers["x-dlp-how"] : "picker";
            long size = long.TryParse(headers.GetValueOrDefault("x-dlp-size", ""), out long full) && full >= length ? full : length;
            bool truncated = headers.GetValueOrDefault("x-dlp-truncated", "") == "1";
            // The extension of the name tells the parser what the file is; nothing else of the name reaches the disk.
            string extension = Path.GetExtension(filename).ToLowerInvariant();
            if (!Regex.IsMatch(extension, @"^\.[a-z0-9]{1,8}$"))
                extension = ".bin";
            string folder = Path.Combine(root, "browser");
            Directory.CreateDirectory(folder);
            temporary = Path.Combine(folder, Guid.NewGuid().ToString("N") + extension);
            await using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                await file.WriteAsync(leftover.AsMemory(0, (int)Math.Min(leftover.Length, length)), limit.Token);
                long left = length - Math.Min(leftover.Length, length);
                var buffer = new byte[256 * 1024];
                while (left > 0)
                {
                    int read = await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, left)), limit.Token);
                    if (read == 0)
                        return; // the browser went away mid-file
                    await file.WriteAsync(buffer.AsMemory(0, read), limit.Token);
                    left -= read;
                }
            }
            await slots.WaitAsync(limit.Token);
            Answer answer;
            try
            {
                answer = await Decide(temporary, filename, site, how, size, truncated, limit.Token);
            }
            finally
            {
                slots.Release();
            }
            await Reply(stream, 200, new { allowed = answer.Allowed, status = answer.Status, findings = answer.Findings, policies = answer.Policies, message = answer.Message }, limit.Token);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or JsonException or UnauthorizedAccessException or UriFormatException) { }
        finally
        {
            if (temporary != null)
                try
                {
                    File.Delete(temporary);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    static string Clean(string value, int length)
    {
        var kept = new string(value.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return kept.Length <= length ? kept : kept[..length];
    }

    static async Task<(string Method, string Path, Dictionary<string, string> Headers, byte[] Leftover)?> ReadHead(NetworkStream stream, CancellationToken token)
    {
        var buffer = new byte[32 * 1024];
        int filled = 0;
        while (filled < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(filled, buffer.Length - filled), token);
            if (read == 0)
                return null;
            filled += read;
            int end = buffer.AsSpan(0, filled).IndexOf("\r\n\r\n"u8);
            if (end < 0)
                continue;
            string[] lines = Encoding.ASCII.GetString(buffer, 0, end).Split("\r\n");
            string[] request = lines[0].Split(' ');
            if (request.Length < 2)
                return null;
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string line in lines.Skip(1))
            {
                int colon = line.IndexOf(':');
                if (colon > 0)
                    headers[line[..colon].Trim()] = line[(colon + 1)..].Trim();
            }
            return (request[0], request[1], headers, buffer.AsSpan(end + 4, filled - end - 4).ToArray());
        }
        return null;
    }

    static async Task Reply(NetworkStream stream, int status, object body, CancellationToken token)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(body);
        string reason = status switch
        {
            200 => "OK",
            403 => "Forbidden",
            404 => "Not Found",
            413 => "Payload Too Large",
            _ => "Error",
        };
        byte[] head = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {json.Length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        );
        await stream.WriteAsync(head, token);
        await stream.WriteAsync(json, token);
        await stream.FlushAsync(token);
    }
}
