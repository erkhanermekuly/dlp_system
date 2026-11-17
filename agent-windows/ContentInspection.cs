using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

static class ContentInspection
{
    /// <summary>Classifier of private-key containers: the keys of an electronic digital signature (ЭЦП) and other private keys.</summary>
    public const string KeyClassifier = "eds_key";

    /// <summary>
    /// What the parser process answers for a file (<see cref="DocumentReader"/>): the status and, when the file could
    /// not be read, the reason; the counts of the classifiers over all of its documents (an archive holds many); the
    /// text for the rules on words and expressions; the kinds of private-key containers it is or holds.
    /// </summary>
    public static JsonObject Inspect(string path)
    {
        var reader = new DocumentReader();
        try
        {
            reader.ReadFile(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new JsonObject
            {
                ["status"] = "not_inspected",
                ["reason"] = ex is UnauthorizedAccessException ? "access_denied" : "unreadable",
                ["text"] = "",
                ["ocr"] = false,
                ["format"] = "unknown",
                ["classifications"] = new JsonObject(),
                ["key_containers"] = new JsonArray(),
            };
        }
        return reader.Answer();
    }

    /// <summary>
    /// The counts of the classifiers in an answer of the parser process; empty when the file was not inspected.
    /// Containers of private keys are among them (classifier <see cref="KeyClassifier"/>).
    /// </summary>
    public static Dictionary<string, int> CountsOf(JsonElement answer)
    {
        var counts = new Dictionary<string, int>();
        if (!answer.TryGetProperty("status", out var status) || status.GetString() != "inspected")
            return counts;
        if (answer.TryGetProperty("classifications", out var found) && found.ValueKind == JsonValueKind.Object)
        {
            foreach (var item in found.EnumerateObject())
                if (item.Value.TryGetInt32(out int count) && count > 0)
                    counts[item.Name] = count;
            return counts;
        }
        return Counts(answer.TryGetProperty("text", out var text) ? text.GetString() ?? "" : "");
    }

    /// <summary>The kinds of key containers in an answer of the parser process.</summary>
    public static string[] KeyContainersOf(JsonElement answer) =>
        answer.TryGetProperty("status", out var status)
        && status.GetString() == "inspected"
        && answer.TryGetProperty("key_containers", out var kinds)
        && kinds.ValueKind == JsonValueKind.Array
            ? kinds.EnumerateArray().Select(k => k.GetString() ?? "").Where(k => k.Length > 0).ToArray()
            : [];

    /// <summary>What an answer tells about the parts of the file that could not be read, for the event.</summary>
    public static void Describe(JsonElement answer, IDictionary<string, object?> details)
    {
        foreach (string name in new[] { "format", "archive_documents", "archive_members", "partial", "unread_encrypted", "unread_damaged", "unread_limit", "limit", "ocr" })
            if (answer.TryGetProperty(name, out var value))
                details[name == "format" ? "detected_format" : name] = value.ValueKind switch
                {
                    JsonValueKind.String => value.GetString(),
                    JsonValueKind.Number => value.GetInt32(),
                    JsonValueKind.True => true,
                    JsonValueKind.False => false,
                    _ => null,
                };
    }


    /// <summary>
    /// The kinds of private-key containers a file is, judged by its first bytes: "pkcs12" (.p12, .pfx — the keys of
    /// НУЦ РК are such files), "jks" and "jceks" (Java key stores), "pem_private_key", "putty_private_key".
    /// The same rules as KeyContainers of the server.
    /// </summary>
    public static List<string> KeyContainers(string path)
    {
        var head = new byte[64 * 1024];
        int read;
        using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            read = file.ReadAtLeast(head, head.Length, throwOnEndOfStream: false);
        return KeyContainers(head.AsSpan(0, read));
    }

    public static List<string> KeyContainers(ReadOnlySpan<byte> head)
    {
        var kinds = new List<string>();
        if (IsPkcs12(head))
            kinds.Add("pkcs12");
        if (head.StartsWith(new byte[] { 0xFE, 0xED, 0xFE, 0xED }))
            kinds.Add("jks");
        if (head.StartsWith(new byte[] { 0xCE, 0xCE, 0xCE, 0xCE }))
            kinds.Add("jceks");
        string ascii = Encoding.Latin1.GetString(head);
        if (Regex.IsMatch(ascii, "-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"))
            kinds.Add("pem_private_key");
        if (ascii.StartsWith("PuTTY-User-Key-File-", StringComparison.Ordinal))
            kinds.Add("putty_private_key");
        return kinds;
    }

    /// <summary>Skips the length octets of a BER/DER element; BouncyCastle (the keys of НУЦ РК) writes indefinite lengths.</summary>
    static int DerContent(ReadOnlySpan<byte> data, int at)
    {
        if (at >= data.Length)
            return -1;
        byte first = data[at];
        if (first <= 0x80)
            return at + 1;
        if (first > 0x84)
            return -1;
        int next = at + 1 + (first & 0x7F);
        return next <= data.Length ? next : -1;
    }

    /// <summary>A PFX: SEQUENCE { INTEGER 3, ContentInfo { OID pkcs7-data or pkcs7-signedData, … } }.</summary>
    static bool IsPkcs12(ReadOnlySpan<byte> data)
    {
        if (data.Length < 24 || data[0] != 0x30)
            return false;
        int at = DerContent(data, 1);
        if (at < 0 || !data[at..].StartsWith(new byte[] { 0x02, 0x01, 0x03 }))
            return false;
        at += 3;
        if (at >= data.Length || data[at] != 0x30)
            return false;
        at = DerContent(data, at + 1);
        ReadOnlySpan<byte> pkcs7 = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07];
        return at >= 0 && data[at..].StartsWith(pkcs7) && at + pkcs7.Length < data.Length && data[at + pkcs7.Length] is 0x01 or 0x02;
    }

    public static async Task<JsonElement> InspectIsolated(string path, CancellationToken token, bool lowPriority = false)
    {
        var start = new ProcessStartInfo(Environment.ProcessPath!)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        var allowedEnvironment = new HashSet<string>(
            [
                "PATH",
                "SYSTEMROOT",
                "WINDIR",
                "TEMP",
                "TMP",
                "DOTNET_ROOT",
                "DOTNET_ROOT_X64",
                "DOTNET_ROOT_X86",
                "PROGRAMFILES",
                "PROGRAMDATA",
            ],
            StringComparer.OrdinalIgnoreCase
        );
        foreach (var name in start.Environment.Keys.ToList())
            if (!allowedEnvironment.Contains(name))
                start.Environment.Remove(name);
        if (string.Equals(Path.GetFileNameWithoutExtension(Environment.ProcessPath), "dotnet", StringComparison.OrdinalIgnoreCase))
            start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, typeof(ContentInspection).Assembly.GetName().Name + ".dll"));
        start.ArgumentList.Add("--inspect-file");
        start.ArgumentList.Add(path);
        using var process = Process.Start(start) ?? throw new IOException("parser_start_failed");
        using var job = new ParserJob(process);
        // The search for data at rest reads at the lowest priority: the person at the computer comes first.
        if (lowPriority)
            try
            {
                process.PriorityClass = ProcessPriorityClass.Idle;
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(lowPriority ? 30 : 10));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var errors = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            await errors;
            if (process.ExitCode != 0)
                return JsonSerializer.SerializeToElement(new { status = "not_inspected", reason = "parser_failed", text = "" });
            return JsonSerializer.Deserialize<JsonElement>(await output);
        }
        catch (OperationCanceledException)
        {
            if (!process.HasExited)
                process.Kill(true);
            return JsonSerializer.SerializeToElement(
                new
                {
                    status = "not_inspected",
                    reason = "timeout",
                    text = "",
                }
            );
        }
    }

    /// <summary>12 digits that are not all the same, as numbers.</summary>
    static int[]? Digits12(string value)
    {
        if (value.Length != 12 || value.Any(c => c < '0' || c > '9') || value.Distinct().Count() == 1)
            return null;
        return value.Select(c => c - '0').ToArray();
    }

    /// <summary>The twelfth digit of an IIN or a BIN: weights 1…11, and 3…11,1,2 when the first sum gives 10.</summary>
    static bool Control(int[] d)
    {
        int sum = 0;
        for (int i = 0; i < 11; i++)
            sum += d[i] * (i + 1);
        int check = sum % 11;
        if (check == 10)
        {
            int[] weights = [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2];
            sum = 0;
            for (int i = 0; i < 11; i++)
                sum += d[i] * weights[i];
            check = sum % 11;
        }
        return check != 10 && check == d[11];
    }

    /// <summary>An IIN: the date of birth (YYMMDD), the digit of century and sex (0–6) and the control digit, as ValidIIN of the server.</summary>
    public static bool ValidIin(string value)
    {
        if (Digits12(value) is not { } d)
            return false;
        int month = d[2] * 10 + d[3],
            day = d[4] * 10 + d[5];
        return month is >= 1 and <= 12 && day is >= 1 and <= 31 && d[6] <= 6 && Control(d);
    }

    /// <summary>A BIN: year and month of registration, the type of organisation (4, 5 or 6), an attribute digit 0–3 and the control digit.</summary>
    public static bool ValidBin(string value)
    {
        if (Digits12(value) is not { } d)
            return false;
        int month = d[2] * 10 + d[3];
        return month is >= 1 and <= 12 && d[4] is >= 4 and <= 6 && d[5] <= 3 && Control(d);
    }

    /// <summary>A Kazakhstan IBAN: KZ, two check digits, 16 letters or digits, and MOD 97.</summary>
    public static bool ValidIban(string value)
    {
        value = value.ToUpperInvariant();
        if (!Regex.IsMatch(value, "^KZ[0-9]{2}[A-Z0-9]{16}$"))
            return false;
        int remainder = 0;
        foreach (char c in value[4..] + value[..4])
            remainder = c is >= 'A' and <= 'Z' ? (remainder * 100 + c - 'A' + 10) % 97 : (remainder * 10 + c - '0') % 97;
        return remainder == 1;
    }

    /// <summary>
    /// The text of a PDF page as words and lines. <c>page.Text</c> runs every glyph of the page together, so the
    /// numbers of separate lines (a date, an IIN, a document number) became one long run of digits.
    /// </summary>
    public static void AppendPdfPage(StringBuilder output, UglyToad.PdfPig.Content.Page page)
    {
        var words = page.GetWords()
            .Where(w => !string.IsNullOrWhiteSpace(w.Text))
            .OrderByDescending(w => Math.Round(w.BoundingBox.Bottom, 1))
            .ThenBy(w => w.BoundingBox.Left)
            .ToList();
        double lineBottom = double.NaN;
        double lineHeight = 0;
        foreach (var word in words)
        {
            var box = word.BoundingBox;
            bool newLine = double.IsNaN(lineBottom) || Math.Abs(box.Bottom - lineBottom) > Math.Max(1.5, Math.Min(lineHeight, box.Height) * 0.5);
            if (!double.IsNaN(lineBottom))
                output.Append(newLine ? '\n' : ' ');
            if (newLine)
            {
                lineBottom = box.Bottom;
                lineHeight = box.Height;
            }
            output.Append(word.Text);
            if (output.Length >= 100000)
                return;
        }
        output.Append('\n');
    }

    /// <summary>A payment card number: length, a prefix of a known payment system and the Luhn sum (as ValidCard of the server).</summary>
    public static bool ValidCard(string number)
    {
        int n = number.Length;
        if (n < 13 || n > 19 || number.Any(c => c < '0' || c > '9'))
            return false;
        int Prefix(int width) => int.Parse(number[..width]);
        bool known;
        if (number[0] == '4') // Visa
            known = n is 13 or 16 or 19;
        else if (Prefix(2) is >= 51 and <= 55 || Prefix(4) is >= 2221 and <= 2720) // Mastercard
            known = n == 16;
        else if (Prefix(2) is 34 or 37) // American Express
            known = n == 15;
        else if (Prefix(4) is >= 2200 and <= 2204 || Prefix(2) is 62 or 35) // Мир, UnionPay, JCB
            known = n >= 16;
        else
            known = false;
        if (!known)
            return false;
        int sum = 0;
        bool twice = false;
        for (int i = n - 1; i >= 0; i--)
        {
            int d = number[i] - '0';
            if (twice && (d *= 2) > 9)
                d -= 9;
            sum += d;
            twice = !twice;
        }
        return sum % 10 == 0;
    }

    public static List<object> Classify(string text) => Counts(text).Select(c => (object)new { id = c.Key, count = c.Value }).ToList();

    /// <summary>How many times each classifier was found in a text; classifiers that found nothing are left out.</summary>
    public static Dictionary<string, int> Counts(string text) => new Tally().Add(text).Result();
}
