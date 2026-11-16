using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using UglyToad.PdfPig;

static class ContentInspection
{
    // Real documents (scans with a text layer, presentations) are often several megabytes. The parser runs in its
    // own process with a memory cap and a timeout, and keeps at most 100 000 characters of text.
    const long MaxInspectBytes = 25L * 1024 * 1024;
    const int MaxTextFileChars = 2 * 1024 * 1024;

    // Pictures are read with the OCR of Windows (ImageText): photos and scans of documents. A document reads at most
    // a few of its pictures, and reading stops after a few seconds, inside the ten seconds the parser is given.
    static readonly string[] PictureExtensions = [".jpg", ".jpeg", ".jfif", ".png", ".bmp", ".gif", ".tif", ".tiff", ".webp"];
    const int PicturesPerDocument = 5;
    const int SmallPictureBytes = 30 * 1024;
    static readonly TimeSpan ReadingTime = TimeSpan.FromSeconds(7);

    /// <summary>The first bytes of a file, to tell a picture by its content whatever its name says.</summary>
    static byte[] Head(string path)
    {
        var head = new byte[16];
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        int read = file.ReadAtLeast(head, head.Length, throwOnEndOfStream: false);
        return head[..read];
    }

    /// <summary>Reads text on the pictures given, largest first, within the number and the time allowed.</summary>
    static bool ReadPictures(StringBuilder output, IEnumerable<Func<byte[]?>> pictures, Stopwatch clock)
    {
        bool read = false;
        int count = 0;
        foreach (var picture in pictures)
        {
            if (count >= PicturesPerDocument || clock.Elapsed > ReadingTime || output.Length >= 100000)
                break;
            byte[]? bytes = picture();
            if (bytes == null || !ImageText.IsPicture(bytes))
                continue;
            count++;
            string text = ImageText.Read(bytes);
            if (text.Length == 0)
                continue;
            output.Append('\n').Append(text).Append('\n');
            read = true;
        }
        return read;
    }

    public static object Extract(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (info.Length > MaxInspectBytes)
                return new
                {
                    status = "not_inspected",
                    reason = "size_limit",
                    text = "",
                };
            string extension = info.Extension.ToLowerInvariant();
            var output = new StringBuilder();
            var clock = Stopwatch.StartNew();
            bool ocr = false;
            bool textFormat = extension is ".txt" or ".csv" or ".log" or ".docx" or ".xlsx" or ".pptx" or ".pdf";
            if (!textFormat && (PictureExtensions.Contains(extension) || ImageText.IsPicture(Head(path))))
            {
                // A photo or a scan: only the OCR of Windows can tell what is written on it.
                if (!ImageText.Available)
                    return new
                    {
                        status = "not_inspected",
                        reason = "ocr_unavailable",
                        text = "",
                        ocr = false,
                    };
                byte[] picture = File.ReadAllBytes(path);
                ocr = ReadPictures(output, [() => picture], clock);
            }
            else if (extension is ".txt" or ".csv" or ".log")
            {
                using var plain = new StreamReader(path, new UTF8Encoding(false, true));
                var buffer = new char[MaxTextFileChars];
                output.Append(buffer, 0, plain.ReadBlock(buffer, 0, buffer.Length));
            }
            else if (extension is ".docx" or ".xlsx" or ".pptx")
            {
                using var archive = ZipFile.OpenRead(path);
                // Pictures inside a document do not count: only the XML that carries its text is expanded.
                if (archive.Entries.Count > 5000 || archive.Entries.Where(e => e.FullName.EndsWith(".xml")).Sum(e => e.Length) > 16 * 1024 * 1024)
                    throw new InvalidDataException("expansion_limit");
                foreach (
                    var entry in archive.Entries.Where(e =>
                        e.FullName.EndsWith(".xml")
                        && (e.FullName.StartsWith("word/") || e.FullName.StartsWith("xl/") || e.FullName.StartsWith("ppt/slides/"))
                    )
                )
                {
                    using var stream = entry.Open();
                    using var reader = XmlReader.Create(
                        stream,
                        new XmlReaderSettings
                        {
                            DtdProcessing = DtdProcessing.Prohibit,
                            XmlResolver = null,
                            MaxCharactersInDocument = 8 * 1024 * 1024,
                        }
                    );
                    var doc = XDocument.Load(reader);
                    foreach (var value in doc.DescendantNodes().OfType<XText>())
                    {
                        output.Append(value.Value).Append(' ');
                        if (output.Length >= 100000)
                            break;
                    }
                    if (output.Length >= 100000)
                        break;
                }
                // Pictures pasted into the document: a photo of an identity card in a letter or a statement.
                if (ImageText.Available)
                    ocr = ReadPictures(
                        output,
                        archive
                            .Entries.Where(e => e.FullName.Contains("/media/", StringComparison.OrdinalIgnoreCase) && e.Length >= SmallPictureBytes && e.Length <= MaxInspectBytes)
                            .OrderByDescending(e => e.Length)
                            .Select(e => (Func<byte[]?>)(() =>
                            {
                                using var stream = e.Open();
                                using var copy = new MemoryStream();
                                stream.CopyTo(copy);
                                return copy.ToArray();
                            })),
                        clock
                    );
            }
            else if (extension == ".pdf")
            {
                using var pdf = PdfDocument.Open(path);
                if (pdf.NumberOfPages > 100)
                    throw new InvalidDataException("page_limit");
                foreach (var page in pdf.GetPages())
                {
                    AppendPdfPage(output, page);
                    if (output.Length >= 100000)
                        break;
                }
                // A scan has pictures and next to no text: what is written on the pictures is read instead.
                if (ImageText.Available && output.ToString().Count(c => !char.IsWhiteSpace(c)) < 40 * pdf.NumberOfPages)
                    ocr = ReadPictures(
                        output,
                        pdf.GetPages()
                            .Take(10)
                            .SelectMany(page => page.GetImages())
                            .Select(image => (Func<byte[]?>)(() =>
                            {
                                if (image.TryGetPng(out var png))
                                    return png;
                                byte[] raw = image.RawMemory.ToArray();
                                return ImageText.IsPicture(raw) ? raw : null;
                            })),
                        clock
                    );
            }
            else
                return new
                {
                    status = "not_inspected",
                    reason = "unsupported_format",
                    text = "",
                };
            string text = output.ToString(0, Math.Min(output.Length, 100000));
            if (string.IsNullOrWhiteSpace(text))
                return new
                {
                    status = "not_inspected",
                    reason = "no_extractable_text",
                    text = "",
                    ocr,
                };
            return new
            {
                status = "inspected",
                reason = "",
                text,
                ocr,
            };
        }
        catch (Exception ex)
            when (ex
                    is IOException
                        or UnauthorizedAccessException
                        or InvalidDataException
                        or XmlException
                        or DecoderFallbackException
                        or ArgumentException
            )
        {
            return new
            {
                status = "not_inspected",
                reason = ex.GetType().Name,
                text = "",
                ocr = false,
            };
        }
    }

    /// <summary>Classifier of private-key containers: the keys of an electronic digital signature (ЭЦП) and other private keys.</summary>
    public const string KeyClassifier = "eds_key";

    /// <summary>
    /// What the parser process answers: the text of the document (<see cref="Extract"/>) and the kinds of private-key
    /// containers the file is by its bytes. A key container has no text to read, yet its kind is known: such a file is
    /// «inspected» whatever its name and extension are.
    /// </summary>
    public static System.Text.Json.Nodes.JsonObject Inspect(string path)
    {
        var answer = JsonSerializer.SerializeToNode(Extract(path))!.AsObject();
        List<string> kinds;
        try
        {
            kinds = KeyContainers(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            kinds = [];
        }
        answer["key_containers"] = new System.Text.Json.Nodes.JsonArray(kinds.Select(k => (System.Text.Json.Nodes.JsonNode)k).ToArray());
        if (kinds.Count > 0 && answer["status"]?.GetValue<string>() != "inspected")
        {
            answer["status"] = "inspected";
            answer["reason"] = "";
            answer["text"] = "";
        }
        return answer;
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

    public static async Task<JsonElement> InspectIsolated(string path, CancellationToken token)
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
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var errors = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            await errors;
            if (process.ExitCode != 0)
                throw new IOException("parser_failed");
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

    public static bool ValidIin(string value)
    {
        if (!Regex.IsMatch(value, @"^[0-9]{12}$") || value.Distinct().Count() == 1)
            return false;
        int[] d = value.Select(c => c - '0').ToArray();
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

    /// <summary>
    /// The text of a PDF page as words and lines. <c>page.Text</c> runs every glyph of the page together, so the
    /// numbers of separate lines (a date, an IIN, a document number) became one long run of digits.
    /// </summary>
    static void AppendPdfPage(StringBuilder output, UglyToad.PdfPig.Content.Page page)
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

    /// <summary>How many times each classifier was found; classifiers that found nothing are left out.</summary>
    public static Dictionary<string, int> Counts(string text)
    {
        var result = new Dictionary<string, int>();
        void Add(string id, int count)
        {
            if (count > 0)
                result[id] = count;
        }
        var lower = text.ToLowerInvariant();
        Add("kz_iin", Regex.Matches(text, @"(?<![0-9])[0-9]{12}(?![0-9])").Select(m => m.Value).Distinct().Count(ValidIin));
        // An identity card (9 digits) or a passport (N and 8 digits) shortly after a word that names it, as the server
        // counts it; each number once. On a photo read by OCR the number may stand on the next line.
        Add(
            "kz_id_document",
            Regex
                .Matches(
                    text,
                    @"(?:удостоверени[еяю]\s+личности|уд\.\s*личн\.?|жеке\s+куәлі[кг]\S*|төлқұжат\S*|паспорт\S*|identity\s+card|id\s+card|passport)[^0-9]{0,40}?(?:№\s*)?(N?[0-9]{8,9})(?![0-9])",
                    RegexOptions.IgnoreCase,
                    TimeSpan.FromMilliseconds(50)
                )
                .Select(m => m.Groups[1].Value.ToUpperInvariant())
                .Distinct()
                .Count()
        );
        int iban = 0;
        foreach (
            var value in Regex
                .Matches(text, @"\bKZ[0-9]{2}[A-Z0-9]{16}\b", RegexOptions.IgnoreCase)
                .Select(m => m.Value.ToUpperInvariant())
                .Distinct()
        )
        {
            int remainder = 0;
            foreach (char c in value[4..] + value[..4])
            foreach (char digit in (char.IsLetter(c) ? (c - 'A' + 10).ToString() : c.ToString()))
                remainder = (remainder * 10 + digit - '0') % 97;
            if (remainder == 1)
                iban++;
        }
        Add("iban_kz", iban);
        // Payment cards: 13–19 digits, alone or in groups, standing apart from other digits; each number once.
        Add(
            "payment_card",
            Regex
                .Matches(text, @"(?<![0-9])[0-9](?:[ -]?[0-9]){12,18}(?![0-9])")
                .Select(m => m.Value.Replace(" ", "").Replace("-", ""))
                .Distinct()
                .Count(ValidCard)
        );
        Add(
            "credentials",
            Regex
                .Matches(
                    text,
                    @"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:password|пароль|api[_-]?key|secret)\s*[:=]\s*\S{6,}",
                    RegexOptions.IgnoreCase,
                    TimeSpan.FromMilliseconds(30)
                )
                .Count
        );
        int Count(string[] terms) => terms.Sum(t => Regex.Matches(lower, Regex.Escape(t)).Count);
        Add(
            "student_records",
            Count(["список студентов", "экзаменационная ведомость", "студенттер тізімі", "student roster", "транскрипт"])
        );
        Add("confidential_marker", Count(["конфиденциально", "құпия", "confidential", "коммерческая тайна", "для служебного пользования"]));
        return result;
    }
}
