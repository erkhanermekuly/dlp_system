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
            if (extension is ".txt" or ".csv" or ".log")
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
                };
            return new
            {
                status = "inspected",
                reason = "",
                text,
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
            };
        }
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
