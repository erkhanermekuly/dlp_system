using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Windows.Globalization;
using Windows.Graphics.Imaging;
using Windows.Media.Ocr;

/// <summary>
/// Text on pictures: photos and scans of documents (an identity card, a passport, a statement). Nothing is sent
/// anywhere: the text is read on this computer.
///
/// Two readers, the first one present is used:
/// 1. Tesseract (Apache License 2.0) delivered with the agent in the folder «ocr» (tesseract.exe and tessdata with
///    kaz, rus, eng): Kazakh, Russian and English, so «Жеке куәлік» and «Құпия» are read with their own letters.
///    DLP_TESSERACT names another program, DLP_OCR_LANGUAGES other languages, DLP_TESSERACT=off turns it off.
/// 2. The OCR built into Windows: Russian (Cyrillic and Latin letters, digits), otherwise the languages of the user
///    profile or English. Windows has no Kazakh: its letters ә, ғ, қ, ң, ө, ұ, ү, һ, і are read as near Russian ones.
/// It runs in the parser process of the agent, under its memory cap and time limit.
/// </summary>
static class ImageText
{
    /// <summary>A picture larger than this on its long side is reduced first: enough for printed text, lighter to read.</summary>
    const int LongestSide = 4000;

    static readonly Lazy<OcrEngine?> Engine = new(Create);
    static readonly Lazy<(string Program, string Data, string Languages)?> Tesseract = new(FindTesseract);

    static OcrEngine? Create()
    {
        try
        {
            foreach (string tag in new[] { "ru", "ru-RU" })
            {
                var language = new Language(tag);
                if (OcrEngine.IsLanguageSupported(language))
                    return OcrEngine.TryCreateFromLanguage(language);
            }
            return OcrEngine.TryCreateFromUserProfileLanguages() ?? OcrEngine.TryCreateFromLanguage(new Language("en-US"));
        }
        catch (Exception ex) when (ex is ArgumentException or COMException or InvalidCastException or PlatformNotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Tesseract next to the agent (folder «ocr») or named by DLP_TESSERACT, with the languages installed in its tessdata.</summary>
    static (string, string, string)? FindTesseract()
    {
        string? named = Environment.GetEnvironmentVariable("DLP_TESSERACT");
        if (string.Equals(named, "off", StringComparison.OrdinalIgnoreCase))
            return null;
        string program = string.IsNullOrWhiteSpace(named) ? Path.Combine(AppContext.BaseDirectory, "ocr", "tesseract.exe") : named;
        if (!File.Exists(program))
            return null;
        string data = Environment.GetEnvironmentVariable("TESSDATA_PREFIX") is { Length: > 0 } prefix ? prefix : Path.Combine(Path.GetDirectoryName(program)!, "tessdata");
        string wanted = Environment.GetEnvironmentVariable("DLP_OCR_LANGUAGES") is { Length: > 0 } list ? list : "kaz+rus+eng";
        var languages = wanted
            .Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(language => language.All(char.IsAsciiLetterOrDigit) && File.Exists(Path.Combine(data, language + ".traineddata")))
            .ToArray();
        return languages.Length == 0 ? null : (program, data, string.Join("+", languages));
    }

    /// <summary>Whether this computer can read text on pictures at all.</summary>
    public static bool Available => Tesseract.Value != null || Engine.Value != null;

    /// <summary>What reads the text and in which languages ("tesseract kaz+rus+eng", "windows ru"…); empty when nothing can.</summary>
    public static string LanguageTag =>
        Tesseract.Value is { } tesseract ? "tesseract " + tesseract.Languages
        : Engine.Value is { } engine ? "windows " + engine.RecognizerLanguage.LanguageTag
        : "";

    /// <summary>Whether Kazakh letters are read as they are.</summary>
    public static bool Kazakh => Tesseract.Value?.Languages.Split('+').Contains("kaz") == true;

    /// <summary>The kinds of picture the readers decode, told by their first bytes.</summary>
    public static bool IsPicture(ReadOnlySpan<byte> head) =>
        head.StartsWith(new byte[] { 0xFF, 0xD8, 0xFF }) // JPEG
        || head.StartsWith(new byte[] { 0x89, 0x50, 0x4E, 0x47 }) // PNG
        || head.StartsWith("GIF8"u8)
        || head.StartsWith("BM"u8) && head.Length > 14
        || head.StartsWith(new byte[] { 0x49, 0x49, 0x2A, 0x00 }) // TIFF, little-endian
        || head.StartsWith(new byte[] { 0x4D, 0x4D, 0x00, 0x2A }) // TIFF, big-endian
        || head.Length >= 12 && head.StartsWith("RIFF"u8) && head[8..12].SequenceEqual("WEBP"u8);

    /// <summary>
    /// The text of one picture, line by line; "" when there is none, when the picture cannot be decoded or when this
    /// computer cannot read text. <paramref name="budget"/> bounds the time of one reading.
    /// </summary>
    public static string Read(byte[] picture, TimeSpan? budget = null)
    {
        if (picture.Length == 0)
            return "";
        if (Tesseract.Value is not { } tesseract)
            return ReadWithWindows(picture);
        string kazakh = ReadWithTesseract(tesseract.Program, tesseract.Data, tesseract.Languages, picture, budget ?? TimeSpan.FromSeconds(8));
        if (Engine.Value == null)
            return kazakh;
        // Both readers: Tesseract knows the Kazakh letters, the reader of Windows is surer of Russian print and digits
        // (Tesseract now and then drops digits of a long number). A line both read alike is kept once, so a word on the
        // picture is not counted twice.
        string windows = ReadWithWindows(picture);
        var seen = new HashSet<string>(kazakh.Split('\n').Select(Key), StringComparer.Ordinal);
        var added = windows.Split('\n').Where(line => line.Trim().Length > 0 && seen.Add(Key(line)));
        return string.Join("\n", new[] { kazakh }.Concat(added).Where(part => part.Trim().Length > 0));
    }

    /// <summary>A line as both readers would agree on it: letters and digits only, in lower case.</summary>
    static string Key(string line) => new(line.ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());

    static string ReadWithTesseract(string program, string data, string languages, byte[] picture, TimeSpan budget)
    {
        var start = new ProcessStartInfo(program)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (string argument in new[] { "stdin", "stdout", "-l", languages, "--psm", "3" })
            start.ArgumentList.Add(argument);
        start.Environment.Clear();
        foreach (string name in new[] { "SYSTEMROOT", "WINDIR", "TEMP", "TMP" })
            if (Environment.GetEnvironmentVariable(name) is { } value)
                start.Environment[name] = value;
        start.Environment["TESSDATA_PREFIX"] = data;
        start.Environment["OMP_THREAD_LIMIT"] = "1";
        try
        {
            using var process = Process.Start(start);
            if (process == null)
                return "";
            var output = process.StandardOutput.ReadToEndAsync();
            var errors = process.StandardError.ReadToEndAsync();
            try
            {
                process.StandardInput.BaseStream.Write(picture);
                process.StandardInput.Close();
            }
            catch (IOException)
            {
                // The program ended before reading everything: its answer says why.
            }
            if (!process.WaitForExit(budget < TimeSpan.FromSeconds(1) ? TimeSpan.FromSeconds(1) : budget))
            {
                process.Kill(true);
                return "";
            }
            errors.Wait(TimeSpan.FromSeconds(1));
            return process.ExitCode == 0 ? Normalize(output.Result.Trim()) : "";
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or InvalidOperationException)
        {
            return "";
        }
    }

    static string ReadWithWindows(byte[] picture)
    {
        var engine = Engine.Value;
        if (engine == null)
            return "";
        try
        {
            using var stream = new MemoryStream(picture, writable: false).AsRandomAccessStream();
            var decoder = BitmapDecoder.CreateAsync(stream).AsTask().GetAwaiter().GetResult();
            uint width = decoder.OrientedPixelWidth,
                height = decoder.OrientedPixelHeight;
            if (width == 0 || height == 0)
                return "";
            double scale = Math.Min(1.0, Math.Min(LongestSide, OcrEngine.MaxImageDimension) / (double)Math.Max(width, height));
            var transform = new BitmapTransform
            {
                ScaledWidth = (uint)Math.Max(1, Math.Round(decoder.PixelWidth * scale)),
                ScaledHeight = (uint)Math.Max(1, Math.Round(decoder.PixelHeight * scale)),
                InterpolationMode = BitmapInterpolationMode.Fant,
            };
            using var bitmap = decoder
                .GetSoftwareBitmapAsync(
                    BitmapPixelFormat.Bgra8,
                    BitmapAlphaMode.Premultiplied,
                    transform,
                    ExifOrientationMode.RespectExifOrientation,
                    ColorManagementMode.DoNotColorManage
                )
                .AsTask()
                .GetAwaiter()
                .GetResult();
            var result = engine.RecognizeAsync(bitmap).AsTask().GetAwaiter().GetResult();
            return Normalize(string.Join("\n", result.Lines.Select(line => line.Text)));
        }
        catch (Exception ex) when (ex is COMException or ArgumentException or InvalidCastException or OutOfMemoryException or UnauthorizedAccessException)
        {
            // Not a picture after all, a format without a decoder here (HEIC without its codec), a damaged file.
            return "";
        }
    }

    /// <summary>
    /// OCR sometimes splits a long number into groups ("9005 1530 0018"). Digits separated by single spaces are
    /// joined back, so that an IIN or a document number printed in one piece is found as the server finds it in text.
    /// </summary>
    public static string Normalize(string text) => Regex.Replace(text, @"(?<=[0-9]) (?=[0-9])", "");
}
