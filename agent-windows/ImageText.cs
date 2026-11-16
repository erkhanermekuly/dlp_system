using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Windows.Globalization;
using Windows.Graphics.Imaging;
using Windows.Media.Ocr;

/// <summary>
/// Text on pictures: photos and scans of documents (an identity card, a passport, a statement), read with the OCR
/// built into Windows. Nothing is sent anywhere: the recognizer of Windows works on this computer. Russian is
/// preferred (Cyrillic and Latin letters, digits); without it the languages of the user profile or English are used.
/// It runs in the parser process of the agent, under its memory cap and time limit.
/// </summary>
static class ImageText
{
    /// <summary>A picture larger than this on its long side is reduced first: enough for printed text, lighter to read.</summary>
    const int LongestSide = 4000;

    static readonly Lazy<OcrEngine?> Engine = new(Create);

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

    /// <summary>Whether Windows on this computer can read text on pictures at all.</summary>
    public static bool Available => Engine.Value != null;

    /// <summary>The language the text is read in ("ru", "en-US"…); empty when reading is not available.</summary>
    public static string LanguageTag => Engine.Value?.RecognizerLanguage.LanguageTag ?? "";

    /// <summary>The kinds of picture the decoder of Windows reads, told by their first bytes.</summary>
    public static bool IsPicture(ReadOnlySpan<byte> head) =>
        head.StartsWith(new byte[] { 0xFF, 0xD8, 0xFF }) // JPEG
        || head.StartsWith(new byte[] { 0x89, 0x50, 0x4E, 0x47 }) // PNG
        || head.StartsWith("GIF8"u8)
        || head.StartsWith("BM"u8) && head.Length > 14
        || head.StartsWith(new byte[] { 0x49, 0x49, 0x2A, 0x00 }) // TIFF, little-endian
        || head.StartsWith(new byte[] { 0x4D, 0x4D, 0x00, 0x2A }) // TIFF, big-endian
        || head.Length >= 12 && head.StartsWith("RIFF"u8) && head[8..12].SequenceEqual("WEBP"u8);

    /// <summary>
    /// The text of one picture, line by line; "" when there is none, when the picture cannot be decoded or when
    /// Windows cannot read text here.
    /// </summary>
    public static string Read(byte[] picture)
    {
        var engine = Engine.Value;
        if (engine == null || picture.Length == 0)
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
