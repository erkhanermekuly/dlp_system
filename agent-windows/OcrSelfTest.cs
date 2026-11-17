using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using UglyToad.PdfPig.Content;
using UglyToad.PdfPig.Core;
using UglyToad.PdfPig.Writer;

/// <summary>
/// Self-test of reading text on pictures with the OCR of Windows. The pictures are drawn here: a sample with an
/// identity card number and an IIN that belong to nobody, never a real document. It goes through the parser process
/// the agent uses for removable media and for files on their way to a site.
/// </summary>
static class OcrSelfTest
{
    public static async Task<string> Run(string folder)
    {
        if (!ImageText.Available)
            return "text on pictures: not available on this computer (Windows has no OCR language)";
        byte[] sample = Sample();
        await Expect(Path.Combine(folder, "удостоверение.jpg"), sample, "a photo");
        // A picture under another name: the browser gate keeps an unknown extension as .bin.
        await Expect(Path.Combine(folder, "отпуск.bin"), sample, "a renamed picture");
        await Expect(Path.Combine(folder, "скан.pdf"), ScanPdf(sample), "a scan in a PDF");
        string plain = Path.Combine(folder, "пейзаж.png");
        File.WriteAllBytes(plain, Plain());
        var nothing = await ContentInspection.InspectIsolated(plain, CancellationToken.None);
        if (ContentInspection.CountsOf(nothing).Count > 0)
            throw new Exception("Text on pictures: a picture without text gave findings");
        string kazakh = "";
        if (ImageText.Kazakh)
        {
            // Kazakh letters read as they are: «жеке куәлік» names the card, «құпия» is a grif.
            string path = Path.Combine(folder, "куәлік.jpg");
            File.WriteAllBytes(path, KazakhSample());
            var result = await ContentInspection.InspectIsolated(path, CancellationToken.None);
            var counts = ContentInspection.CountsOf(result);
            if (!counts.ContainsKey("kz_iin") || !counts.ContainsKey("kz_id_document") || !counts.ContainsKey("confidential_marker"))
                throw new Exception($"Text on pictures: the Kazakh sample was not read ({string.Join(",", counts.Keys)})");
            kazakh = "; a Kazakh identity card and the grif «құпия» read in Kazakh";
        }
        return $"text on pictures read by {ImageText.LanguageTag}: an IIN and an identity card number on a photo, a renamed picture and a scan in a PDF; a picture without text stays clean{kazakh}";
    }

    static async Task Expect(string path, byte[] content, string what)
    {
        File.WriteAllBytes(path, content);
        var result = await ContentInspection.InspectIsolated(path, CancellationToken.None);
        var counts = ContentInspection.CountsOf(result);
        if (!counts.ContainsKey("kz_iin") || !counts.ContainsKey("kz_id_document"))
            throw new Exception($"Text on pictures: {what} was not read ({result.GetProperty("status").GetString()}, {string.Join(",", counts.Keys)}; read by {ImageText.LanguageTag}: {(result.TryGetProperty("text", out var read) ? read.GetString() : "")})");
    }

    /// <summary>A drawn sample of an identity card, as a JPEG like a photo of one.</summary>
    static byte[] Sample()
    {
        using var picture = new Bitmap(1400, 800);
        using (var graphics = Graphics.FromImage(picture))
        {
            graphics.Clear(Color.FromArgb(236, 242, 248));
            graphics.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
            using var big = new Font("Arial", 40, FontStyle.Bold);
            using var normal = new Font("Arial", 34);
            graphics.DrawString("РЕСПУБЛИКА КАЗАХСТАН", normal, Brushes.Black, 40, 40);
            graphics.DrawString("УДОСТОВЕРЕНИЕ ЛИЧНОСТИ № 012345678", big, Brushes.Black, 40, 160);
            graphics.DrawString("ФАМИЛИЯ: ОБРАЗЦОВ", normal, Brushes.Black, 40, 300);
            graphics.DrawString("ИИН 900515300018", big, Brushes.Black, 40, 420);
            graphics.DrawString("ОБРАЗЕЦ ДЛЯ САМОПРОВЕРКИ", normal, Brushes.Black, 40, 600);
        }
        using var buffer = new MemoryStream();
        picture.Save(buffer, ImageFormat.Jpeg);
        return buffer.ToArray();
    }

    /// <summary>A drawn sample of a Kazakh identity card with made-up numbers; the Kazakh letters are written by their code points.</summary>
    static byte[] KazakhSample()
    {
        static string Letters(params int[] codes) => new(codes.Select(code => (char)code).ToArray());
        string card = Letters(0x0416, 0x0415, 0x041A, 0x0415) + " " + Letters(0x041A, 0x0423, 0x04D8, 0x041B, 0x0406, 0x041A);
        string grif = Letters(0x049A, 0x04B0, 0x041F, 0x0418, 0x042F);
        using var picture = new Bitmap(1600, 700);
        using (var graphics = Graphics.FromImage(picture))
        {
            graphics.Clear(Color.FromArgb(240, 244, 248));
            graphics.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
            using var big = new Font("Arial", 42, FontStyle.Bold);
            graphics.DrawString(card + " " + (char)0x2116 + " 012345678", big, Brushes.Black, 40, 120);
            graphics.DrawString(Letters(0x0416, 0x0421, 0x041D) + " 900515300018", big, Brushes.Black, 40, 280);
            graphics.DrawString(grif, big, Brushes.Black, 40, 440);
        }
        using var buffer = new MemoryStream();
        picture.Save(buffer, ImageFormat.Jpeg);
        return buffer.ToArray();
    }

    /// <summary>A picture with no text at all.</summary>
    static byte[] Plain()
    {
        using var picture = new Bitmap(900, 600);
        using (var graphics = Graphics.FromImage(picture))
        using (var sky = new LinearGradientBrush(new Rectangle(0, 0, 900, 600), Color.SkyBlue, Color.SeaGreen, 90f))
            graphics.FillRectangle(sky, 0, 0, 900, 600);
        using var buffer = new MemoryStream();
        picture.Save(buffer, ImageFormat.Png);
        return buffer.ToArray();
    }

    /// <summary>A PDF that holds only a picture, as a scanner makes it.</summary>
    static byte[] ScanPdf(byte[] jpeg)
    {
        var document = new PdfDocumentBuilder();
        var page = document.AddPage(PageSize.A4, true);
        page.AddJpeg(jpeg, new PdfRectangle(20, 420, 575, 737));
        return document.Build();
    }
}
