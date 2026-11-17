using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using SharpCompress.Archives;

using UglyToad.PdfPig;

/// <summary>
/// Reads what a file says, whatever it is called (ТЗ 2.1, CI-04, CI-08, CI-09). The type is told by the first bytes of
/// the file, not by its extension: a document renamed to «.jpg» is read as the document it is, a program renamed to
/// «.txt» is not taken for text. Archives (ZIP, RAR, 7z, tar, gzip, bzip2, xz) are opened and every member is read
/// the same way, archives inside archives too, within limits of depth, size, number of members and time.
///
/// What cannot be read is told apart: an encrypted archive or document, a damaged file, a format without a reader.
/// Such a file is «not inspected» with the reason, and a policy decides whether it may leave (condition
/// «Содержимое не проверено»). Something found in the readable part of an archive is reported even when another part
/// could not be read.
///
/// It runs only in the parser process of the agent (memory cap, time limit, no secrets in its environment).
/// </summary>
sealed class DocumentReader
{
    /// <summary>One document, or one member of an archive, is read into memory up to this size.</summary>
    public const long MaxDocumentBytes = 25L * 1024 * 1024;

    /// <summary>An archive on disk is read as a stream and may be larger than a single document.</summary>
    public const long MaxArchiveBytes = 512L * 1024 * 1024;

    /// <summary>All members of all archives of one file together, unpacked.</summary>
    const long MaxUnpackedBytes = 160L * 1024 * 1024;

    const int MaxMembers = 2000;

    /// <summary>Archive in archive: a «.tar.gz» is two levels, a ZIP inside it a third.</summary>
    const int MaxDepth = 5;

    /// <summary>Characters handed back for the rules on words and expressions.</summary>
    const int MaxText = 400_000;

    const int MaxPictures = 10;
    const int PicturesPerDocument = 5;
    const int SmallPictureBytes = 30 * 1024;

    /// <summary>The parser process is stopped after ten seconds; the reader ends its work before that and says so.</summary>
    static readonly TimeSpan Deadline = TimeSpan.FromSeconds(8);
    static readonly TimeSpan ReadingTime = TimeSpan.FromSeconds(7);

    static DocumentReader() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

    public enum Kind
    {
        Unknown,
        Text,
        Pdf,
        Docx,
        Xlsx,
        Pptx,
        Odt,
        Ods,
        Odp,
        Rtf,
        Picture,
        Zip,
        Rar,
        SevenZip,
        Tar,
        GZip,
        BZip2,
        Xz,
        LegacyOffice,
        EncryptedOffice,
        Program,
    }

    public static string Name(Kind kind) =>
        kind switch
        {
            Kind.SevenZip => "7z",
            Kind.GZip => "gzip",
            Kind.BZip2 => "bzip2",
            Kind.LegacyOffice => "ms_office_97",
            Kind.EncryptedOffice => "ms_office_encrypted",
            _ => kind.ToString().ToLowerInvariant(),
        };

    static bool IsArchive(Kind kind) => kind is Kind.Zip or Kind.Rar or Kind.SevenZip or Kind.Tar or Kind.GZip or Kind.BZip2 or Kind.Xz;

    public readonly Tally Tally = new();
    readonly StringBuilder text = new();
    readonly Stopwatch clock = Stopwatch.StartNew();
    readonly List<string> keyContainers = [];
    long unpacked;
    int members,
        pictures;

    /// <summary>Documents whose text was read (an archive is not one, its members are).</summary>
    public int Documents { get; private set; }
    public int Encrypted { get; private set; }
    public int Damaged { get; private set; }
    public int Unsupported { get; private set; }

    /// <summary>Members left out because a limit was reached; <see cref="Limit"/> names the first limit.</summary>
    public int Skipped { get; private set; }
    public string Limit { get; private set; } = "";
    public bool Ocr { get; private set; }
    public bool OcrMissing { get; private set; }
    public Kind Format { get; private set; } = Kind.Unknown;
    public IReadOnlyList<string> KeyContainers => keyContainers;
    public string Text => text.ToString();

    bool Late => clock.Elapsed > Deadline;

    void Skip(string limit)
    {
        Skipped++;
        if (Limit.Length == 0)
            Limit = limit;
    }

    void AddText(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return;
        Tally.Add(value);
        if (text.Length < MaxText)
        {
            if (text.Length > 0)
                text.Append("\n\n");
            text.Append(value, 0, Math.Min(value.Length, MaxText - text.Length));
        }
    }

    // ---------------------------------------------------------------- types by their bytes

    static bool StartsWith(ReadOnlySpan<byte> data, ReadOnlySpan<byte> prefix) => data.StartsWith(prefix);

    /// <summary>The type of a file by its first bytes; a ZIP is opened to tell an Office or OpenDocument file from an archive.</summary>
    public static Kind Detect(ReadOnlySpan<byte> head, Func<Stream>? open = null)
    {
        if (head.Length == 0)
            return Kind.Unknown;
        if (head[..Math.Min(head.Length, 1024)].IndexOf("%PDF-"u8) >= 0)
            return Kind.Pdf;
        if (StartsWith(head, "PK\x03\x04"u8) || StartsWith(head, "PK\x05\x06"u8) || StartsWith(head, "PK\x07\x08"u8))
            return open == null ? Kind.Zip : ZipKind(open);
        if (StartsWith(head, "Rar!\x1A\x07"u8))
            return Kind.Rar;
        if (StartsWith(head, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]))
            return Kind.SevenZip;
        if (StartsWith(head, [0x1F, 0x8B]))
            return Kind.GZip;
        if (StartsWith(head, "BZh"u8) && head.Length > 3 && head[3] is >= (byte)'1' and <= (byte)'9')
            return Kind.BZip2;
        if (StartsWith(head, [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]))
            return Kind.Xz;
        if (head.Length > 262 && head[257..262].SequenceEqual("ustar"u8))
            return Kind.Tar;
        if (StartsWith(head, "{\\rtf"u8))
            return Kind.Rtf;
        if (StartsWith(head, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]))
            return open != null && OfficeEncrypted(open) ? Kind.EncryptedOffice : Kind.LegacyOffice;
        if (ImageText.IsPicture(head))
            return Kind.Picture;
        if (StartsWith(head, "MZ"u8) || StartsWith(head, [0x7F, 0x45, 0x4C, 0x46]))
            return Kind.Program;
        return LooksLikeText(head[..Math.Min(head.Length, 64 * 1024)]) ? Kind.Text : Kind.Unknown;
    }

    /// <summary>
    /// A password-protected Word, Excel or PowerPoint file (2007 and later) is an Office 97 container holding an
    /// «EncryptedPackage» stream. Its name is in the directory, whose first sector the header of the container names.
    /// </summary>
    static bool OfficeEncrypted(Func<Stream> open)
    {
        try
        {
            using var stream = open();
            var header = new byte[512];
            if (stream.ReadAtLeast(header, header.Length, throwOnEndOfStream: false) < header.Length)
                return false;
            int sectorSize = 1 << BitConverter.ToUInt16(header, 0x1E);
            uint first = BitConverter.ToUInt32(header, 0x30);
            if (sectorSize is < 512 or > 4096 || first >= 0xFFFFFFFA)
                return false;
            long offset = (first + 1L) * sectorSize;
            if (offset >= stream.Length)
                return false;
            stream.Position = offset;
            var directory = new byte[sectorSize * 4];
            int read = stream.ReadAtLeast(directory, directory.Length, throwOnEndOfStream: false);
            return directory.AsSpan(0, read).IndexOf("E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0"u8) >= 0;
        }
        catch (Exception ex) when (ex is IOException or NotSupportedException or ArgumentException)
        {
            return false;
        }
    }

    static Kind ZipKind(Func<Stream> open)
    {
        try
        {
            using var stream = open();
            using var zip = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: false);
            var names = new HashSet<string>(zip.Entries.Take(5000).Select(e => e.FullName), StringComparer.Ordinal);
            if (names.Contains("[Content_Types].xml"))
            {
                if (names.Contains("word/document.xml") || names.Any(n => n.StartsWith("word/", StringComparison.Ordinal)))
                    return Kind.Docx;
                if (names.Any(n => n.StartsWith("xl/", StringComparison.Ordinal)))
                    return Kind.Xlsx;
                if (names.Any(n => n.StartsWith("ppt/", StringComparison.Ordinal)))
                    return Kind.Pptx;
            }
            var mimetype = zip.GetEntry("mimetype");
            if (mimetype != null && mimetype.Length < 200)
            {
                using var reader = new StreamReader(mimetype.Open(), Encoding.ASCII);
                string type = reader.ReadToEnd().Trim();
                if (type.StartsWith("application/vnd.oasis.opendocument.text", StringComparison.Ordinal))
                    return Kind.Odt;
                if (type.StartsWith("application/vnd.oasis.opendocument.spreadsheet", StringComparison.Ordinal))
                    return Kind.Ods;
                if (type.StartsWith("application/vnd.oasis.opendocument.presentation", StringComparison.Ordinal))
                    return Kind.Odp;
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException)
        {
            // A ZIP the framework cannot read (Deflate64, a damaged directory): left to the archive reader.
        }
        return Kind.Zip;
    }

    /// <summary>Text has no signature: no zero bytes and next to no control characters (UTF-16 is told by its byte order mark).</summary>
    static bool LooksLikeText(ReadOnlySpan<byte> head)
    {
        if (StartsWith(head, [0xEF, 0xBB, 0xBF]) || StartsWith(head, [0xFF, 0xFE]) || StartsWith(head, [0xFE, 0xFF]))
            return true;
        int control = 0;
        foreach (byte b in head)
        {
            if (b == 0)
                return false;
            if ((b < 0x20 && b is not (byte)'\t' and not (byte)'\n' and not (byte)'\r' and not 0x0C) || b == 0x7F)
                control++;
        }
        return control * 100 <= head.Length;
    }

    /// <summary>
    /// The text of a text file: UTF-8 or UTF-16 by its byte order mark, otherwise UTF-8 when it is valid, otherwise the
    /// Cyrillic code page of Windows (1251), in which most older files of Kazakhstan and Russia are written.
    /// </summary>
    public static string DecodeText(byte[] data, bool cut = false)
    {
        var span = data.AsSpan();
        if (span.StartsWith(new byte[] { 0xEF, 0xBB, 0xBF }))
            return Encoding.UTF8.GetString(data, 3, data.Length - 3);
        if (span.StartsWith(new byte[] { 0xFF, 0xFE }))
            return Encoding.Unicode.GetString(data, 2, (data.Length - 2) & ~1);
        if (span.StartsWith(new byte[] { 0xFE, 0xFF }))
            return Encoding.BigEndianUnicode.GetString(data, 2, (data.Length - 2) & ~1);
        int length = data.Length;
        if (cut)
        {
            // A letter of up to four bytes cut at the end of the window is dropped, not taken for another code page.
            int at = length - 1;
            while (at >= 0 && at > length - 4 && (data[at] & 0xC0) == 0x80)
                at--;
            if (at >= 0 && data[at] >= 0xC0)
                length = at;
        }
        try
        {
            return new UTF8Encoding(false, true).GetString(data, 0, length);
        }
        catch (DecoderFallbackException)
        {
            return Encoding.GetEncoding(1251).GetString(data, 0, data.Length);
        }
    }

    // ---------------------------------------------------------------- reading

    /// <summary>Reads a file from disk.</summary>
    public void ReadFile(string path)
    {
        var info = new FileInfo(path);
        var head = new byte[64 * 1024];
        int read;
        using (var file = Open(path))
            read = file.ReadAtLeast(head, head.Length, throwOnEndOfStream: false);
        var start = head.AsSpan(0, read);
        AddKeys(start);
        var kind = Detect(start, () => Open(path));
        Format = kind;
        if (IsArchive(kind))
        {
            if (info.Length > MaxArchiveBytes)
            {
                Skip("size_limit");
                return;
            }
            using var stream = Open(path);
            Unpack(stream, kind, 1);
            return;
        }
        if (info.Length > MaxDocumentBytes && kind != Kind.Text)
        {
            Skip("size_limit");
            return;
        }
        // A text file is read up to the size the detectors search; the rest of a larger log is left out.
        byte[] data;
        long wanted = kind == Kind.Text ? Math.Min(info.Length, 4L * Tally.MaxTextPerDocument) : info.Length;
        using (var file = Open(path))
        {
            data = new byte[wanted];
            data = data[..file.ReadAtLeast(data, data.Length, throwOnEndOfStream: false)];
        }
        Read(data, kind, 0, cut: wanted < info.Length);
    }

    static FileStream Open(string path) => new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

    void AddKeys(ReadOnlySpan<byte> head)
    {
        var kinds = ContentInspection.KeyContainers(head);
        if (kinds.Count == 0)
            return;
        if (keyContainers.Count < 100)
            keyContainers.AddRange(kinds);
        Tally.AddKeyContainers(kinds.Count);
    }

    /// <summary>Reads one document or archive held in memory.</summary>
    void Read(byte[] data, Kind kind, int depth, bool cut = false)
    {
        try
        {
            switch (kind)
            {
                case Kind.Text:
                    AddText(DecodeText(data, cut));
                    Documents++;
                    break;
                case Kind.Pdf:
                    ReadPdf(data);
                    break;
                case Kind.Docx or Kind.Xlsx or Kind.Pptx:
                    ReadOffice(data);
                    break;
                case Kind.Odt or Kind.Ods or Kind.Odp:
                    ReadOpenDocument(data);
                    break;
                case Kind.Rtf:
                    AddText(Rtf.Text(data, Tally.MaxTextPerDocument));
                    Documents++;
                    break;
                case Kind.Picture:
                    if (!ImageText.Available)
                    {
                        OcrMissing = true;
                        break;
                    }
                    if (ReadPictures([() => data]))
                        Documents++;
                    else
                        Unsupported++;
                    break;
                case Kind.EncryptedOffice:
                    Encrypted++;
                    break;
                case var archive when IsArchive(archive):
                    using (var stream = new MemoryStream(data, writable: false))
                        Unpack(stream, archive, depth + 1);
                    break;
                default:
                    Unsupported++;
                    break;
            }
        }
        catch (Exception ex) when (IsEncryption(ex))
        {
            Encrypted++;
        }
        catch (Exception ex) when (IsDamage(ex))
        {
            Damaged++;
        }
    }

    static bool IsEncryption(Exception ex) =>
        ex is SharpCompress.Common.CryptographicException
        || ex.GetType().Name.Contains("Encrypt", StringComparison.Ordinal)
        || ex.Message.Contains("password", StringComparison.OrdinalIgnoreCase)
        || ex.Message.Contains("encrypt", StringComparison.OrdinalIgnoreCase);

    static bool IsDamage(Exception ex) =>
        ex
            is InvalidDataException
                or XmlException
                or IOException
                or DecoderFallbackException
                or ArgumentException
                or InvalidOperationException
                or NotSupportedException
                or IndexOutOfRangeException
                or OverflowException
                or FormatException
                or SharpCompress.Common.SharpCompressException
        || ex.GetType().Namespace?.StartsWith("UglyToad", StringComparison.Ordinal) == true;

    /// <summary>Opens an archive and reads its members one by one, in the order they are stored (solid archives too).</summary>
    void Unpack(Stream stream, Kind kind, int depth)
    {
        if (depth > MaxDepth)
        {
            Skip("archive_depth");
            return;
        }
        if (kind is Kind.GZip or Kind.BZip2 or Kind.Xz)
        {
            Decompress(stream, kind, depth);
            return;
        }
        try
        {
            using var archive = ArchiveFactory.OpenArchive(stream, new SharpCompress.Readers.ReaderOptions { LeaveStreamOpen = true });
            // A solid archive (and 7z) is unpacked in one pass, in the order of its members; any other member by member.
            if (archive.IsSolid || archive.Type == SharpCompress.Common.ArchiveType.SevenZip)
            {
                using var reader = archive.ExtractAllEntries();
                while (reader.MoveToNextEntry())
                    if (!Member(reader.Entry, reader.OpenEntryStream, depth))
                        break;
            }
            else
                foreach (var entry in archive.Entries)
                    if (!Member(entry, entry.OpenEntryStream, depth))
                        break;
        }
        catch (Exception ex) when (IsEncryption(ex))
        {
            // RAR and 7z can encrypt the list of members too: nothing can be read without the password.
            Encrypted++;
        }
        catch (Exception ex) when (IsDamage(ex))
        {
            Damaged++;
        }
    }

    /// <summary>
    /// A single compressed stream (gzip, bzip2, xz) holds one file, often a tar archive (.tar.gz): it is unpacked
    /// within the same limits and read as a member.
    /// </summary>
    void Decompress(Stream stream, Kind kind, int depth)
    {
        long room = Math.Min(MaxDocumentBytes, MaxUnpackedBytes - unpacked);
        if (room <= 0)
        {
            Skip("archive_limit");
            return;
        }
        byte[] data;
        try
        {
            Stream unpacking = kind switch
            {
                Kind.GZip => new GZipStream(stream, CompressionMode.Decompress, leaveOpen: true),
                Kind.BZip2 => SharpCompress.Compressors.BZip2.BZip2Stream.Create(
                    stream,
                    SharpCompress.Compressors.CompressionMode.Decompress,
                    decompressConcatenated: true,
                    leaveOpen: true,
                    tolerateTruncatedStream: false
                ),
                _ => new SharpCompress.Compressors.Xz.XZStream(stream),
            };
            data = Bounded(unpacking, room);
        }
        catch (Exception ex) when (IsDamage(ex))
        {
            Damaged++;
            return;
        }
        members++;
        if (data.Length > room)
        {
            unpacked += room;
            Skip("size_limit");
            return;
        }
        unpacked += data.Length;
        AddKeys(data.AsSpan(0, Math.Min(data.Length, 64 * 1024)));
        Read(data, Detect(data, () => new MemoryStream(data, writable: false)), depth);
    }

    /// <summary>Reads one member of an archive; false when no further member may be read (a limit is reached).</summary>
    bool Member(SharpCompress.Common.IEntry entry, Func<Stream> open, int depth)
    {
        if (entry.IsDirectory)
            return true;
        if (++members > MaxMembers)
        {
            Skip("archive_limit");
            return false;
        }
        if (Late)
        {
            Skip("time_limit");
            return false;
        }
        if (entry.IsEncrypted)
        {
            Encrypted++;
            return true;
        }
        long room = Math.Min(MaxDocumentBytes, MaxUnpackedBytes - unpacked);
        if (room <= 0 || entry.Size > room)
        {
            Skip(room <= 0 ? "archive_limit" : "size_limit");
            return room > 0;
        }
        byte[] data;
        try
        {
            data = Bounded(open(), room);
        }
        catch (Exception ex) when (IsEncryption(ex))
        {
            Encrypted++;
            return true;
        }
        if (data.Length > room)
        {
            // The size in the header was false (an archive bomb says it is small).
            unpacked += room;
            Skip("size_limit");
            return true;
        }
        unpacked += data.Length;
        AddKeys(data.AsSpan(0, Math.Min(data.Length, 64 * 1024)));
        var inner = Detect(data, () => new MemoryStream(data, writable: false));
        Read(data, inner, depth);
        return true;
    }

    /// <summary>Reads a stream into memory, at most one byte more than allowed (so a longer stream is known to be longer).</summary>
    static byte[] Bounded(Stream source, long limit)
    {
        using (source)
        {
            using var copy = new MemoryStream();
            var buffer = new byte[81920];
            int read;
            while (copy.Length <= limit && (read = source.Read(buffer, 0, (int)Math.Min(buffer.Length, limit + 1 - copy.Length))) > 0)
                copy.Write(buffer, 0, read);
            return copy.ToArray();
        }
    }

    void ReadPdf(byte[] data)
    {
        using var pdf = PdfDocument.Open(data);
        if (pdf.NumberOfPages > 300)
        {
            Skip("page_limit");
            return;
        }
        var output = new StringBuilder();
        foreach (var page in pdf.GetPages())
        {
            ContentInspection.AppendPdfPage(output, page);
            if (output.Length >= Tally.MaxTextPerDocument || Late)
                break;
        }
        // A scan has pictures and next to no text: what is written on the pictures is read instead.
        if (output.ToString().Count(c => !char.IsWhiteSpace(c)) < 40 * pdf.NumberOfPages)
        {
            if (ImageText.Available)
                ReadPictures(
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
                    output
                );
            else if (pdf.GetPages().Take(10).Any(page => page.GetImages().Any()))
                OcrMissing = true;
        }
        AddText(output.ToString());
        Documents++;
    }

    static XmlReaderSettings Safe =>
        new()
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 16 * 1024 * 1024,
        };

    static void AppendXml(StringBuilder output, Stream stream)
    {
        using var reader = XmlReader.Create(stream, Safe);
        var doc = XDocument.Load(reader);
        foreach (var value in doc.DescendantNodes().OfType<XText>())
        {
            output.Append(value.Value).Append(' ');
            if (output.Length >= Tally.MaxTextPerDocument)
                return;
        }
    }

    void ReadOffice(byte[] data)
    {
        using var archive = new ZipArchive(new MemoryStream(data, writable: false), ZipArchiveMode.Read);
        // Pictures inside a document do not count: only the XML that carries its text is expanded.
        if (archive.Entries.Count > 5000 || archive.Entries.Where(e => e.FullName.EndsWith(".xml")).Sum(e => e.Length) > 32 * 1024 * 1024)
        {
            Skip("archive_limit");
            return;
        }
        var output = new StringBuilder();
        foreach (
            var entry in archive.Entries.Where(e =>
                e.FullName.EndsWith(".xml")
                && (e.FullName.StartsWith("word/") || e.FullName.StartsWith("xl/") || e.FullName.StartsWith("ppt/slides/") || e.FullName.StartsWith("ppt/notesSlides/"))
            )
        )
        {
            using var stream = entry.Open();
            AppendXml(output, stream);
            if (output.Length >= Tally.MaxTextPerDocument)
                break;
        }
        // Pictures pasted into the document: a photo of an identity card in a letter or a statement.
        ReadEmbeddedPictures(archive, "/media/", output);
        AddText(output.ToString());
        Documents++;
    }

    void ReadOpenDocument(byte[] data)
    {
        using var archive = new ZipArchive(new MemoryStream(data, writable: false), ZipArchiveMode.Read);
        var output = new StringBuilder();
        foreach (string name in new[] { "content.xml", "styles.xml" })
        {
            var entry = archive.GetEntry(name);
            if (entry == null)
                continue;
            if (entry.Length > 32 * 1024 * 1024)
            {
                Skip("archive_limit");
                return;
            }
            using var stream = entry.Open();
            AppendXml(output, stream);
        }
        ReadEmbeddedPictures(archive, "Pictures/", output);
        AddText(output.ToString());
        Documents++;
    }

    void ReadEmbeddedPictures(ZipArchive archive, string folder, StringBuilder output)
    {
        var candidates = archive
            .Entries.Where(e => e.FullName.Contains(folder, StringComparison.OrdinalIgnoreCase) && e.Length >= SmallPictureBytes && e.Length <= MaxDocumentBytes)
            .OrderByDescending(e => e.Length)
            .ToList();
        if (candidates.Count == 0)
            return;
        if (!ImageText.Available)
        {
            OcrMissing = true;
            return;
        }
        ReadPictures(
            candidates.Select(e => (Func<byte[]?>)(() =>
            {
                using var stream = e.Open();
                return Bounded(stream, MaxDocumentBytes);
            })),
            output
        );
    }

    /// <summary>Reads text on pictures, largest first, within the number and the time allowed (OCR of Windows).</summary>
    bool ReadPictures(IEnumerable<Func<byte[]?>> source, StringBuilder? into = null)
    {
        bool read = false;
        int here = 0;
        foreach (var picture in source)
        {
            if (here >= PicturesPerDocument || pictures >= MaxPictures || clock.Elapsed > ReadingTime)
            {
                if (clock.Elapsed > ReadingTime)
                    Skip("time_limit");
                break;
            }
            byte[]? bytes = picture();
            if (bytes == null || !ImageText.IsPicture(bytes))
                continue;
            here++;
            pictures++;
            string found = ImageText.Read(bytes);
            if (found.Length == 0)
                continue;
            Ocr = true;
            read = true;
            if (into != null)
                into.Append('\n').Append(found).Append('\n');
            else
                AddText(found);
        }
        return read;
    }

    /// <summary>
    /// What the parser process answers: the status, the reason when the file could not be read, the counts of the
    /// classifiers, the text for the rules on words and expressions, the kinds of key containers.
    /// </summary>
    public System.Text.Json.Nodes.JsonObject Answer()
    {
        var counts = Tally.Result();
        string status,
            reason;
        bool found = counts.Count > 0;
        bool archive = IsArchive(Format);
        string reading = Limit.Length > 0 ? Limit : "";
        if (found)
            (status, reason) = ("inspected", "");
        else if (Encrypted > 0)
            (status, reason) = ("not_inspected", "encrypted");
        else if (Damaged > 0)
            (status, reason) = ("not_inspected", "damaged");
        else if (Skipped > 0)
            (status, reason) = ("not_inspected", reading);
        else if (Documents > 0 && text.Length > 0)
            (status, reason) = ("inspected", "");
        else if (OcrMissing)
            (status, reason) = ("not_inspected", "ocr_unavailable");
        else if (Documents > 0)
            (status, reason) = ("not_inspected", "no_extractable_text");
        else if (archive && members == 0)
            (status, reason) = ("not_inspected", "empty_archive");
        else
            (status, reason) = ("not_inspected", "unsupported_format");
        var answer = new System.Text.Json.Nodes.JsonObject
        {
            ["status"] = status,
            ["reason"] = reason,
            ["text"] = status == "inspected" ? Text : "",
            ["ocr"] = Ocr,
            ["format"] = Name(Format),
            ["classifications"] = new System.Text.Json.Nodes.JsonObject(
                counts.Select(c => new KeyValuePair<string, System.Text.Json.Nodes.JsonNode?>(c.Key, c.Value))
            ),
            ["key_containers"] = new System.Text.Json.Nodes.JsonArray(keyContainers.Select(k => (System.Text.Json.Nodes.JsonNode)k).ToArray()),
        };
        if (archive)
        {
            answer["archive_documents"] = Documents;
            answer["archive_members"] = members;
        }
        // Something was found although part of the file could not be read: the finding stands, the gap is told.
        if (Encrypted > 0 || Damaged > 0 || Skipped > 0)
        {
            answer["partial"] = true;
            answer["unread_encrypted"] = Encrypted;
            answer["unread_damaged"] = Damaged;
            answer["unread_limit"] = Skipped;
            if (Limit.Length > 0)
                answer["limit"] = Limit;
        }
        return answer;
    }
}

/// <summary>The text of an RTF document: the words of its body, without fonts, styles, pictures and embedded objects.</summary>
static class Rtf
{
    static readonly HashSet<string> Skipped =
    [
        "fonttbl",
        "colortbl",
        "stylesheet",
        "info",
        "pict",
        "object",
        "objdata",
        "themedata",
        "colorschememapping",
        "datastore",
        "latentstyles",
        "listtable",
        "listoverridetable",
        "rsidtbl",
        "generator",
        "xmlnstbl",
        "mmathPr",
        "filetbl",
        "revtbl",
        "fldinst",
        "pgdsctbl",
        "operator",
        "nonshppict",
    ];

    public static string Text(byte[] data, int limit)
    {
        var output = new StringBuilder();
        var groups = new Stack<(bool Skip, int Uc)>();
        bool skip = false;
        int uc = 1,
            pending = 0;
        Encoding page = Encoding.GetEncoding(1252);
        var bytes = new List<byte>();
        void Flush()
        {
            if (bytes.Count == 0)
                return;
            if (!skip)
                output.Append(page.GetString(bytes.ToArray()));
            bytes.Clear();
        }
        void Emit(char c)
        {
            Flush();
            if (pending > 0)
            {
                pending--;
                return;
            }
            if (!skip)
                output.Append(c);
        }
        int i = 0;
        while (i < data.Length && output.Length < limit)
        {
            byte c = data[i];
            if (c == '{')
            {
                Flush();
                groups.Push((skip, uc));
                i++;
                continue;
            }
            if (c == '}')
            {
                Flush();
                if (groups.Count > 0)
                    (skip, uc) = groups.Pop();
                pending = 0;
                i++;
                continue;
            }
            if (c is (byte)'\r' or (byte)'\n')
            {
                i++;
                continue;
            }
            if (c != '\\')
            {
                if (pending > 0)
                {
                    pending--;
                    i++;
                    continue;
                }
                if (c < 0x80)
                    Emit((char)c);
                else if (!skip)
                    bytes.Add(c);
                i++;
                continue;
            }
            // A control word or a control symbol.
            i++;
            if (i >= data.Length)
                break;
            byte n = data[i];
            if (n is (byte)'\\' or (byte)'{' or (byte)'}')
            {
                Emit((char)n);
                i++;
                continue;
            }
            if (n == '\'')
            {
                if (i + 2 < data.Length && byte.TryParse(Encoding.ASCII.GetString(data, i + 1, 2), System.Globalization.NumberStyles.HexNumber, null, out byte value))
                {
                    if (pending > 0)
                        pending--;
                    else if (!skip)
                        bytes.Add(value);
                }
                i += 3;
                continue;
            }
            if (n == '*')
            {
                skip = true;
                i++;
                continue;
            }
            if (n is (byte)'~')
            {
                Emit(' ');
                i++;
                continue;
            }
            if (n is (byte)'-' or (byte)'_')
            {
                if (n == '_')
                    Emit('-');
                i++;
                continue;
            }
            if (n is (byte)'\r' or (byte)'\n')
            {
                Emit('\n');
                i++;
                continue;
            }
            if (!char.IsAsciiLetter((char)n))
            {
                i++;
                continue;
            }
            int start = i;
            while (i < data.Length && char.IsAsciiLetter((char)data[i]))
                i++;
            string word = Encoding.ASCII.GetString(data, start, i - start);
            int? parameter = null;
            int numberStart = i;
            if (i < data.Length && (data[i] == '-' || char.IsAsciiDigit((char)data[i])))
            {
                i++;
                while (i < data.Length && char.IsAsciiDigit((char)data[i]))
                    i++;
                if (int.TryParse(Encoding.ASCII.GetString(data, numberStart, i - numberStart), out int number))
                    parameter = number;
            }
            if (i < data.Length && data[i] == ' ')
                i++;
            switch (word)
            {
                case "par" or "line" or "row" or "sect" or "page":
                    Emit('\n');
                    break;
                case "tab" or "cell":
                    Emit('\t');
                    break;
                case "u" when parameter.HasValue:
                    int code = parameter.Value < 0 ? parameter.Value + 65536 : parameter.Value;
                    Flush();
                    if (!skip)
                        output.Append((char)code);
                    pending = uc;
                    break;
                case "uc" when parameter.HasValue:
                    uc = Math.Max(0, parameter.Value);
                    break;
                case "ansicpg" when parameter.HasValue:
                    try
                    {
                        Flush();
                        page = Encoding.GetEncoding(parameter.Value);
                    }
                    catch (Exception ex) when (ex is ArgumentException or NotSupportedException) { }
                    break;
                case "bin" when parameter.HasValue:
                    i += Math.Max(0, parameter.Value);
                    break;
                default:
                    if (Skipped.Contains(word))
                        skip = true;
                    break;
            }
        }
        Flush();
        return output.ToString();
    }
}
