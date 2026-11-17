using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using System.Text.Json;

/// <summary>
/// Self-test of reading files whatever they are called and whatever holds them (ТЗ 2.1, CI-04, CI-08, CI-09): archives
/// made by the real archivers (RAR 5, 7-Zip, Info-ZIP — <see cref="ArchiveSamples"/>), archives inside archives,
/// encrypted archives and documents, an archive bomb, renamed files, RTF, OpenDocument, older code pages, and the
/// detectors the agent shares with the server. Every sample goes through the parser process the agent uses for
/// removable media and for files on their way to a site. The numbers in the samples are made up.
/// </summary>
static class ArchiveSelfTest
{
    const string Iin = "900515300018";

    public static async Task<string> Run(string folder)
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        int checks = 0;
        async Task<JsonElement> Expect(string name, byte[] content, string status, string? reason = null, string? format = null, params string[] found)
        {
            string path = Path.Combine(folder, name);
            File.WriteAllBytes(path, content);
            var result = await ContentInspection.InspectIsolated(path, CancellationToken.None);
            var counts = ContentInspection.CountsOf(result);
            string got = result.GetProperty("status").GetString() ?? "";
            string why = result.TryGetProperty("reason", out var r) ? r.GetString() ?? "" : "";
            string kind = result.TryGetProperty("format", out var f) ? f.GetString() ?? "" : "";
            if (
                got != status
                || (reason != null && why != reason)
                || (format != null && kind != format)
                || found.Any(id => !counts.ContainsKey(id))
                || (found.Length == 0 && status == "inspected" && counts.Count > 0 && name.StartsWith("clean", StringComparison.Ordinal))
            )
                throw new Exception(
                    $"Content: {name}: expected {status}/{reason}/{format} with {string.Join(",", found)}, got {got}/{why}/{kind} with {string.Join(",", counts.Select(c => c.Key + "=" + c.Value))}"
                );
            checks++;
            return result;
        }

        // Archives made by the real programs.
        await Expect("plain.rar", Convert.FromBase64String(ArchiveSamples.plain_rar), "inspected", format: "rar", found: ["kz_iin", "confidential_marker"]);
        var solid = await Expect("solid.rar", Convert.FromBase64String(ArchiveSamples.solid_rar), "inspected", format: "rar", found: ["kz_iin"]);
        if (solid.GetProperty("archive_documents").GetInt32() != 3)
            throw new Exception("Content: a solid RAR was not read member by member");
        await Expect("plain.7z", Convert.FromBase64String(ArchiveSamples.plain_7z), "inspected", format: "7z", found: ["kz_iin"]);
        foreach (
            var (name, sample) in new[]
            {
                ("encrypted-files.rar", ArchiveSamples.encrypted_files_rar),
                ("encrypted-headers.rar", ArchiveSamples.encrypted_headers_rar),
                ("encrypted-files.7z", ArchiveSamples.encrypted_files_7z),
                ("encrypted-headers.7z", ArchiveSamples.encrypted_headers_7z),
                ("encrypted-zipcrypto.zip", ArchiveSamples.encrypted_zipcrypto_zip),
                ("encrypted-aes.zip", ArchiveSamples.encrypted_aes_zip),
            }
        )
            await Expect(name, Convert.FromBase64String(sample), "not_inspected", "encrypted");

        // A ZIP with a Word document and a clean text; an ODT in a ZIP in a .tar.gz.
        byte[] docx = Docx("Заявление. ИИН " + Iin + ".");
        var zipped = await Expect(
            "documents.zip",
            Zip(("заявление.docx", docx), ("readme.txt", Encoding.UTF8.GetBytes("Обычный текст."))),
            "inspected",
            format: "zip",
            found: ["kz_iin"]
        );
        if (zipped.GetProperty("archive_documents").GetInt32() != 2)
            throw new Exception("Content: not every document of a ZIP was read");
        byte[] odt = Odt("Номер карты 4111 1111 1111 1111, ИИН " + Iin);
        await Expect("nested.tar.gz", TarGz(("inner.zip", Zip(("карта.odt", odt))), ("clean.txt", "ничего"u8.ToArray())), "inspected", format: "gzip", found: ["kz_iin", "payment_card"]);

        // An encrypted member hides what it holds: nothing else found means «not inspected»; a finding next to it stands.
        byte[] locked = Convert.FromBase64String(ArchiveSamples.encrypted_zipcrypto_zip);
        await Expect("clean-with-locked.zip", Zip(("locked.zip", locked), ("readme.txt", "Обычный текст."u8.ToArray())), "not_inspected", "encrypted");
        var partial = await Expect("found-with-locked.zip", Zip(("locked.zip", locked), ("заявление.docx", docx)), "inspected", found: ["kz_iin"]);
        if (!partial.TryGetProperty("partial", out var isPartial) || !isPartial.GetBoolean())
            throw new Exception("Content: an archive with an unreadable member was not marked partial");

        // Limits: an archive nested too deep, an archive bomb.
        byte[] deep = Encoding.UTF8.GetBytes("ИИН " + Iin);
        for (int level = 0; level < 7; level++)
            deep = Zip(($"level{level}.zip", deep));
        await Expect("deep.zip", deep, "not_inspected", "archive_depth");
        await Expect("bomb.zip", Zip(("zeros.txt", new byte[40 * 1024 * 1024])), "not_inspected", "size_limit");

        // The type is told by the bytes: a document renamed to a picture, a program renamed to text.
        await Expect("фото.jpg", docx, "inspected", format: "docx", found: ["kz_iin"]);
        byte[] program = new byte[4096];
        using (var self = File.OpenRead(Environment.ProcessPath!))
            self.ReadExactly(program);
        await Expect("clean-notes.txt", program, "not_inspected", "unsupported_format", "program");

        // RTF with a Cyrillic code page and \u letters of Kazakh; OpenDocument on its own; older code pages; UTF-16.
        // The letters of «құпия» as RTF writes letters outside its code page: a backslash, u, the number, a fallback.
        string kazakh = string.Concat(new[] { 1179, 1201, 1087, 1080, 1103 }.Select(code => (char)92 + "u" + code + "?"));
        string slash = ((char)92).ToString();
        string rtf =
            "{" + slash + "rtf1" + slash + "ansi" + slash + "ansicpg1251{" + slash + "fonttbl{" + slash + "f0 Arial;}}{" + slash + "*" + slash + "generator Test;}"
            + slash + "f0 " + slash + "'c8" + slash + "'c8" + slash + "'cd " + Iin + " " + kazakh + slash + "par}";
        await Expect("письмо.rtf", Encoding.ASCII.GetBytes(rtf), "inspected", format: "rtf", found: ["kz_iin", "confidential_marker"]);
        await Expect("карта.odt", odt, "inspected", format: "odt", found: ["payment_card"]);
        await Expect("старый.txt", Encoding.GetEncoding(1251).GetBytes("Паспорт N12345678, конфиденциально"), "inspected", format: "text", found: ["kz_id_document", "confidential_marker"]);
        await Expect("unicode.txt", [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes("ИИН " + Iin)], "inspected", found: ["kz_iin"]);

        // A password-protected Word file (an Office 97 container with an EncryptedPackage stream).
        await Expect("договор.docx", EncryptedOffice(), "not_inspected", "encrypted", "ms_office_encrypted");

        // The detectors the agent shares with the server: BIN, phone, personal and medical data.
        string bin = Bin();
        await Expect(
            "реквизиты.txt",
            Encoding.UTF8.GetBytes($"БИН {bin}, тел. +7 701 123 45 67. Обработка персональных данных. Диагноз: здоров."),
            "inspected",
            found: ["kz_bin", "kz_phone", "personal_data_marker", "medical_data"]
        );
        var counts = ContentInspection.Counts($"ИИН {Iin} и снова {Iin}; 8 (701) 123-45-67; +7 701 123 45 67; телефон России +7 916 123 45 67");
        if (counts.GetValueOrDefault("kz_iin") != 1 || counts.GetValueOrDefault("kz_phone") != 1)
            throw new Exception("Content: distinct values were not counted once (" + string.Join(",", counts.Select(c => c.Key + "=" + c.Value)) + ")");
        if (ContentInspection.ValidIin("901315300018"))
            throw new Exception("Content: an IIN with month 13 was accepted");

        // The condition «content not inspected» (CI-09): an encrypted archive leaves neither on a medium nor to a site.
        var none = new Dictionary<string, int>();
        var lockedOnMedia = JsonSerializer.SerializeToElement(
            new { id = "p-locked", name = "Зашифрованные архивы", version = 1, channel = "file", mode = "block", location = "removable", condition = "uninspected", value = "encrypted" }
        );
        var anyReason = JsonSerializer.SerializeToElement(new { channel = "file", mode = "block", location = "removable", condition = "uninspected", value = "" });
        var lockedOnWeb = JsonSerializer.SerializeToElement(new { channel = "web", mode = "block", condition = "uninspected", value = "encrypted, damaged" });
        if (
            !RemovableBlock.Matches(lockedOnMedia, @"E:\архив.zip", "S", none, null, "encrypted")
            || RemovableBlock.Matches(lockedOnMedia, @"E:\видео.mp4", "S", none, null, "unsupported_format")
            || RemovableBlock.Matches(lockedOnMedia, @"E:\архив.zip", "S", none, "текст", null)
            || !RemovableBlock.Matches(anyReason, @"E:\видео.mp4", "S", none, null, "unsupported_format")
            || !RemovableBlock.NeedsContent(lockedOnMedia)
            || !BrowserGate.Matches(lockedOnWeb, "архив.7z", "mail.kaztbu.edu.kz", none, null, unread: "encrypted")
            || !BrowserGate.Matches(lockedOnWeb, "архив.7z", "mail.kaztbu.edu.kz", none, null, unread: "damaged")
            || BrowserGate.Matches(lockedOnWeb, "фото.heic", "mail.kaztbu.edu.kz", none, null, unread: "unsupported_format")
            || BrowserGate.Matches(lockedOnWeb, "письмо", "mail.kaztbu.edu.kz", none, null, letter: true, unread: "encrypted")
        )
            throw new Exception("Content: the rule «content not inspected» was decided wrongly");
        string sets = ContentSetsTest();
        // AG-09: notices in Russian, Kazakh and English, placeholders kept.
        Texts.Check();
        try
        {
            string Refusal() => Texts.Say("Файл «{0}» не отправлен: это запрещено политикой «{1}».{2} Обратитесь в службу информационной безопасности.", "a.pdf", "P", Texts.Say(" Найдено: {0}.", Texts.Say("ИИН")));
            Texts.Force("kk");
            string kk = Refusal();
            Texts.Force("en");
            string en = Refusal();
            Texts.Force("ru");
            string ru = Refusal();
            if (!kk.Contains("ЖСН") || !kk.Contains("жіберілмеді") || !en.Contains("was not sent") || !en.Contains("IIN") || !ru.Contains("не отправлен") || !ru.Contains("ИИН"))
                throw new Exception($"Texts: {ru} | {kk} | {en}");
        }
        finally
        {
            Texts.Force(Environment.GetEnvironmentVariable("DLP_NOTICE_LANGUAGE"));
        }
        sets += "; notices in Russian, Kazakh and English";
        return sets + $"; files read by their bytes and archives opened ({checks} samples): RAR (solid too), 7z, ZIP, tar.gz, archives inside archives; encrypted archives and Word files «not inspected: encrypted», a finding next to an encrypted member stands; depth and size limits (archive bomb); a renamed document read, a renamed program not taken for text; RTF, ODT, code page 1251, UTF-16; the twelve detectors of the server (BIN, phone, personal and medical data among them)";
    }

    /// <summary>The reference text and key of the cross-check with the server (server/internal/core/contentsets_test.go).</summary>
    const string SampleReference =
        "Положение о защите персональных данных обучающихся и работников университета. "
        + "Настоящее положение определяет порядок обработки, хранения и передачи персональных данных. "
        + "Доступ к персональным данным имеют только работники, которым он необходим для исполнения обязанностей. "
        + "Білім алушылар мен қызметкерлердің дербес деректерін қорғау туралы ереже. "
        + "Персональные данные не передаются третьим лицам без письменного согласия субъекта, кроме случаев, установленных законом. "
        + "Ответственность за нарушение порядка обработки несут руководители структурных подразделений.";

    /// <summary>Reference documents and exports of exact data: the same numbers as the server, and the rules on them.</summary>
    static string ContentSetsTest()
    {
        var reference = ContentSets.Shingles(SampleReference).Order().ToArray();
        string cross = $"{reference.Length}:{reference[0]:x16}:{reference[^1]:x16}";
        if (cross != "19:05bef2127f12a4cc:ff078ef847e2520c")
            throw new Exception("Content sets: the shingles differ from the server's: " + cross);
        byte[] key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        string keyed = ContentSets.KeyedHash(key, "iin", ContentSets.Normalize("iin", "9005 1530 0018")).ToString("x16");
        if (keyed != "b30ab4b6129a2a08")
            throw new Exception("Content sets: the keyed hash differs from the server's: " + keyed);
        if (ContentSets.Normalize("text", "  Иванов   Пётр ") != "иванов петр" || ContentSets.Normalize("phone", "+7 (701) 123-45-67") != "7011234567")
            throw new Exception("Content sets: normalisation");
        ulong H(string kind, string value) => value.Length == 0 ? 0 : ContentSets.KeyedHash(key, kind, ContentSets.Normalize(kind, value));
        ulong[] rows =
        [
            H("iin", "900515300018"), H("text", "Иванов"), H("phone", "+77011234567"),
            H("iin", "880101400025"), H("text", "Петрова"), H("phone", ""),
        ];
        var sets = ContentSets.ForTest(key, ("doc", "fingerprint", "Положение о ПДн", reference, 0, 0), ("students", "edm", "Студенты", rows, 3, 2));
        var counts = new Dictionary<string, int>();
        sets.AddMatches("Сопроводительное письмо. " + SampleReference + " С уважением, отдел кадров.", counts);
        sets.AddMatches("Список: Иванов, ИИН 900515300018, тел. 8 701 123 45 67. Петрова — без номера.", counts);
        if (counts.GetValueOrDefault("fingerprint:doc") != 100 || counts.GetValueOrDefault("edm:students") != 1)
            throw new Exception("Content sets: " + string.Join(",", counts.Select(c => c.Key + "=" + c.Value)));
        var half = new Dictionary<string, int>();
        var words = SampleReference.Split(' ');
        sets.AddMatches(string.Join(" ; ", words.Take(words.Length / 2)).ToUpperInvariant(), half);
        if (half.GetValueOrDefault("fingerprint:doc") is < 30 or > 70)
            throw new Exception("Content sets: half of the document gave " + half.GetValueOrDefault("fingerprint:doc"));
        var share = JsonSerializer.SerializeToElement(new { channel = "file", mode = "block", location = "removable", condition = "fingerprint", value = "doc", minimum_matches = 30 });
        var students = JsonSerializer.SerializeToElement(new { channel = "web", mode = "block", condition = "edm", value = "students", minimum_matches = 1 });
        if (
            !RemovableBlock.Matches(share, @"E:\копия.docx", "S", counts, "текст")
            || RemovableBlock.Matches(share, @"E:\копия.docx", "S", new Dictionary<string, int> { ["fingerprint:doc"] = 20 }, "текст")
            || !BrowserGate.Matches(students, "список.xlsx", "web.telegram.org", counts, "текст")
            || !BrowserGate.Matches(students, "", "mail.kaztbu.edu.kz", counts, "текст", letter: true)
            || BrowserGate.Matches(students, "список.xlsx", "web.telegram.org", new Dictionary<string, int>(), "текст")
        )
            throw new Exception("Content sets: the rules on a reference document or an export were decided wrongly");
        return "reference documents and exports of exact data: the same hashes as the server, a whole copy and a half of a document, a row of an export found by IIN and surname, the rules on them for media, sites and letters";
    }

    static byte[] Zip(params (string Name, byte[] Data)[] entries)
    {
        using var memory = new MemoryStream();
        using (var zip = new ZipArchive(memory, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, data) in entries)
            {
                var entry = zip.CreateEntry(name, name == "mimetype" ? CompressionLevel.NoCompression : CompressionLevel.Optimal);
                using var stream = entry.Open();
                stream.Write(data);
            }
        return memory.ToArray();
    }

    static byte[] Docx(string text) =>
        Zip(
            ("[Content_Types].xml", "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>"u8.ToArray()),
            (
                "word/document.xml",
                Encoding.UTF8.GetBytes(
                    "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>"
                        + text
                        + "</w:t></w:r></w:p></w:body></w:document>"
                )
            )
        );

    static byte[] Odt(string text) =>
        Zip(
            ("mimetype", "application/vnd.oasis.opendocument.text"u8.ToArray()),
            (
                "content.xml",
                Encoding.UTF8.GetBytes(
                    "<office:document-content xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\"><office:body><office:text><text:p>"
                        + text
                        + "</text:p></office:text></office:body></office:document-content>"
                )
            )
        );

    static byte[] TarGz(params (string Name, byte[] Data)[] entries)
    {
        using var tar = new MemoryStream();
        using (var writer = new TarWriter(tar, TarEntryFormat.Pax, leaveOpen: true))
            foreach (var (name, data) in entries)
                writer.WriteEntry(new PaxTarEntry(TarEntryType.RegularFile, name) { DataStream = new MemoryStream(data) });
        using var packed = new MemoryStream();
        using (var gzip = new GZipStream(packed, CompressionLevel.Optimal, leaveOpen: true))
            gzip.Write(tar.ToArray());
        return packed.ToArray();
    }

    /// <summary>The smallest Office 97 container whose directory names an «EncryptedPackage» stream.</summary>
    static byte[] EncryptedOffice()
    {
        var file = new byte[1024];
        new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }.CopyTo(file, 0);
        BitConverter.GetBytes((ushort)0x003E).CopyTo(file, 0x18);
        BitConverter.GetBytes((ushort)0x0003).CopyTo(file, 0x1A);
        BitConverter.GetBytes((ushort)0xFFFE).CopyTo(file, 0x1C);
        BitConverter.GetBytes((ushort)9).CopyTo(file, 0x1E);
        BitConverter.GetBytes(0u).CopyTo(file, 0x30);
        Encoding.Unicode.GetBytes("Root Entry").CopyTo(file, 512);
        Encoding.Unicode.GetBytes("EncryptedPackage").CopyTo(file, 512 + 128);
        return file;
    }

    /// <summary>A made-up BIN that passes the check: registered in 2004-03, a resident legal entity.</summary>
    static string Bin()
    {
        for (int n = 0; n < 10000; n++)
        {
            string candidate = "0403400" + n.ToString("D4");
            for (int last = 0; last <= 9; last++)
                if (ContentInspection.ValidBin(candidate + last))
                    return candidate + last;
        }
        throw new Exception("Content: no BIN found for the sample");
    }
}
