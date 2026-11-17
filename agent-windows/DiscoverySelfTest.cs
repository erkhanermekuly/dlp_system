using System.IO.Compression;
using System.Text;
using System.Text.Json;

/// <summary>
/// Self-test of the search for data at rest (DS-01 … DS-03) on a folder made here: what is found and what is left out,
/// owner and readers of a file, the index that spares the second reading, the pause while the person works, and the
/// schedule. The numbers in the samples are made up.
/// </summary>
static class DiscoverySelfTest
{
    public static async Task<string> Run(string folder)
    {
        string place = Path.Combine(folder, "discovery");
        Directory.CreateDirectory(Path.Combine(place, "Документы", "Архив"));
        Directory.CreateDirectory(Path.Combine(place, "node_modules"));
        File.WriteAllBytes(Path.Combine(place, "Документы", "заявление.docx"), Docx("Заявление. ИИН 900515300018."));
        File.WriteAllText(Path.Combine(place, "Документы", "readme.txt"), "Расписание занятий на весенний семестр.");
        File.WriteAllBytes(Path.Combine(place, "Документы", "Архив", "старое.zip"), Zip(("список.txt", Encoding.UTF8.GetBytes("Иванов, ИИН 900515300018"))));
        File.WriteAllText(Path.Combine(place, "Документы", "программа.exe"), "ИИН 900515300018");
        File.WriteAllText(Path.Combine(place, "node_modules", "пакет.txt"), "ИИН 900515300018");

        string data = Path.Combine(folder, "discovery-agent");
        Directory.CreateDirectory(data);
        int inspected = 0;
        var scanner = new DiscoveryScanner(
            data,
            userIdle: () => null,
            inspect: (path, token) =>
            {
                Interlocked.Increment(ref inspected);
                return ContentInspection.InspectIsolated(path, token, lowPriority: true);
            }
        );
        var task = new DiscoveryScanner.TaskInfo("t1", "Проверка", [place], "once", 0, 0, 0, "", "");
        var found = new List<DiscoveryScanner.Finding>();
        var first = await scanner.ScanInBackground(task, found.Add, CancellationToken.None);
        var paths = found.Select(f => Path.GetFileName(f.path)).Order().ToArray();
        if (first.State != "done" || !paths.SequenceEqual(["заявление.docx", "старое.zip"]) || first.Scanned != 3 || inspected != 3)
            throw new Exception($"Discovery: {first.State}, scanned {first.Scanned}, read {inspected}, found {string.Join(",", paths)}");
        var docx = found.First(f => f.path.EndsWith(".docx"));
        if (docx.owner.Length == 0 || docx.readers.Length == 0 || docx.format != "docx" || docx.classifications.Length == 0)
            throw new Exception($"Discovery: owner «{docx.owner}», readers {docx.readers.Length}, format {docx.format}");
        // The second scan reads nothing again but reports the same findings.
        found.Clear();
        var second = scanner.Scan(task, found.Add, CancellationToken.None);
        if (second.State != "done" || found.Count != 2 || inspected != 3)
            throw new Exception($"Discovery: the index did not spare the second reading ({inspected} readings, {found.Count} findings)");
        // A changed file is read again.
        File.WriteAllText(Path.Combine(place, "Документы", "readme.txt"), "Теперь здесь ИИН 900515300018.");
        found.Clear();
        scanner.Scan(task, found.Add, CancellationToken.None);
        if (found.Count != 3 || inspected != 4)
            throw new Exception($"Discovery: a changed file was not read again ({inspected} readings, {found.Count} findings)");

        // DS-03: while the person works the scan waits.
        int asked = 0;
        var polite = new DiscoveryScanner(data, userIdle: () => ++asked <= 3 ? TimeSpan.Zero : TimeSpan.FromHours(1)) { PauseStep = TimeSpan.FromMilliseconds(30) };
        var waited = polite.Scan(task with { Id = "t2", IdleMinutes = 5 }, _ => { }, CancellationToken.None);
        if (waited.PausedSeconds == 0 && asked < 4)
            throw new Exception("Discovery: the scan did not wait for the person");
        using (var stop = new CancellationTokenSource())
        {
            stop.Cancel();
            if (polite.Scan(task with { Id = "t3" }, _ => { }, stop.Token).State != "stopped")
                throw new Exception("Discovery: a withdrawn task was not stopped");
        }

        // The schedule, in the local time of the computer.
        var at = new DateTime(2026, 11, 18, 14, 0, 0); // a Wednesday
        var daily = task with { Schedule = "daily", Hour = 13 };
        var weekly = task with { Schedule = "weekly", Weekday = 3, Hour = 13 };
        var monday = task with { Schedule = "weekly", Weekday = 1, Hour = 9 };
        DateTimeOffset Local(DateTime time) => new(time, TimeZoneInfo.Local.GetUtcOffset(time));
        if (
            !DiscoveryScanner.Due(daily, at, null)
            || !DiscoveryScanner.Due(daily, at, Local(at.AddDays(-1)))
            || DiscoveryScanner.Due(daily, at, Local(at.AddMinutes(-30)))
            || !DiscoveryScanner.Due(weekly, at, Local(at.AddDays(-2)))
            || DiscoveryScanner.Due(weekly, at.AddHours(-2), Local(at.AddDays(-2)))
            || DiscoveryScanner.Due(monday, at, Local(at.AddDays(-1)))
            || !DiscoveryScanner.Due(monday, at, Local(at.AddDays(-3)))
            || DiscoveryScanner.Due(task, at, Local(at.AddDays(-30)))
            || !DiscoveryScanner.Due(task with { RunNowAt = Local(at).ToString("O") }, at, Local(at.AddDays(-30)))
        )
            throw new Exception("Discovery: the schedule was decided wrongly");
        var parsed = DiscoveryScanner.Parse(
            JsonSerializer.SerializeToElement(new { discovery = new[] { new { id = "x", name = "n", paths = new[] { "fixed_drives" }, schedule = "weekly", weekday = 6, hour = 13, idle_minutes = 5, run_now_at = "", updated_at = "" } } })
        );
        if (parsed.Length != 1 || parsed[0].Paths[0] != "fixed_drives" || parsed[0].IdleMinutes != 5)
            throw new Exception("Discovery: the tasks of the server were read wrongly");
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        return "search for data at rest: a Word file and a ZIP with an IIN found with owner and readers, programs and node_modules left out, an unchanged file not read twice, a changed one read again, the scan waits while the person works and stops when withdrawn, daily and weekly schedule and «run now»";
    }

    static byte[] Zip(params (string Name, byte[] Data)[] entries)
    {
        using var memory = new MemoryStream();
        using (var zip = new ZipArchive(memory, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, data) in entries)
            {
                using var stream = zip.CreateEntry(name).Open();
                stream.Write(data);
            }
        return memory.ToArray();
    }

    static byte[] Docx(string text) =>
        Zip(
            ("[Content_Types].xml", "<Types/>"u8.ToArray()),
            ("word/document.xml", Encoding.UTF8.GetBytes("<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>" + text + "</w:t></w:r></w:p></w:body></w:document>"))
        );
}
