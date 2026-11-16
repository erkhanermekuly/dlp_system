using System.Drawing;
using System.Drawing.Imaging;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;

/// <summary>
/// Self-test of screen recording (special control 7.18 and server sessions 7.17). It works in the temporary
/// folder of the self-test and talks only to a loopback listener it starts itself. The one real picture of the
/// screen it takes stays in memory: it is checked, sent to that listener and dropped; nothing of it is written
/// to disk or to the console.
/// </summary>
static class WatchSelfTest
{
    const string First = "5b0c7a1e-2f4d-4c8b-9a6e-3d1f0b2c4e5a";
    const string Second = "0d9e8f7a-6b5c-4d3e-8f2a-1b0c9d8e7f6a";
    const string Third = "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d";
    const string Token = "self-test-token";

    public static async Task<string> Run(string folder)
    {
        var orders = Orders(Dir(folder, "watch-orders"));
        Exclusions(orders[0]);
        Throttle();
        SessionPolicies();
        SessionTracking(Dir(folder, "watch-sessions"));
        Spool(Dir(folder, "watch-spool"));
        Live(Dir(folder, "watch-live"));
        var (picture, summary) = Capture();
        await Upload(Dir(folder, "watch-upload"), picture);
        await Report(Dir(folder, "watch-report"));
        return summary;
    }

    static string Dir(string folder, string name) => Directory.CreateDirectory(Path.Combine(folder, name)).FullName;

    /// <summary>
    /// Live control: the request and the pictures pass between the agent and the helper through protected files,
    /// a file in use on one side never stops the other, and nothing is left when the viewing ends.
    /// </summary>
    static void Live(string root)
    {
        _ = new WatchSpool(root);
        string request = Path.Combine(root, "watch", "live.bin"),
            pictures = Path.Combine(root, "watch", "live");
        var now = DateTimeOffset.UtcNow;
        Check(LiveFiles.ReadRequest(root, now) == null, "A live request was read where none was written");
        Check(LiveFiles.WriteRequest(root, new LiveRequest(now.AddSeconds(15), 500, true, new WatchExclusions(["keepass.exe"], []))), "The live request could not be written");
        var known = LiveFiles.ReadRequest(root, now);
        Check(known is { interval_ms: 500, show_indicator: true } && known.exclusions.processes.SequenceEqual(["keepass.exe"]), "The live request did not survive its file");
        Check(File.ReadAllBytes(request).AsSpan().IndexOf("keepass"u8) < 0, "The live request is stored in clear");
        Check(LiveFiles.ReadRequest(root, now.AddSeconds(16)) == null, "A live request stayed in force after its term");
        using (new FileStream(request, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            Check(LiveFiles.ReadRequest(root, now, known) == known, "A live request being replaced ended the viewing");
        var info = new LiveFrameInfo("streaming", now.ToString("O"), "excel.exe", "Ведомость", 4, 3, 0, 1);
        byte[] first = [0xFF, 0xD8, 0xFF, 1],
            second = [0xFF, 0xD8, 0xFF, 2];
        Check(LiveFiles.WriteFrame(root, 3, info, first), "A live picture could not be written");
        Thread.Sleep(20);
        Check(LiveFiles.WriteFrame(root, 3, info, second), "The next live picture could not be written");
        var newest = LiveFiles.Newest(root);
        Check(newest is { } shown && shown.Jpeg.SequenceEqual(second) && shown.Info.window_title == "Ведомость", "The newest live picture was not the one read");
        Check(Directory.GetFiles(pictures).Length == 1, "An older live picture was left on disk");
        Check(File.ReadAllBytes(Directory.GetFiles(pictures)[0]).AsSpan().IndexOf("excel"u8) < 0, "A live picture is stored in clear");
        // The agent reading a picture must not stop the helper from writing the next one.
        using (new FileStream(Directory.GetFiles(pictures)[0], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            Thread.Sleep(20);
            Check(LiveFiles.WriteFrame(root, 3, info, first), "A picture being read stopped the next one");
        }
        Check(LiveFiles.Newest(root) is { } latest && latest.Jpeg.SequenceEqual(first), "The picture written while another was read is not the newest");
        LiveFiles.Clear(root);
        Check(!File.Exists(request) && Directory.GetFiles(pictures).Length == 0, "Live control left files behind");
        Check(LiveFiles.ReadRequest(root, now, known) == null, "A deleted live request kept the viewing going");
    }

    static void Check(bool condition, string failure)
    {
        if (!condition)
            throw new Exception(failure);
    }

    static WatchOrder[] Orders(string root)
    {
        var now = new DateTimeOffset(2026, 11, 11, 9, 0, 0, TimeSpan.Zero);
        var reply = JsonSerializer.SerializeToElement(
            new object[]
            {
                new
                {
                    order_id = First.ToUpperInvariant(),
                    username = @"UNIVERSITY\Ivanov",
                    interval_seconds = 15,
                    expires_at = "2026-12-01T09:00:00.000000+00:00",
                    show_indicator = true,
                    exclusions = new { processes = new[] { "KeePass.exe", " " }, titles = new[] { "интернет-банк", "" } },
                },
                new
                {
                    order_id = Second,
                    username = "",
                    interval_seconds = 0,
                    expires_at = "2026-11-11T09:00:05+00:00",
                    show_indicator = false,
                },
                new
                {
                    order_id = @"..\..\outside",
                    username = "ivanov",
                    expires_at = "2026-12-01T09:00:00+00:00",
                },
                new
                {
                    order_id = Third,
                    username = "ivanov",
                    expires_at = "next month",
                },
            }
        );
        var orders = WatchOrders.Parse(reply);
        Check(orders.Length == 2 && orders[0].order_id == First && orders[1].order_id == Second, "An order without a usable id or term was accepted");
        Check(
            orders[0] is { username: "ivanov", interval_seconds: 15, show_indicator: true }
                && orders[0].exclusions.processes.SequenceEqual(["KeePass.exe"])
                && orders[0].exclusions.titles.SequenceEqual(["интернет-банк"])
                && orders[1] is { username: "", interval_seconds: 1, show_indicator: false },
            "Order fields were read wrongly"
        );
        var bare = WatchOrders.Parse(JsonSerializer.SerializeToElement(new[] { new { order_id = Third, expires_at = "2026-12-01T09:00:00+00:00" } }));
        Check(
            bare.Length == 1 && bare[0] is { show_indicator: true, interval_seconds: 15, username: "" },
            "A reply without the indicator field made recording covert"
        );
        string[] For(string user, DateTimeOffset at) => WatchOrders.Matching(orders, user, at).Select(o => o.order_id).ToArray();
        Check(
            For(@"university\IVANOV", now).SequenceEqual([First, Second])
                && For("Ivanov@university.example", now).SequenceEqual([First, Second])
                && For("petrov", now).SequenceEqual([Second])
                && For("", now).Length == 0,
            "Orders were matched to the wrong session user"
        );
        Check(For("petrov", now.AddSeconds(5)).Length == 0, "An order was matched after its term");

        var state = new WatchState(root, now);
        state.Replace(orders, now);
        byte[] cache = File.ReadAllBytes(Path.Combine(root, "watch.bin"));
        Check(cache.AsSpan().IndexOf("ivanov"u8) < 0, "Order cache is stored in clear");
        Check(new WatchState(root, now).Orders.Length == 2, "Orders did not survive a restart");
        Check(
            new WatchState(root, now.AddSeconds(10)).Orders.Select(o => o.order_id).SequenceEqual([First]),
            "An expired order was loaded from the cache offline"
        );
        state.DropExpired(now.AddSeconds(10));
        Check(state.Orders.Length == 1 && WatchState.TryLoad(root, now)?.Length == 1, "An expired order stayed in force or in the cache without the server");
        state.Reject(First, now);
        state.Replace(orders, now.AddMinutes(1));
        Check(state.Orders.Length == 0 && WatchState.TryLoad(root, now)?.Length == 0, "A rejected order kept recording");
        state.Replace(orders, now.AddMinutes(11));
        Check(state.Orders.Select(o => o.order_id).SequenceEqual([First]), "A rejected order was never taken up again");
        File.WriteAllBytes(Path.Combine(root, "watch.bin"), [1, 2, 3, 4]);
        Check(
            WatchState.TryLoad(root, now)?.Length == 0 && WatchState.TryLoad(Path.Combine(root, "absent"), now)?.Length == 0,
            "An altered or missing cache produced orders"
        );
        return orders;
    }

    static void Exclusions(WatchOrder order)
    {
        Check(
            WatchOrders.Excluded(order, "keepass.exe", "Database.kdbx - KeePass")
                && WatchOrders.Excluded(order, "chrome.exe", "Вход — ИНТЕРНЕТ-БАНК — Google Chrome")
                && WatchOrders.Excluded(new WatchExclusions([@"C:\Program Files\KeePass\keepass"], []), "KEEPASS.EXE", ""),
            "An excluded window would be recorded"
        );
        Check(
            !WatchOrders.Excluded(order, "winword.exe", "Отчёт.docx - Word")
                && !WatchOrders.Excluded(order, "keepassxc.exe", "")
                && !WatchOrders.Excluded(order, "", ""),
            "A window outside the exclusions would pause recording"
        );
    }

    static void Throttle()
    {
        Check(
            WatchOrders.NextInterval(15, 15, 3) == 15
                && WatchOrders.NextInterval(15, 15, 7.9) == 15
                && WatchOrders.NextInterval(15, 15, 8.1) == 21
                && WatchOrders.NextInterval(15, 15, 16) == 40
                && WatchOrders.NextInterval(1, 1, 99) == 17
                && WatchOrders.NextInterval(15, 3000, 50) == 3600
                && WatchOrders.NextInterval(15, 15, 5, 4) == 25,
            "Interval did not grow with the load above the limit"
        );
        Check(
            WatchOrders.NextInterval(15, 40, 6) == 40
                && WatchOrders.NextInterval(15, 40, 3) == 20
                && WatchOrders.NextInterval(15, 20, 1) == 15
                && WatchOrders.NextInterval(15, 16, 3.9) == 15,
            "Interval did not return towards the ordered one"
        );
        int interval = 1;
        for (int period = 0; period < 20; period++)
            interval = WatchOrders.NextInterval(1, interval, 40.0 / interval);
        Check(interval > 1 && 40.0 / interval <= WatchOrders.CpuLimitPercent, "Throttle did not settle under the limit");
        for (int period = 0; period < 20; period++)
            interval = WatchOrders.NextInterval(1, interval, 4.0 / interval);
        Check(interval == 1, "Throttle did not release when the load fell");
        Check(WatchOrders.WindowFrameGap(15, 15) == 2000 && WatchOrders.WindowFrameGap(15, 45) == 6000, "Window frames ignore the throttle");
    }

    /// <summary>7.17: reading the "sessions" policy and deciding who is in scope.</summary>
    static void SessionPolicies()
    {
        SessionPolicy? Parse(object? sessions) => SessionPolicy.Parse(JsonSerializer.SerializeToElement(sessions));
        Check(Parse(null) == null && Parse("off") == null && Parse(new { scope = "everyone" }) == null, "A malformed session policy was not rejected");
        var all = Parse(new { scope = "all", interval_seconds = 3, show_indicator = false, exclusions = new { processes = new[] { "keepass.exe" } } })!;
        Check(
            all is { scope: "all", interval_seconds: 3, show_indicator: false } && all.accounts.Length == 0 && all.exclusions.processes.SequenceEqual(["keepass.exe"]),
            "The all-sessions policy was read wrongly"
        );
        var privileged = Parse(new { scope = "privileged", accounts = new[] { @"KAZUTB\A.Ivanov", "root@srv", "administrator" } })!;
        Check(
            privileged is { scope: "privileged", interval_seconds: 5, show_indicator: true } && privileged.accounts.SequenceEqual(["a.ivanov", "root", "administrator"]),
            "The privileged policy did not normalise its accounts or defaults"
        );
        Check(
            all.InScope(@"WIN\someone") && !all.InScope("")
                && privileged.InScope(@"KAZUTB\a.ivanov") && privileged.InScope("ADMINISTRATOR@win") && !privileged.InScope(@"WIN\guest"),
            "Session scope matching is wrong"
        );
        Check(Parse(new { scope = "privileged" })!.accounts.Length == 0 && !Parse(new { scope = "privileged" })!.InScope("anyone"), "Privileged without accounts recorded someone");
        Check(Parse(new { scope = "all", interval_seconds = 1 })!.interval_seconds == 2 && Parse(new { scope = "all", interval_seconds = 999 })!.interval_seconds == 300, "Session interval was not clamped to 2..300");
    }

    static LogonSession Live(int wts, long logon, string user, bool active = true) => new(wts, logon, active, user, "rdp", "10.0.0." + wts, "PC-" + wts);

    static readonly SessionPolicy AllScope = new(SessionPolicy.All, [], 5, true, new WatchExclusions([], []));

    /// <summary>7.17: session ids are assigned once and survive a restart; a refused session is dropped and not re-created.</summary>
    static void SessionTracking(string root)
    {
        var now = DateTimeOffset.UtcNow;
        var state = new SessionState(root, now);
        state.SetPolicy(AllScope, now);
        Check(SessionState.ForHelper(root, 11, 100, now) == null, "A session was recorded with no policy observed yet");
        state.Observe([Live(11, 100, @"WIN\admin"), Live(12, 200, @"WIN\admin")], now);
        var first = SessionState.ForHelper(root, 11, 100, now);
        Check(first is { } f && f.Ref.IsSession && f.Unit.IntervalSeconds == 5, "A tracked session gave the helper no unit");
        string id = first!.Value.Ref.Id;

        byte[] cache = File.ReadAllBytes(Path.Combine(root, "sessions.bin"));
        Check(cache.AsSpan().IndexOf("admin"u8) < 0, "Session cache is stored in clear");
        // Across a restart the same logon keeps its id; observing it again must not mint a new one.
        var restarted = new SessionState(root, now);
        restarted.Observe([Live(11, 100, @"WIN\admin")], now);
        Check(SessionState.ForHelper(root, 11, 100, now)?.Ref.Id == id, "A session id did not survive a restart");
        // A new logon that reuses the Windows session id (different logon time) is a different session.
        restarted.Observe([Live(11, 100, @"WIN\admin"), Live(11, 777, @"WIN\admin")], now);
        Check(SessionState.ForHelper(root, 11, 777, now) is { } other && other.Ref.Id != id, "A new logon reused the old session id");

        // Refused: the helper stops at once, and observing the same key within the pause does not bring it back.
        restarted.Reject(id, now);
        Check(SessionState.ForHelper(root, 11, 100, now) == null && !restarted.Deliverable(id), "A refused session kept recording");
        restarted.Observe([Live(11, 100, @"WIN\admin")], now);
        Check(SessionState.ForHelper(root, 11, 100, now) == null, "A refused session was re-created before the pause was over");
        restarted.Observe([Live(11, 100, @"WIN\admin")], now.AddMinutes(11));
        var reborn = SessionState.ForHelper(root, 11, 100, now.AddMinutes(11));
        Check(reborn is { } r && r.Ref.Id != id, "A session was not recordable again after the rejection pause");

        // Switching recording off closes every open session with policy_off.
        var off = new SessionState(root, now);
        off.SetPolicy(AllScope, now);
        off.Observe([Live(30, 1, @"WIN\admin")], now);
        off.Reported(off.PendingReports(now, TimeSpan.FromSeconds(60)).Select(x => x.id).ToList(), [], now);
        off.SetPolicy(null, now.AddSeconds(1));
        var ends = off.PendingReports(now.AddSeconds(1), TimeSpan.FromSeconds(60));
        Check(ends.Count == 1 && ends[0].end_reason == "policy_off" && ends[0].ended_at.Length > 0, "Switching sessions off did not close the open session");
    }

    static void Spool(string root)
    {
        var spool = new WatchSpool(root);
        var access = new DirectoryInfo(Path.Combine(root, "watch")).GetAccessControl();
        var allowed = new[]
        {
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            WindowsIdentity.GetCurrent().User!,
        };
        Check(
            access.AreAccessRulesProtected
                && access.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().All(rule => allowed.Contains(rule.IdentityReference)),
            "Spool folder is open to other accounts"
        );
        Check(
            RecordingRef.TryParse("order-" + First, out var parsedOrder) && parsedOrder == RecordingRef.OfOrder(First)
                && RecordingRef.TryParse("session-" + Second, out var parsedSession) && parsedSession.IsSession
                && !RecordingRef.TryParse("..", out _) && !RecordingRef.TryParse("order-nope", out _),
            "A spool folder name did not round-trip through its kind"
        );

        var order = RecordingRef.OfOrder(First);
        var now = DateTimeOffset.UtcNow;
        byte[] picture = new byte[6000];
        for (int n = 0; n < picture.Length; n++)
            picture[n] = (byte)(n * 31 + 7);
        FrameInfo Frame(TimeSpan age) =>
            new(Guid.NewGuid().ToString(), (now - age).ToString("O"), "interval", 0, 1, "ivanov", "winword.exe", "Отчёт.docx - Word", 1920, 1080);
        FrameInfo[] frames = [Frame(TimeSpan.FromHours(2)), Frame(TimeSpan.FromDays(8)), Frame(TimeSpan.FromHours(1)), Frame(TimeSpan.FromHours(3))];
        foreach (var frame in frames)
            spool.AddFrame(order, frame, picture);
        var pending = spool.Pending();
        string[] Ids() => spool.Pending().Where(e => e.Frame).Select(e => spool.ReadFrame(e.Path).Info.frame_id).ToArray();
        Check(Ids().SequenceEqual([frames[1].frame_id, frames[3].frame_id, frames[0].frame_id, frames[2].frame_id]), "Spool is not read oldest first");
        byte[] stored = File.ReadAllBytes(pending[0].Path);
        Check(
            stored.AsSpan().IndexOf(picture.AsSpan(0, 64)) < 0 && stored.AsSpan().IndexOf("ivanov"u8) < 0 && stored.AsSpan().IndexOf(Encoding.UTF8.GetBytes("Отчёт")) < 0,
            "A spooled frame is readable on disk"
        );
        var read = spool.ReadFrame(pending[2].Path);
        Check(read.Info == frames[0] && read.Jpeg.SequenceEqual(picture), "DPAPI round trip of a frame failed");
        Check(spool.Enforce(now) == 1 && Ids().Length == 3 && !Ids().Contains(frames[1].frame_id), "Frames older than seven days were kept");
        long roomForTwo = pending[0].Length * 5 / 2;
        Check(
            spool.Enforce(now, roomForTwo) == 1 && Ids().SequenceEqual([frames[0].frame_id, frames[2].frame_id]) && spool.Enforce(now, roomForTwo) == 0,
            "Size limit did not drop the oldest frame first"
        );

        // Kind of the spool folder survives: a new spool (as after a restart) reads an order and a session leftover apart.
        var session = RecordingRef.OfSession(Third);
        spool.AddFrame(session, Frame(TimeSpan.FromMinutes(5)), picture);
        var reopened = new WatchSpool(root);
        Check(
            reopened.Pending().Count(e => e.Ref.Kind == RecordingRef.Order) == 2 && reopened.Pending().Count(e => e.Ref.IsSession) == 1,
            "A spool leftover lost its kind across a restart"
        );
        Check(reopened.HasPending(session) && reopened.HasPending(order), "HasPending did not see spooled entries");
        reopened.Purge(session);
        Check(!reopened.HasPending(session) && reopened.Pending().All(e => e.Ref == order), "Purge removed the wrong unit");

        var entries = Enumerable
            .Range(0, 250)
            .Select(n => new ActivityItem(Guid.NewGuid().ToString(), now.AddSeconds(n).ToString("O"), "window", "winword.exe", "Отчёт " + n))
            .ToList();
        spool.AddActivity(order, entries);
        var journal = spool.Pending().Where(e => !e.Frame).Select(e => spool.ReadActivity(e.Path)).ToList();
        Check(journal.Count == 2 && journal[0].SequenceEqual(entries.Take(200)) && journal[1].SequenceEqual(entries.Skip(200)), "Journal entries were not kept in batches of at most 200");

        var lastSeen = now.AddMinutes(-5);
        var marked = RecordingRef.OfSession(Second);
        spool.MarkActive(marked, 7, lastSeen);
        spool.CloseAbandoned(s => s == 7);
        Check(spool.Pending().All(e => e.Ref != marked), "A running recording was journaled as stopped");
        spool.CloseAbandoned(_ => false);
        spool.CloseAbandoned(_ => false);
        var closing = spool.Pending().Where(e => e.Ref == marked).Select(e => spool.ReadActivity(e.Path)).ToList();
        Check(
            closing.Count == 1 && closing[0].Length == 1 && closing[0][0].kind == "stopped" && DateTimeOffset.Parse(closing[0][0].at) == lastSeen,
            "An abandoned recording was not closed exactly once in the journal, under the right kind"
        );

        var before = spool.SignalTime("policy");
        spool.Signal("policy");
        Check(spool.SignalTime("policy") > before, "Frame signal did not reach the spool");
    }

    static bool IsJpeg(byte[] bytes) => bytes.Length > 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF && bytes[^2] == 0xFF && bytes[^1] == 0xD9;

    static (int Width, int Height) Measure(byte[] jpeg)
    {
        using var image = Image.FromStream(new MemoryStream(jpeg));
        return (image.Width, image.Height);
    }

    static (CapturedFrame Picture, string Summary) Capture()
    {
        Check(
            ScreenCapture.Fit(1920, 1080) == (1920, 1080)
                && ScreenCapture.Fit(1280, 1024) == (1280, 1024)
                && ScreenCapture.Fit(3840, 2160) == (1920, 1080)
                && ScreenCapture.Fit(3440, 1440) == (1920, 804),
            "Frame size rule is wrong"
        );
        CapturedFrame drawn;
        using (var wide = new Bitmap(2560, 1440, PixelFormat.Format32bppRgb))
        {
            using (var graphics = Graphics.FromImage(wide))
            {
                graphics.Clear(Color.SteelBlue);
                graphics.FillRectangle(Brushes.White, 200, 200, 1200, 700);
            }
            var reduced = ScreenCapture.ToJpeg(wide) ?? throw new Exception("A plain picture did not fit the frame size limit");
            Check(
                (reduced.Width, reduced.Height) == (1920, 1080) && IsJpeg(reduced.Jpeg) && Measure(reduced.Jpeg) == (1920, 1080),
                "A wide picture was not reduced to 1920 points"
            );
            drawn = new CapturedFrame(0, 1, reduced.Width, reduced.Height, reduced.Jpeg);
        }
        ScreenCapture.UsePhysicalPixels();
        try
        {
            var monitors = ScreenCapture.Monitors();
            var frames = ScreenCapture.CaptureAll();
            Check(frames.Count > 0 && frames.Count == monitors.Count, "Not every monitor was captured");
            foreach (var frame in frames)
            {
                var expected = ScreenCapture.Fit(monitors[frame.Monitor].Width, monitors[frame.Monitor].Height);
                Check(
                    frame.Monitors == monitors.Count
                        && (frame.Width, frame.Height) == expected
                        && frame.Jpeg.Length <= ScreenCapture.MaxFrameBytes
                        && IsJpeg(frame.Jpeg)
                        && Measure(frame.Jpeg) == expected,
                    "Captured frame is not a JPEG of the expected size"
                );
            }
            // The calls the helper makes on every tick must work in this session too; what they return is not kept.
            Foreground.Probe();
            Foreground.UserDesktopShown();
            Sessions.Enumerate(false);
            return (frames[0], $"real screen capture of {frames.Count} monitor(s) checked in memory");
        }
        catch (ExternalException)
        {
            return (drawn, "screen capture NOT checked (this session has no readable desktop)");
        }
    }

    /// <summary>The frame/journal requests the agent really sends, for an order and a server session, read byte by byte.</summary>
    static async Task Upload(string root, CapturedFrame picture)
    {
        var now = DateTimeOffset.UtcNow;
        var spool = new WatchSpool(root);
        var orders = new WatchState(root, now);
        var sessions = new SessionState(root, now);
        sessions.SetPolicy(AllScope, now);
        sessions.Observe([Live(201, 1, @"WIN\a"), Live(202, 2, @"WIN\b"), Live(203, 3, @"WIN\r")], now);
        string idA = SessionState.ForHelper(root, 201, 1, now)!.Value.Ref.Id;
        string idB = SessionState.ForHelper(root, 202, 2, now)!.Value.Ref.Id;
        string idR = SessionState.ForHelper(root, 203, 3, now)!.Value.Ref.Id;
        // The login of A and R has been acknowledged; B's has not, so B's frame must wait.
        sessions.Reported([idA, idR], [], now);
        Check(sessions.Deliverable(idA) && !sessions.Deliverable(idB) && sessions.Deliverable(idR), "Session delivery gating is wrong before upload");

        FrameInfo Frame(int secondsAgo, int width, int height) =>
            new(Guid.NewGuid().ToString(), now.AddSeconds(-secondsAgo).ToString("O"), "window", picture.Monitor, picture.Monitors, "a.ivanov", "winword.exe", "Отчёт \"Q3\".docx - Word", width, height);
        byte[] small = [0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0xFF, 0xD9];
        var orderFrame = Frame(60, picture.Width, picture.Height);
        var orderEntry = new ActivityItem(Guid.NewGuid().ToString(), now.AddSeconds(-55).ToString("O"), "app", "winword.exe", "Отчёт.docx - Word");
        var sessionFrame = Frame(50, picture.Width, picture.Height);
        var sessionEntry = new ActivityItem(Guid.NewGuid().ToString(), now.AddSeconds(-45).ToString("O"), "window", "mstsc.exe", "srv-db1 - Remote Desktop");
        var refusedFrame = Frame(40, 8, 8);
        var waitingFrame = Frame(35, 8, 8);
        spool.AddFrame(RecordingRef.OfOrder(First), orderFrame, picture.Jpeg); // -> recordings, 200
        spool.AddActivity(RecordingRef.OfOrder(First), [orderEntry]); // -> watch-activity, 200
        spool.AddFrame(RecordingRef.OfSession(idA), sessionFrame, picture.Jpeg); // -> session-frames, 200
        spool.AddActivity(RecordingRef.OfSession(idA), [sessionEntry]); // -> session-activity, 200
        spool.AddFrame(RecordingRef.OfSession(idR), refusedFrame, small); // -> session-frames, 409 -> purge
        spool.AddFrame(RecordingRef.OfSession(idB), waitingFrame, small); // not deliverable yet -> stays

        var queue = new DurableQueue(Path.Combine(root, "queue.db"), 10);
        var router = new SpoolRouter(orders, sessions);
        using (var stub = new Stub(request => Reply(request, idR)))
        using (var client = new HttpClient { BaseAddress = stub.Address })
        {
            await new WatchUploader(client, spool, router, () => Token, queue, NullLogger.Instance).SendPending(Token, CancellationToken.None);
            var sent = stub.Received;
            Check(sent.Count == 5, "Exactly the five deliverable entries were not sent in one pass");
            AssertFrame(sent[0], "recordings", "order_id", First, picture.Jpeg);
            AssertActivity(sent[1], "watch-activity", "order_id", First, orderEntry);
            AssertFrame(sent[2], "session-frames", "session_id", idA, picture.Jpeg);
            AssertActivity(sent[3], "session-activity", "session_id", idA, sessionEntry);
            Check(RequestPath(sent[4]).EndsWith("/api/v1/agents/session-frames") && FrameFields(sent[4])["session_id"] == idR, "The refused session frame was sent to the wrong place");
        }
        var left = spool.Pending();
        Check(
            left.Count == 1 && left[0].Ref == RecordingRef.OfSession(idB) && !spool.HasPending(RecordingRef.OfSession(idR)),
            "After the pass only B's held frame should remain; R should be purged"
        );
        Check(!sessions.Deliverable(idR) && !sessions.Deliverable(idB), "R was not rejected, or B became deliverable too early");

        // Once B's login is acknowledged its held frame is delivered to the session endpoint.
        sessions.Reported([idB], [], now);
        using (var stub = new Stub(request => Reply(request, "")))
        using (var client = new HttpClient { BaseAddress = stub.Address })
        {
            await new WatchUploader(client, spool, router, () => Token, queue, NullLogger.Instance).SendPending(Token, CancellationToken.None);
            Check(stub.Received.Count == 1 && FrameFields(stub.Received[0])["session_id"] == idB, "B's frame was not delivered once confirmed");
        }
        Check(spool.Pending().Count == 0, "The spool did not drain");
    }

    /// <summary>POST /api/v1/agents/sessions: the report shape, and that a refused session is stopped.</summary>
    static async Task Report(string root)
    {
        var now = DateTimeOffset.UtcNow;
        var spool = new WatchSpool(root);
        var state = new SessionState(root, now);
        state.SetPolicy(AllScope, now);
        state.Observe([new LogonSession(201, 1, true, @"KAZUTB\a.ivanov", "rdp", "10.10.4.27", "IT-PC-07"), Live(202, 2, @"WIN\gone")], now);
        string idKeep = SessionState.ForHelper(root, 201, 1, now)!.Value.Ref.Id;
        string idDrop = SessionState.ForHelper(root, 202, 2, now)!.Value.Ref.Id;

        using var stub = new Stub(_ => (200, $"{{\"accepted\":1,\"refused\":[\"{idDrop}\"]}}"));
        using var client = new HttpClient { BaseAddress = stub.Address };
        await new SessionReporter(client, state, spool, () => Token, NullLogger.Instance).SendOnce(Token, TimeSpan.FromSeconds(60), now, CancellationToken.None);

        var request = stub.Received.Single();
        Check(
            request.Line == "POST /api/v1/agents/sessions HTTP/1.1"
                && request.Headers.GetValueOrDefault("authorization") == "Bearer " + Token
                && request.Headers.GetValueOrDefault("content-type", "").StartsWith("application/json"),
            "The session report is not an authorised JSON POST to the right place"
        );
        using var body = JsonDocument.Parse(request.Body);
        var items = body.RootElement.GetProperty("sessions").EnumerateArray().ToArray();
        var keep = items.Single(i => i.GetProperty("id").GetString() == idKeep);
        Check(
            items.Length == 2
                && keep.EnumerateObject().Select(p => p.Name).SequenceEqual(["id", "username", "protocol", "client_address", "client_name", "started_at", "ended_at", "end_reason"])
                && keep.GetProperty("username").GetString() == @"KAZUTB\a.ivanov"
                && keep.GetProperty("protocol").GetString() == "rdp"
                && keep.GetProperty("client_address").GetString() == "10.10.4.27"
                && keep.GetProperty("client_name").GetString() == "IT-PC-07"
                && keep.GetProperty("ended_at").GetString() == ""
                && keep.GetProperty("end_reason").GetString() == "",
            "The session report fields do not match the protocol"
        );
        Check(state.Deliverable(idKeep) && !state.Deliverable(idDrop), "The report answer did not confirm one session and refuse the other");
        Check(SessionState.ForHelper(root, 202, 2, now) == null && SessionState.ForHelper(root, 201, 1, now)?.Ref.Id == idKeep, "The refused session was not stopped, or the kept session changed id");
    }

    static (int, string) Reply(Stub.Request request, string refusedSessionId)
    {
        string path = RequestPath(request);
        bool frame = path.EndsWith("session-frames") || path.EndsWith("recordings");
        if ((path.EndsWith("session-frames") || path.EndsWith("session-activity")) && refusedSessionId.Length > 0 && Encoding.UTF8.GetString(request.Body).Contains(refusedSessionId))
            return (409, "{\"detail\":\"over\"}");
        return (200, frame ? "{\"stored\":true}" : "{\"accepted\":1}");
    }

    static string RequestPath(Stub.Request request) => request.Line.Split(' ')[1];

    static Dictionary<string, string> FrameFields(Stub.Request request)
    {
        const string formType = "multipart/form-data; boundary=";
        string type = request.Headers["content-type"];
        return Parts(request.Body, type[formType.Length..])
            .Where(p => !p.Headers["content-disposition"].Contains("filename"))
            .ToDictionary(p => p.Headers["content-disposition"].Split("name=\"")[1].TrimEnd('"'), p => Encoding.UTF8.GetString(p.Content));
    }

    static void AssertFrame(Stub.Request request, string endpoint, string idField, string idValue, byte[] jpeg)
    {
        const string formType = "multipart/form-data; boundary=";
        string type = request.Headers.GetValueOrDefault("content-type", "");
        Check(
            RequestPath(request).EndsWith("/api/v1/agents/" + endpoint)
                && request.Headers.GetValueOrDefault("authorization") == "Bearer " + Token
                && request.Headers.ContainsKey("content-length")
                && type.StartsWith(formType)
                && !type.Contains('"'),
            "Frame request is not an authorised multipart POST with a plain boundary and a length: " + endpoint
        );
        var parts = Parts(request.Body, type[formType.Length..]);
        (string Name, string Value)[] expected =
        [
            (idField, idValue),
            ("frame_id", parts[1].Headers.Count == 1 ? Encoding.UTF8.GetString(parts[1].Content) : ""),
            ("trigger", "window"),
            ("monitor", "0"),
            ("username", "a.ivanov"),
            ("process", "winword.exe"),
            ("window_title", "Отчёт \"Q3\".docx - Word"),
        ];
        var fields = FrameFields(request);
        foreach (var (name, value) in expected)
            Check(fields.ContainsKey(name) && (name == "frame_id" || fields[name] == value), "Frame field is wrong: " + name + " (" + endpoint + ")");
        var image = parts[^1];
        Check(
            image.Headers.GetValueOrDefault("content-disposition") == "form-data; name=\"frame\"; filename=\"frame.jpg\""
                && image.Headers.GetValueOrDefault("content-type") == "image/jpeg"
                && image.Content.SequenceEqual(jpeg)
                && IsJpeg(image.Content),
            "Frame file is not sent as a JPEG named frame: " + endpoint
        );
        Check(parts.All(p => p.Headers["content-disposition"].Contains("filename") ? p.Headers.Count == 2 : p.Headers.Count == 1), "A form field carried extra headers: " + endpoint);
    }

    static void AssertActivity(Stub.Request request, string endpoint, string idField, string idValue, ActivityItem entry)
    {
        using var body = JsonDocument.Parse(request.Body);
        var item = body.RootElement.GetProperty("items")[0];
        Check(
            RequestPath(request).EndsWith("/api/v1/agents/" + endpoint)
                && request.Headers.GetValueOrDefault("authorization") == "Bearer " + Token
                && request.Headers.GetValueOrDefault("content-type", "").StartsWith("application/json")
                && body.RootElement.GetProperty(idField).GetString() == idValue
                && body.RootElement.GetProperty("items").GetArrayLength() == 1
                && item.EnumerateObject().Select(p => p.Name).SequenceEqual(["id", "at", "kind", "process", "title"])
                && item.Deserialize<ActivityItem>() == entry,
            "Journal request does not match the protocol: " + endpoint
        );
    }

    static List<(Dictionary<string, string> Headers, byte[] Content)> Parts(byte[] body, string boundary)
    {
        var parts = new List<(Dictionary<string, string>, byte[])>();
        byte[] delimiter = Encoding.ASCII.GetBytes("--" + boundary);
        int at = body.AsSpan().IndexOf(delimiter);
        while (at >= 0)
        {
            int start = at + delimiter.Length;
            if (body.AsSpan(start, 2).SequenceEqual("--"u8))
                break;
            int head = start + 2 + body.AsSpan(start + 2).IndexOf("\r\n\r\n"u8);
            int next = start + body.AsSpan(start).IndexOf(delimiter);
            parts.Add((Headers(Encoding.ASCII.GetString(body, start + 2, head - start - 2)), body[(head + 4)..(next - 2)]));
            at = next;
        }
        return parts;
    }

    static Dictionary<string, string> Headers(string text) =>
        text.Split("\r\n", StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.Split(':', 2))
            .ToDictionary(pair => pair[0].Trim().ToLowerInvariant(), pair => pair[1].Trim());

    /// <summary>A listener on 127.0.0.1 that reads each request whole, records it and answers as the responder says.</summary>
    sealed class Stub : IDisposable
    {
        public sealed record Request(string Line, Dictionary<string, string> Headers, byte[] Body);

        readonly TcpListener listener = new(IPAddress.Loopback, 0);
        readonly List<Request> received = [];
        readonly object gate = new();
        readonly Task serving;

        public Stub(Func<Request, (int Status, string Body)> responder)
        {
            listener.Start();
            serving = Serve(responder);
        }

        public Uri Address => new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");

        public IReadOnlyList<Request> Received
        {
            get
            {
                lock (gate)
                    return received.ToArray();
            }
        }

        async Task Serve(Func<Request, (int, string)> responder)
        {
            while (true)
            {
                TcpClient connection;
                try
                {
                    connection = await listener.AcceptTcpClientAsync();
                }
                catch (Exception ex) when (ex is ObjectDisposedException or SocketException)
                {
                    break;
                }
                using (connection)
                {
                    var stream = connection.GetStream();
                    var buffer = new MemoryStream();
                    byte[] chunk = new byte[65536];
                    int head = -1,
                        length = 0;
                    string line = "";
                    var headers = new Dictionary<string, string>();
                    while (head < 0 || buffer.Length < head + 4 + length)
                    {
                        int read = await stream.ReadAsync(chunk);
                        if (read == 0)
                            break;
                        buffer.Write(chunk, 0, read);
                        if (head >= 0)
                            continue;
                        head = buffer.GetBuffer().AsSpan(0, (int)buffer.Length).IndexOf("\r\n\r\n"u8);
                        if (head < 0)
                            continue;
                        string[] text = Encoding.ASCII.GetString(buffer.GetBuffer(), 0, head).Split("\r\n", 2);
                        line = text[0];
                        headers = Headers(text[1]);
                        length = int.Parse(headers.GetValueOrDefault("content-length", "0"));
                    }
                    var request = new Request(line, headers, buffer.ToArray()[(head + 4)..(head + 4 + length)]);
                    lock (gate)
                        received.Add(request);
                    var (status, replyBody) = responder(request);
                    await stream.WriteAsync(
                        Encoding.UTF8.GetBytes(
                            $"HTTP/1.1 {status} Self-Test\r\nContent-Type: application/json\r\nContent-Length: {Encoding.UTF8.GetByteCount(replyBody)}\r\nConnection: close\r\n\r\n{replyBody}"
                        )
                    );
                }
            }
        }

        public void Dispose()
        {
            listener.Stop();
            try
            {
                serving.Wait(TimeSpan.FromSeconds(5));
            }
            catch (AggregateException) { }
        }
    }
}
