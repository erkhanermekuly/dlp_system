using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows.Forms;

/// <summary>
/// Capture helper: "UniversityDlp.Agent.exe --capture-session {agent process id}". The agent starts one inside
/// each interactive session it must record (see <see cref="WatchSupervisor"/>): a user under a special-control
/// order and/or an administrator of a protected server. It is an ordinary process that Task Manager shows. It
/// reads its recording units from watch.bin (orders) and sessions.bin (server sessions), takes the frames, keeps
/// the activity journal and puts both into the spool (see <see cref="WatchSpool"/>); it never talks to the
/// server. It ends by itself when no unit covers its session any more, when the session is no longer the active
/// one, when the agent asks it to stop and when the agent process is gone.
/// </summary>
sealed class CaptureSession
{
    const int TickMilliseconds = 500;
    const int LiveTickMilliseconds = 100;
    const int ReloadMilliseconds = 2000;
    const int SettingsGraceMilliseconds = 30000;
    const int TitleSettleMilliseconds = 1500;
    const int JournalFlushMilliseconds = 15000;
    const int MarkerMilliseconds = 10000;
    const int MeasureMilliseconds = 20000;
    const int TitleLength = 300;
    static readonly string[] FrameSignals = ["policy", "media"];

    /// <summary>What the helper remembers about one recording unit while it records it.</summary>
    sealed class Recorder(RecordingUnit unit, long now)
    {
        public RecordingUnit Unit = unit;
        public int Interval = unit.IntervalSeconds;

        /// <summary>WT-14: the hash of the last picture of each monitor; a picture taken by the pace that shows the same is not kept again.</summary>
        public readonly Dictionary<int, string> LastPicture = [];
        public long NextFrame = now;
        public long LastWindowFrame = now;
        public bool WindowFramePending;
        public bool Paused;
        public IntPtr Window;
        public string Program = "";
        public string Title = "";
        public string? UnsettledTitle;
        public long UnsettledSince;
        public readonly List<ActivityItem> Journal = [];
        public long JournalSince;
        public long MarkedAt = now;
    }

    readonly string root;
    readonly Process agent;
    readonly WatchSpool spool;
    readonly int session = Sessions.Current;
    readonly long logonTicks;
    readonly string user;
    readonly double cpuLimit;
    readonly Dictionary<string, Recorder> recorders = [];
    readonly Dictionary<string, DateTime> signals = [];
    readonly DateTime stopSignal;
    readonly RecordingIndicator indicator = new();
    WatchOrder[] lastOrders = [];
    // Live control: the request of the agent while the officer watches, and when the next picture is due.
    LiveRequest? live;
    bool sessionActive = true;
    long liveNextAt;
    bool liveWritten;
    TimeSpan measuredCpu;
    long measuredAt;
    long settingsReadAt;

    CaptureSession(string root, Process agent)
    {
        this.root = root;
        this.agent = agent;
        spool = new WatchSpool(root);
        user = Sessions.User(session);
        logonTicks = Sessions.LogonTicks(session);
        // Administrators may lower the ceiling on weak computers; it cannot be raised above the limit of WT-13.
        cpuLimit = double.TryParse(
            Environment.GetEnvironmentVariable("DLP_WATCH_CPU_PERCENT"),
            NumberStyles.Float,
            CultureInfo.InvariantCulture,
            out double percent
        )
            ? Math.Clamp(percent, 0.1, WatchOrders.CpuLimitPercent)
            : WatchOrders.CpuLimitPercent;
        // Only a signal given after this moment is a request to this helper.
        foreach (string kind in FrameSignals)
            signals[kind] = spool.SignalTime(kind);
        stopSignal = spool.SignalTime("stop");
    }

    public static int Run(int agentProcess)
    {
        string? root = Environment.GetEnvironmentVariable("DLP_AGENT_DATA");
        if (string.IsNullOrEmpty(root))
            return 2;
        try
        {
            using var agent = Process.GetProcessById(agentProcess);
            ScreenCapture.UsePhysicalPixels();
            // An error on the indicator's thread must end the helper, not put a dialog on the user's desktop.
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
            new CaptureSession(root, agent).Loop();
            return 0;
        }
        catch (Exception)
        {
            // Process boundary: whatever went wrong (no access to the spool, a display failure), the helper ends
            // with a code that the agent reports to the server; the agent decides whether to start it again.
            return 3;
        }
    }

    void Loop()
    {
        long reloadAt = 0,
            measureAt = Environment.TickCount64 + MeasureMilliseconds;
        measuredCpu = ProcessorTime();
        measuredAt = Stopwatch.GetTimestamp();
        settingsReadAt = Environment.TickCount64;
        try
        {
            while (!agent.HasExited && spool.SignalTime("stop") == stopSignal)
            {
                long now = Environment.TickCount64;
                if (now >= reloadAt)
                {
                    Reload(now);
                    reloadAt = now + ReloadMilliseconds;
                }
                // A request that cannot be read this very moment (the agent is renewing it) keeps the one known
                // until its own term; a missing request means the viewing is over.
                live = sessionActive ? LiveFiles.ReadRequest(root, DateTimeOffset.UtcNow, live) : null;
                // On a computer with several sessions only the session the officer watches shows its screen.
                if (live != null && live.session >= 0 && live.session != session)
                    live = null;
                if (recorders.Count == 0 && live == null)
                    break;
                var window = Foreground.Probe();
                foreach (var recorder in recorders.Values)
                    Observe(recorder, window, now);
                TakeFrames(window, now);
                TakeLive(window, now);
                if (now >= measureAt && recorders.Count > 0)
                {
                    Throttle();
                    // A period must hold several captures, or the measured share swings with their number.
                    measureAt = now + Math.Max(MeasureMilliseconds, 4000L * recorders.Values.Max(r => r.Interval));
                }
                foreach (var recorder in recorders.Values)
                    Keep(recorder, now);
                // WT-12: shown exactly while pictures of this session are being taken for a unit that asks for it.
                // Recording is the stronger statement: while both go on, the sign speaks of the recording.
                bool recording = recorders.Values.Any(r => r.Unit.ShowIndicator && !r.Paused);
                bool watched = live?.show_indicator ?? false;
                indicator.Set(recording || watched, recording ? RecordingIndicator.Caption : RecordingIndicator.LiveCaption);
                // While the officer watches, the loop turns faster: a picture is due every half second or so.
                Thread.Sleep(live != null ? LiveTickMilliseconds : TickMilliseconds);
            }
        }
        finally
        {
            indicator.Set(false);
            LiveFiles.DeleteFrames(root, session);
            foreach (var recorder in recorders.Values.ToList())
                End(recorder);
        }
    }

    /// <summary>Brings the recorders in line with the units that cover this session right now (orders and server sessions).</summary>
    void Reload(long now)
    {
        var clock = DateTimeOffset.UtcNow;
        var units = new List<RecordingUnit>();
        // A session the user switched away from or disconnected shows nothing; the agent starts a new helper
        // when it is active again.
        sessionActive = Sessions.Active(session);
        if (sessionActive)
        {
            var cached = WatchState.TryLoad(root, clock);
            if (cached != null)
            {
                settingsReadAt = now;
                lastOrders = cached;
            }
            // A momentary failure to read watch.bin (the agent is replacing it) keeps the known orders for a while.
            IEnumerable<WatchOrder> orders = cached ?? (now - settingsReadAt < SettingsGraceMilliseconds ? lastOrders : []);
            foreach (var order in WatchOrders.Matching(orders, user, clock))
                units.Add(new RecordingUnit(RecordingRef.OfOrder(order.order_id), order.interval_seconds, order.show_indicator, order.exclusions));
            if (SessionState.ForHelper(root, session, logonTicks, clock) is { } server)
                units.Add(server.Unit);
        }
        var wanted = units.ToDictionary(u => u.Ref.Folder);
        foreach (var recorder in recorders.Values.Where(r => !wanted.ContainsKey(r.Unit.Ref.Folder)).ToList())
            End(recorder);
        foreach (var unit in units)
        {
            if (recorders.TryGetValue(unit.Ref.Folder, out var recorder))
            {
                // The settings of a running unit can change: exclusions, the indicator, the interval.
                if (recorder.Unit.IntervalSeconds != unit.IntervalSeconds)
                    recorder.Interval = unit.IntervalSeconds;
                recorder.Unit = unit;
                continue;
            }
            recorders[unit.Ref.Folder] = recorder = new Recorder(unit, now);
            Journal(recorder, "started", "", "");
            spool.MarkActive(unit.Ref, session, clock);
        }
    }

    /// <summary>WT-04, WT-06: the activity journal of one unit and its pause while an excluded window is active.</summary>
    void Observe(Recorder recorder, ActiveWindow window, long now)
    {
        // No active window: the user is between two windows or the desktop is locked. Nothing new is known.
        if (window.Handle == IntPtr.Zero)
            return;
        bool excluded = WatchOrders.Excluded(recorder.Unit.Exclusions, window.Process, window.Title);
        if (excluded != recorder.Paused)
        {
            recorder.Paused = excluded;
            recorder.WindowFramePending = !excluded;
            // The entry names the program but never the title of a window that must not be recorded.
            Journal(recorder, excluded ? "paused" : "resumed", window.Process, excluded ? "" : window.Title);
            if (!excluded)
                Seen(recorder, window);
            return;
        }
        if (recorder.Paused)
            return;
        bool switched = window.Handle != recorder.Window;
        if (window.Process != recorder.Program)
        {
            Journal(recorder, "app", window.Process, window.Title);
            Seen(recorder, window);
        }
        else if (window.Title != recorder.Title)
        {
            // Another window is journaled at once. A title that keeps changing inside one window (a counter,
            // a progress figure) is journaled when it has stood still for a moment.
            if (window.Title != recorder.UnsettledTitle)
            {
                recorder.UnsettledTitle = window.Title;
                recorder.UnsettledSince = now;
            }
            if (switched || now - recorder.UnsettledSince >= TitleSettleMilliseconds)
            {
                Journal(recorder, "window", window.Process, window.Title);
                Seen(recorder, window);
            }
        }
        else
            recorder.UnsettledTitle = null;
        if (switched)
        {
            // The window found when recording starts is not a change; the first frame is taken anyway.
            recorder.WindowFramePending |= recorder.Window != IntPtr.Zero;
            recorder.Window = window.Handle;
        }
    }

    static void Seen(Recorder recorder, ActiveWindow window)
    {
        recorder.Window = window.Handle;
        recorder.Program = window.Process;
        recorder.Title = window.Title;
        recorder.UnsettledTitle = null;
    }

    /// <summary>WT-03: one capture of all monitors serves every unit that is due at this moment.</summary>
    void TakeFrames(ActiveWindow window, long now)
    {
        string? signal = null;
        foreach (string kind in FrameSignals)
        {
            var given = spool.SignalTime(kind);
            if (given == signals[kind])
                continue;
            signals[kind] = given;
            signal ??= kind;
        }
        if (!Foreground.UserDesktopShown())
            return;
        var due = new List<(Recorder Recorder, string Trigger)>();
        foreach (var recorder in recorders.Values.Where(r => !r.Paused))
        {
            long gap = WatchOrders.WindowFrameGap(recorder.Unit.IntervalSeconds, recorder.Interval);
            string? trigger =
                signal
                ?? (recorder.WindowFramePending && now - recorder.LastWindowFrame >= gap ? "window" : null)
                ?? (now >= recorder.NextFrame ? "interval" : null);
            if (trigger != null)
                due.Add((recorder, trigger));
        }
        if (due.Count == 0)
            return;
        string moment = DateTimeOffset.UtcNow.ToString("O");
        List<CapturedFrame> frames;
        try
        {
            frames = ScreenCapture.CaptureAll();
        }
        catch (Exception ex) when (ex is ExternalException or ArgumentException)
        {
            // The desktop went away between the check and the capture (lock, display change): wait one interval.
            foreach (var (recorder, _) in due)
                recorder.NextFrame = now + recorder.Interval * 1000L;
            return;
        }
        // WT-06: a window that must not be recorded may have come to the front while the picture was taken.
        var after = Foreground.Probe();
        foreach (var (recorder, trigger) in due)
        {
            if (after.Handle != IntPtr.Zero && WatchOrders.Excluded(recorder.Unit.Exclusions, after.Process, after.Title))
                continue;
            foreach (var frame in frames)
            {
                // A screen that did not change since the last picture is not kept again (continuous recording at a
                // picture a second would otherwise fill the spool with copies); the player shows the previous one.
                string picture = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(frame.Jpeg));
                bool same = recorder.LastPicture.TryGetValue(frame.Monitor, out var last) && last == picture;
                recorder.LastPicture[frame.Monitor] = picture;
                if (same && trigger == "interval")
                    continue;
                spool.AddFrame(
                    recorder.Unit.Ref,
                    new FrameInfo(
                        Guid.NewGuid().ToString(),
                        moment,
                        trigger,
                        frame.Monitor,
                        frame.Monitors,
                        user,
                        window.Process,
                        Clip(window.Title),
                        frame.Width,
                        frame.Height
                    ),
                    frame.Jpeg
                );
            }
            if (recorder.WindowFramePending)
            {
                recorder.WindowFramePending = false;
                recorder.LastWindowFrame = now;
            }
            if (now >= recorder.NextFrame)
            {
                // The ordered pace counts from the moment the frame was due, not from the tick that took it;
                // after a pause the count starts anew.
                long step = recorder.Interval * 1000L;
                recorder.NextFrame = recorder.NextFrame + step > now ? recorder.NextFrame + step : now + step;
            }
        }
    }

    /// <summary>
    /// Live control: the newest picture of the whole desktop for the officer who watches now. Nothing is shown
    /// while another desktop has the input (lock screen, UAC) or a window that must not be recorded is in front;
    /// the title of such a window is not passed on either. The pause between pictures grows with the time a
    /// capture takes, so a slow computer is not loaded more than about a fifth of one processor core.
    /// </summary>
    void TakeLive(ActiveWindow window, long now)
    {
        if (live == null)
        {
            if (liveWritten)
            {
                LiveFiles.DeleteFrames(root, session);
                liveWritten = false;
            }
            return;
        }
        if (now < liveNextAt)
            return;
        string moment = DateTimeOffset.UtcNow.ToString("O");
        string state;
        CapturedFrame? shot = null;
        if (!Foreground.UserDesktopShown())
            state = "locked";
        else if (window.Handle != IntPtr.Zero && WatchOrders.Excluded(live.exclusions, window.Process, window.Title))
            state = "paused";
        else
        {
            try
            {
                shot = ScreenCapture.CaptureLive(window.Handle);
                state = "streaming";
                var after = Foreground.Probe();
                if (after.Handle != IntPtr.Zero && WatchOrders.Excluded(live.exclusions, after.Process, after.Title))
                {
                    shot = null;
                    state = "paused";
                }
            }
            catch (Exception ex) when (ex is ExternalException or ArgumentException or System.ComponentModel.Win32Exception)
            {
                // The desktop went away between the check and the capture (lock, display change), or the capture
                // itself failed on a desktop that is shown.
                state = Foreground.UserDesktopShown() ? "failed" : "locked";
            }
        }
        long took = Environment.TickCount64 - now;
        liveNextAt = now + Math.Max(live.interval_ms, took * 3);
        bool shown = state == "streaming";
        // A picture that could not be written is just one picture fewer; the next one follows in half a second.
        LiveFiles.WriteFrame(
            root,
            session,
            new LiveFrameInfo(
                state,
                moment,
                state == "paused" ? window.Process : shown ? window.Process : "",
                shown ? Clip(window.Title) : "",
                shot?.Width ?? 0,
                shot?.Height ?? 0,
                shot?.Monitor ?? 0,
                shot?.Monitors ?? 0
            ),
            shot?.Jpeg
        );
        liveWritten = true;
    }

    /// <summary>WT-13: measures the processor share of this process since the last call and adjusts the intervals.</summary>
    void Throttle()
    {
        TimeSpan cpu = ProcessorTime();
        long at = Stopwatch.GetTimestamp();
        // Share of the whole computer, the figure Task Manager shows for a process.
        double percent =
            100 * (cpu - measuredCpu).TotalSeconds / (Stopwatch.GetElapsedTime(measuredAt, at).TotalSeconds * Environment.ProcessorCount);
        measuredCpu = cpu;
        measuredAt = at;
        foreach (var recorder in recorders.Values)
        {
            int next = WatchOrders.NextInterval(recorder.Unit.IntervalSeconds, recorder.Interval, percent, cpuLimit);
            // The journal entry has no field of its own for the figures; they go into the title.
            if (next > recorder.Interval)
                Journal(recorder, "throttled", "", string.Create(CultureInfo.InvariantCulture, $"interval {next} s, cpu {percent:F2}%"));
            recorder.Interval = next;
        }
    }

    static TimeSpan ProcessorTime()
    {
        using var self = Process.GetCurrentProcess();
        return self.TotalProcessorTime;
    }

    void Journal(Recorder recorder, string kind, string process, string title)
    {
        if (recorder.Journal.Count == 0)
            recorder.JournalSince = Environment.TickCount64;
        recorder.Journal.Add(new ActivityItem(Guid.NewGuid().ToString(), DateTimeOffset.UtcNow.ToString("O"), kind, process, Clip(title)));
    }

    /// <summary>Hands the collected journal entries to the spool in batches and refreshes the "recording" marker.</summary>
    void Keep(Recorder recorder, long now)
    {
        if (
            recorder.Journal.Count >= WatchSpool.ActivityBatch
            || (recorder.Journal.Count > 0 && now - recorder.JournalSince >= JournalFlushMilliseconds)
        )
        {
            spool.AddActivity(recorder.Unit.Ref, recorder.Journal);
            recorder.Journal.Clear();
        }
        if (now - recorder.MarkedAt >= MarkerMilliseconds)
        {
            spool.MarkActive(recorder.Unit.Ref, session, DateTimeOffset.UtcNow);
            recorder.MarkedAt = now;
        }
    }

    void End(Recorder recorder)
    {
        Journal(recorder, "stopped", "", "");
        spool.AddActivity(recorder.Unit.Ref, recorder.Journal);
        spool.Unmark(recorder.Unit.Ref, session);
        recorders.Remove(recorder.Unit.Ref.Folder);
    }

    static string Clip(string title) =>
        title.Length <= TitleLength ? title : title[..(char.IsHighSurrogate(title[TitleLength - 1]) ? TitleLength - 1 : TitleLength)];
}
