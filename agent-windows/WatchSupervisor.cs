using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;

/// <summary>Terminal Services view of the logon sessions of this computer.</summary>
static class Sessions
{
    const int WtsUserName = 5;
    const int WtsConnectState = 8;
    const int WtsClientName = 10;
    const int WtsClientAddress = 14;
    const int WtsClientProtocolType = 16;
    const int WtsSessionInfo = 24;
    const int ActiveState = 0;

    [StructLayout(LayoutKind.Sequential)]
    struct SessionEntry
    {
        public int Id;
        public IntPtr Station;
        public int State;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct ClientAddress
    {
        public int AddressFamily;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 20)]
        public byte[] Address;
    }

    // WTSINFOW: the Unicode session-information structure. Only LogonTime is read; the rest fixes the layout.
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WtsInfo
    {
        public int State;
        public uint SessionId;
        public uint IncomingBytes,
            OutgoingBytes,
            IncomingFrames,
            OutgoingFrames,
            IncomingCompressedBytes,
            OutgoingCompressedBytes;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 33)]
        public string WinStationName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 18)]
        public string Domain;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 21)]
        public string UserName;
        public long ConnectTime,
            DisconnectTime,
            LastInputTime,
            LogonTime,
            CurrentTime;
    }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    static extern bool WTSEnumerateSessionsW(IntPtr server, int reserved, int version, out IntPtr sessions, out int count);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int item, out IntPtr value, out int bytes);

    [DllImport("wtsapi32.dll")]
    static extern void WTSFreeMemory(IntPtr memory);

    public static int Current
    {
        get
        {
            using var self = Process.GetCurrentProcess();
            return self.SessionId;
        }
    }

    static string QueryString(int session, int item)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, session, item, out IntPtr value, out _))
            return "";
        try
        {
            return Marshal.PtrToStringUni(value) ?? "";
        }
        finally
        {
            WTSFreeMemory(value);
        }
    }

    /// <summary>Account logged on to the session, without domain; empty when nobody is.</summary>
    public static string User(int session) => QueryString(session, WtsUserName);

    public static bool Active(int session)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, session, WtsConnectState, out IntPtr value, out _))
            return false;
        try
        {
            return Marshal.ReadInt32(value) == ActiveState;
        }
        finally
        {
            WTSFreeMemory(value);
        }
    }

    /// <summary>Protocol type (0 console, 1 legacy, 2 RDP). Console only for type 0; a remote stack is "rdp".</summary>
    static string Protocol(int session)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, session, WtsClientProtocolType, out IntPtr value, out _))
            return "console";
        try
        {
            return Marshal.ReadInt16(value) == 0 ? "console" : "rdp";
        }
        finally
        {
            WTSFreeMemory(value);
        }
    }

    static string ClientAddressOf(int session)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, session, WtsClientAddress, out IntPtr value, out _))
            return "";
        try
        {
            var address = Marshal.PtrToStructure<ClientAddress>(value);
            return address.AddressFamily switch
            {
                2 => $"{address.Address[2]}.{address.Address[3]}.{address.Address[4]}.{address.Address[5]}",
                23 => string.Join(
                    ':',
                    Enumerable.Range(0, 8).Select(i => ((address.Address[2 + i * 2] << 8) | address.Address[3 + i * 2]).ToString("x"))
                ),
                _ => "",
            };
        }
        catch (Exception ex) when (ex is ArgumentException or AccessViolationException)
        {
            return "";
        }
        finally
        {
            WTSFreeMemory(value);
        }
    }

    /// <summary>The logon time in FILETIME ticks; discriminates a new logon from a restart on the same session id. 0 when unknown.</summary>
    public static long LogonTicks(int session)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, session, WtsSessionInfo, out IntPtr value, out int bytes))
            return 0;
        try
        {
            return bytes >= Marshal.SizeOf<WtsInfo>() ? Marshal.PtrToStructure<WtsInfo>(value).LogonTime : 0;
        }
        catch (Exception ex) when (ex is ArgumentException or AccessViolationException)
        {
            return 0;
        }
        finally
        {
            WTSFreeMemory(value);
        }
    }

    static IEnumerable<int> Ids(bool everySession)
    {
        if (!everySession)
            return [Current];
        var ids = new List<int>();
        if (WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out IntPtr list, out int count))
            try
            {
                for (int n = 0; n < count; n++)
                    ids.Add(Marshal.PtrToStructure<SessionEntry>(list + n * Marshal.SizeOf<SessionEntry>()).Id);
            }
            finally
            {
                WTSFreeMemory(list);
            }
        return ids;
    }

    /// <summary>
    /// The logon sessions with a user, and the metadata needed to record and report them. A service sees every
    /// session of the computer; an agent started by a user sees only the session it runs in.
    /// </summary>
    [DllImport("kernel32.dll")]
    static extern uint WTSGetActiveConsoleSessionId();

    /// <summary>The session attached to the physical console (keyboard, monitor); -1 while none is (a switch in progress).</summary>
    public static int ConsoleSession
    {
        get
        {
            uint id = WTSGetActiveConsoleSessionId();
            return id == 0xFFFFFFFF ? -1 : (int)id;
        }
    }

    public static List<LogonSession> Enumerate(bool everySession)
    {
        var sessions = new List<LogonSession>();
        foreach (int id in Ids(everySession))
        {
            string user = User(id);
            if (user.Length == 0)
                continue;
            sessions.Add(
                new LogonSession(id, LogonTicks(id), Active(id), FullName(id, user), Protocol(id), ClientAddressOf(id), QueryString(id, WtsClientName))
            );
        }
        return sessions;
    }

    /// <summary>DOMAIN\user, the form the register of sessions shows; scope matching strips the domain itself.</summary>
    static string FullName(int session, string user)
    {
        string domain = QueryString(session, 7); // WTSDomainName
        return domain.Length > 0 ? domain + "\\" + user : user;
    }
}

/// <summary>Starts the capture helper (this same executable with --capture-session) inside a logon session.</summary>
static class CaptureHelper
{
    const uint TokenDuplicate = 0x0002;
    const uint MaximumAllowed = 0x02000000;
    const int SecurityImpersonation = 2;
    const int TokenPrimary = 1;
    const int TokenSessionId = 12;
    const uint CreateUnicodeEnvironment = 0x00000400;
    const uint CreateNoWindow = 0x08000000;

    // What the helper needs to run; nothing else of the agent's environment (the enrollment token, for one)
    // is handed to a process on the user's desktop.
    static readonly string[] Inherited =
    [
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "PATH",
        "TEMP",
        "TMP",
        "DOTNET_ROOT",
        "DOTNET_ROOT_X64",
        "PROGRAMFILES",
        "PROGRAMDATA",
        "DLP_WATCH_CPU_PERCENT",
    ];

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct StartupInfo
    {
        public int Size;
        public string? Reserved;
        public string? Desktop;
        public string? Title;
        public int X,
            Y,
            XSize,
            YSize,
            XCountChars,
            YCountChars,
            FillAttribute,
            Flags;
        public short ShowWindow,
            Reserved2Size;
        public IntPtr Reserved2,
            StandardInput,
            StandardOutput,
            StandardError;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInformation
    {
        public IntPtr Process,
            Thread;
        public int ProcessId,
            ThreadId;
    }

    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int impersonation, int type, out IntPtr duplicate);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool SetTokenInformation(IntPtr token, int item, ref int value, int length);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessAsUserW(
        IntPtr token,
        string? application,
        StringBuilder commandLine,
        IntPtr processAttributes,
        IntPtr threadAttributes,
        bool inheritHandles,
        uint flags,
        byte[] environment,
        string directory,
        ref StartupInfo startup,
        out ProcessInformation process
    );

    /// <summary>
    /// The helper gets a copy of the agent's own token. For another session the copy is moved there first: the
    /// helper then runs as LocalSystem on that user's desktop, where it can read the screen and where the user
    /// cannot end it without administrator rights. Moving a token to a session needs SeTcbPrivilege, which a
    /// service running as LocalSystem holds; an agent started by a user launches the helper in its own session
    /// with its own rights.
    /// </summary>
    public static Process Start(int session, string dataRoot)
    {
        string program = Environment.ProcessPath!;
        var commandLine = new StringBuilder($"\"{program}\"");
        // Development runs go through the "dotnet" host, which needs the assembly as its first argument.
        if (string.Equals(Path.GetFileNameWithoutExtension(program), "dotnet", StringComparison.OrdinalIgnoreCase))
            commandLine.Append($" \"{Path.Combine(AppContext.BaseDirectory, typeof(CaptureHelper).Assembly.GetName().Name + ".dll")}\"");
        commandLine.Append($" --capture-session {Environment.ProcessId}");
        var variables = Inherited
            .Select(name => (Name: name, Value: Environment.GetEnvironmentVariable(name)))
            .Where(v => !string.IsNullOrEmpty(v.Value))
            .Append((Name: "DLP_AGENT_DATA", Value: dataRoot))
            .OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase)
            .Select(v => $"{v.Name}={v.Value}\0");
        byte[] environment = Encoding.Unicode.GetBytes(string.Concat(variables) + "\0");
        IntPtr own = IntPtr.Zero,
            token = IntPtr.Zero;
        var created = new ProcessInformation();
        try
        {
            if (
                !OpenProcessToken(GetCurrentProcess(), TokenDuplicate, out own)
                || !DuplicateTokenEx(own, MaximumAllowed, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out token)
                || (session != Sessions.Current && !SetTokenInformation(token, TokenSessionId, ref session, sizeof(int)))
            )
                throw new Win32Exception();
            // No console window appears on the user's desktop; the interactive desktop is named explicitly because
            // a service has none of its own.
            var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>(), Desktop = @"winsta0\default" };
            if (
                !CreateProcessAsUserW(
                    token,
                    null,
                    commandLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    CreateUnicodeEnvironment | CreateNoWindow,
                    environment,
                    AppContext.BaseDirectory,
                    ref startup,
                    out created
                )
            )
                throw new Win32Exception();
            var helper = Process.GetProcessById(created.ProcessId);
            // Opened while the creation handle is still held, so the process object can never point at a reused id.
            _ = helper.SafeHandle;
            return helper;
        }
        finally
        {
            foreach (IntPtr handle in new[] { created.Thread, created.Process, token, own })
                if (handle != IntPtr.Zero)
                    CloseHandle(handle);
        }
    }
}

/// <summary>
/// WT-07 / PV-01: keeps one capture helper running in every session that must be recorded — a user under a
/// special-control order, or any administrator of a protected server — and none anywhere else. The helper decides
/// by itself when to end; the supervisor starts it, notices when it is gone, ends one that does not react, and
/// keeps the server's view of the open server sessions current.
/// </summary>
sealed class WatchSupervisor(string root, WatchState orders, SessionState sessions, WatchSpool spool, DurableQueue queue, ILogger log, Func<int?>? liveSession = null)
{
    const int PeriodMilliseconds = 1000;
    const int RelaunchMilliseconds = 15000;
    const int StopMilliseconds = 5000;
    const int ReportMilliseconds = 600000;

    sealed class Helper(Process process)
    {
        public readonly Process Process = process;
        public long UnwantedSince;
    }

    readonly bool service = WindowsServiceHelpers.IsWindowsService();
    readonly Dictionary<int, Helper> helpers = [];
    readonly Dictionary<int, long> launched = [];
    long reportedAt = long.MinValue / 2;

    /// <summary>A service can place a helper into a user's session only as LocalSystem; a user-started agent records its own session.</summary>
    public static bool Available => !WindowsServiceHelpers.IsWindowsService() || WindowsIdentity.GetCurrent().IsSystem;

    public async Task Run(CancellationToken stop)
    {
        try
        {
            while (true)
            {
                // The first look comes after a pause: helpers of a previous agent process end within a second
                // of its exit and remove their own markers.
                await Task.Delay(PeriodMilliseconds, stop);
                try
                {
                    Reconcile(DateTimeOffset.UtcNow, Environment.TickCount64);
                }
                catch (Exception ex)
                {
                    // One failed look (a session that just closed, the spool busy) must not end supervision.
                    log.LogWarning("Screen recording supervision failed ({Type})", ex.GetType().Name);
                }
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            // Closing the open server sessions here means their end is reported after a restart even if this run
            // cannot send it; a session still open after the restart is simply reopened under the same id.
            sessions.CloseAll(DateTimeOffset.UtcNow, "agent_stop");
            StopHelpers();
        }
    }

    void Reconcile(DateTimeOffset now, long ticks)
    {
        orders.DropExpired(now);
        var inForceOrders = orders.Orders;
        var policy = sessions.Policy;
        var live = Sessions.Enumerate(service);
        // Server sessions: track every in-scope logon (also disconnected ones, so a reconnect keeps its id).
        var inScope = policy == null ? [] : live.Where(l => policy.InScope(l.Username)).ToList();
        sessions.Observe(inScope, now);
        var activeInScope = inScope.Where(l => l.Active).Select(l => l.Wts).ToHashSet();
        // A session needs a helper when an order covers its user, it is an administrator session of a protected
        // server, or it is the session the officer watches live (one session: the console one, or the first active).
        int? watched = liveSession?.Invoke();
        var wanted = live.Where(l => l.Active && (l.Wts == watched || WatchOrders.Matching(inForceOrders, l.Username, now).Length > 0 || activeInScope.Contains(l.Wts)))
            .Select(l => l.Wts)
            .ToHashSet();
        foreach (var (session, helper) in helpers.ToArray())
        {
            if (helper.Process.HasExited)
            {
                // Code 0: its units are over or its session is no longer active. Anything else while the session
                // is still to be recorded (a crash, the process ended by hand) is reported to the server.
                if (helper.Process.ExitCode != 0 && wanted.Contains(session))
                    Report("capture_helper_exit", helper.Process.ExitCode, ticks);
                helper.Process.Dispose();
                helpers.Remove(session);
            }
            else if (wanted.Contains(session))
                helper.UnwantedSince = 0;
            else if (helper.UnwantedSince == 0)
                helper.UnwantedSince = ticks;
            else if (ticks - helper.UnwantedSince > RelaunchMilliseconds)
                // A helper that does not notice it is no longer wanted is not left recording.
                helper.Process.Kill();
        }
        spool.CloseAbandoned(helpers.ContainsKey);
        foreach (int session in wanted)
        {
            // The pause keeps a helper that fails at start from being launched in a tight loop.
            if (helpers.ContainsKey(session) || ticks - launched.GetValueOrDefault(session, long.MinValue / 2) < RelaunchMilliseconds)
                continue;
            launched[session] = ticks;
            try
            {
                helpers[session] = new Helper(CaptureHelper.Start(session, root));
                log.LogInformation("Screen recording helper started in session {Session}", session);
            }
            catch (Exception ex) when (ex is Win32Exception or ArgumentException)
            {
                Report("capture_helper_start", ex is Win32Exception failure ? failure.NativeErrorCode : 0, ticks);
            }
        }
    }

    /// <summary>The server learns that recording is wanted but does not run; at most one report in ten minutes.</summary>
    void Report(string reason, int code, long ticks)
    {
        log.LogWarning("Screen recording is not running: {Reason} ({Code})", reason, code);
        if (ticks - reportedAt < ReportMilliseconds)
            return;
        reportedAt = ticks;
        queue.Add(
            "agent.capability_error",
            new
            {
                channel = "watch",
                reason,
                code,
            }
        );
    }

    /// <summary>
    /// On shutdown the helpers are asked to end and given a moment to write their last journal entries. They run
    /// from the agent's own executable, so none may outlive the agent: an update or removal replaces that file.
    /// </summary>
    void StopHelpers()
    {
        if (helpers.Count == 0)
            return;
        spool.Signal("stop");
        long deadline = Environment.TickCount64 + StopMilliseconds;
        foreach (var helper in helpers.Values)
        {
            try
            {
                if (!helper.Process.WaitForExit((int)Math.Max(0, deadline - Environment.TickCount64)))
                    helper.Process.Kill();
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) { }
            helper.Process.Dispose();
        }
        helpers.Clear();
    }
}
