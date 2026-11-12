using System.Runtime.InteropServices;

/// <summary>
/// Documented, visible notice to the workstation user («пользователь компьютера: получение уведомлений»).
/// Shown through the Windows Terminal Services message API in the active console session, which works
/// from a service in session 0. Off unless DLP_USER_NOTICES_ENABLED=true is set locally at installation.
/// Remote Desktop sessions other than the console are not addressed.
/// </summary>
static class UserNotice
{
    const uint InformationIcon = 0x40; // MB_OK | MB_ICONINFORMATION
    const uint NoConsoleSession = 0xFFFFFFFF;
    static long lastShown = long.MinValue / 2;
    static readonly object gate = new();

    [DllImport("kernel32.dll")]
    static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool WTSSendMessage(
        IntPtr server,
        uint sessionId,
        string title,
        int titleBytes,
        string message,
        int messageBytes,
        uint style,
        int timeoutSeconds,
        out int response,
        bool wait
    );

    const uint YesNoQuestion = 0x4 | 0x30 | 0x1000 | 0x40000; // MB_YESNO | MB_ICONWARNING | MB_SYSTEMMODAL | MB_TOPMOST

    /// <summary>
    /// Asks the person at the console a yes/no question and waits for the answer: true, false, or null when nobody
    /// answered in time or there is no console session. Not behind the opt-in of notices: it is used only where the
    /// agent has just taken something away and the person must learn why and what to do.
    /// </summary>
    public static bool? Ask(string title, string text, int timeoutSeconds = 120)
    {
        if (!OperatingSystem.IsWindows())
            return null;
        uint session = WTSGetActiveConsoleSessionId();
        if (session == NoConsoleSession)
            return null;
        string caption = Clip(string.IsNullOrWhiteSpace(title) ? "University DLP" : title, 80),
            body = Clip(text, 800);
        if (!WTSSendMessage(IntPtr.Zero, session, caption, caption.Length * 2, body, body.Length * 2, YesNoQuestion, timeoutSeconds, out int response, true))
            return null;
        return response == 6 ? true
            : response == 7 ? false
            : null; // IDYES, IDNO; anything else is a timeout
    }

    /// <summary>Tells the person something they need to act on (as <see cref="Ask"/>: not behind the opt-in); does not wait.</summary>
    public static void Tell(string title, string text, int timeoutSeconds = 60)
    {
        if (!OperatingSystem.IsWindows())
            return;
        uint session = WTSGetActiveConsoleSessionId();
        if (session == NoConsoleSession)
            return;
        string caption = Clip(string.IsNullOrWhiteSpace(title) ? "University DLP" : title, 80),
            body = Clip(text, 800);
        WTSSendMessage(IntPtr.Zero, session, caption, caption.Length * 2, body, body.Length * 2, InformationIcon | 0x40000, timeoutSeconds, out _, false);
    }

    public static bool Enabled => Environment.GetEnvironmentVariable("DLP_USER_NOTICES_ENABLED") == "true";

    public static string Clip(string value, int length) => value.Length <= length ? value : value[..length];

    /// <summary>Returns true when the notice was handed to the session. At most one notice per 30 seconds.</summary>
    public static bool Show(string title, string text, int timeoutSeconds = 30)
    {
        if (!Enabled || string.IsNullOrWhiteSpace(text) || !OperatingSystem.IsWindows())
            return false;
        lock (gate)
        {
            long now = Environment.TickCount64;
            if (now - lastShown < 30000)
                return false;
            uint session = WTSGetActiveConsoleSessionId();
            if (session == NoConsoleSession)
                return false;
            string caption = Clip(string.IsNullOrWhiteSpace(title) ? "University DLP" : title, 80),
                body = Clip(text, 500);
            // wait=false: the agent never blocks on the user; the box closes by itself after the timeout.
            if (
                !WTSSendMessage(
                    IntPtr.Zero,
                    session,
                    caption,
                    caption.Length * 2,
                    body,
                    body.Length * 2,
                    InformationIcon,
                    timeoutSeconds,
                    out _,
                    false
                )
            )
                return false;
            lastShown = now;
            return true;
        }
    }
}
