using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

/// <summary>One monitor of one capture, ready to be sent.</summary>
sealed record CapturedFrame(int Monitor, int Monitors, int Width, int Height, byte[] Jpeg);

/// <summary>
/// WT-03: still images of every monitor of the session the process runs in. An image wider than 1920 points is
/// reduced to 1920; JPEG quality is 60 and is lowered only for a picture that would otherwise exceed the size
/// the server accepts. Nothing here reads the keyboard, the microphone or the camera.
/// </summary>
static class ScreenCapture
{
    public const int MaxWidth = 1920;
    public const int MaxFrameBytes = 1536 * 1024;

    // The server numbers monitors 0..15.
    const int MaxMonitors = 16;
    static readonly long[] Qualities = [60, 40, 25];
    static readonly ImageCodecInfo JpegCodec = ImageCodecInfo.GetImageEncoders().First(c => c.FormatID == ImageFormat.Jpeg.Guid);

    [StructLayout(LayoutKind.Sequential)]
    struct Rect
    {
        public int Left,
            Top,
            Right,
            Bottom;
    }

    delegate bool MonitorProc(IntPtr monitor, IntPtr context, ref Rect bounds, IntPtr data);

    [DllImport("user32.dll", SetLastError = true)]
    static extern bool EnumDisplayMonitors(IntPtr context, IntPtr clip, MonitorProc callback, IntPtr data);

    /// <summary>
    /// Without this a scaled display (125 %, 150 %...) is seen through Windows' compatibility scaling and the
    /// picture comes out blurred and smaller than the screen. Must be called before the process creates a window.
    /// </summary>
    public static void UsePhysicalPixels() => Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);

    public static (int Width, int Height) Fit(int width, int height, int maxWidth = MaxWidth) =>
        width <= maxWidth ? (width, height) : (maxWidth, Math.Max(1, (int)Math.Round(height * (double)maxWidth / width)));

    /// <summary>Monitors in a stable order: the primary one is number 0, the others follow from left to right, top to bottom.</summary>
    public static List<Rectangle> Monitors()
    {
        var monitors = new List<Rectangle>();
        MonitorProc collect = (IntPtr _, IntPtr _, ref Rect bounds, IntPtr _) =>
        {
            monitors.Add(Rectangle.FromLTRB(bounds.Left, bounds.Top, bounds.Right, bounds.Bottom));
            return true;
        };
        if (!EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, collect, IntPtr.Zero))
            throw new Win32Exception();
        GC.KeepAlive(collect);
        return monitors.OrderBy(m => m.Location == Point.Empty ? 0 : 1).ThenBy(m => m.Left).ThenBy(m => m.Top).Take(MaxMonitors).ToList();
    }

    /// <summary>Captures every monitor. Throws Win32Exception when the session has no desktop that can be read.</summary>
    public static List<CapturedFrame> CaptureAll()
    {
        var monitors = Monitors();
        var frames = new List<CapturedFrame>();
        for (int number = 0; number < monitors.Count; number++)
        {
            var bounds = monitors[number];
            using var screen = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format32bppRgb);
            using (var graphics = Graphics.FromImage(screen))
                graphics.CopyFromScreen(bounds.Location, Point.Empty, bounds.Size);
            if (ToJpeg(screen) is { } image)
                frames.Add(new CapturedFrame(number, monitors.Count, image.Width, image.Height, image.Jpeg));
        }
        return frames;
    }

    /// <summary>
    /// Live control: the monitor the user works on (the one that holds the active window; the primary one when
    /// there is none), reduced to <see cref="LiveWidth"/> and encoded a little coarser than a recorded frame, so
    /// that two pictures a second stay light for the computer and the network. Several monitors side by side in
    /// one picture would be too small to read.
    /// </summary>
    public static CapturedFrame CaptureLive(IntPtr window)
    {
        var monitors = Monitors();
        if (monitors.Count == 0)
            throw new ArgumentException("no monitors");
        int number = 0;
        if (window != IntPtr.Zero)
        {
            var bounds = Screen.FromHandle(window).Bounds;
            int found = monitors.FindIndex(m => m == bounds);
            if (found < 0)
                found = monitors.FindIndex(m => m.Contains(bounds.Left + bounds.Width / 2, bounds.Top + bounds.Height / 2));
            number = Math.Max(0, found);
        }
        var monitor = monitors[number];
        using var screen = new Bitmap(monitor.Width, monitor.Height, PixelFormat.Format32bppRgb);
        using (var graphics = Graphics.FromImage(screen))
            graphics.CopyFromScreen(monitor.Location, Point.Empty, monitor.Size);
        var image = ToJpeg(screen, LiveWidth, LiveQualities) ?? throw new ArgumentException("picture too large");
        return new CapturedFrame(number, monitors.Count, image.Width, image.Height, image.Jpeg);
    }

    public const int LiveWidth = 1920;
    static readonly long[] LiveQualities = [50, 35, 20];

    /// <summary>Reduces and encodes one picture; null when even the lowest quality does not fit the size limit.</summary>
    public static (int Width, int Height, byte[] Jpeg)? ToJpeg(Bitmap screen, int maxWidth = MaxWidth, long[]? qualities = null)
    {
        var (width, height) = Fit(screen.Width, screen.Height, maxWidth);
        using var reduced = width == screen.Width ? null : Reduce(screen, width, height);
        foreach (long quality in qualities ?? Qualities)
        {
            using var parameters = new EncoderParameters(1);
            parameters.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, quality);
            using var buffer = new MemoryStream();
            (reduced ?? screen).Save(buffer, JpegCodec, parameters);
            if (buffer.Length <= MaxFrameBytes)
                return (width, height, buffer.ToArray());
        }
        return null;
    }

    static Bitmap Reduce(Bitmap source, int width, int height)
    {
        var reduced = new Bitmap(width, height, PixelFormat.Format24bppRgb);
        using var graphics = Graphics.FromImage(reduced);
        graphics.InterpolationMode = InterpolationMode.HighQualityBilinear;
        graphics.PixelOffsetMode = PixelOffsetMode.HighQuality;
        // Without mirrored edges the outermost rows and columns are blended with empty space and come out dark.
        using var edges = new ImageAttributes();
        edges.SetWrapMode(WrapMode.TileFlipXY);
        graphics.DrawImage(source, new Rectangle(0, 0, width, height), 0, 0, source.Width, source.Height, GraphicsUnit.Pixel, edges);
        return reduced;
    }
}

/// <summary>The window the user is working in: its handle, the executable name in lower case and the title.</summary>
sealed record ActiveWindow(IntPtr Handle, string Process, string Title)
{
    public static readonly ActiveWindow None = new(IntPtr.Zero, "", "");
}

/// <summary>WT-04, WT-06: which program and window are active. Read by polling; nothing is hooked or injected.</summary>
static class Foreground
{
    const uint QueryLimitedInformation = 0x1000;
    const uint DesktopReadObjects = 0x0001;
    const int ObjectName = 2;

    static uint knownProcess;
    static string knownProgram = "";

    [DllImport("user32.dll")]
    static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int GetWindowTextW(IntPtr window, StringBuilder text, int capacity);

    [DllImport("user32.dll")]
    static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, uint process);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, StringBuilder path, ref uint length);

    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    [DllImport("user32.dll", SetLastError = true)]
    static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetUserObjectInformationW(IntPtr handle, int index, StringBuilder value, int bytes, out int needed);

    [DllImport("user32.dll")]
    static extern bool CloseDesktop(IntPtr desktop);

    public static ActiveWindow Probe()
    {
        IntPtr window = GetForegroundWindow();
        if (window == IntPtr.Zero)
            return ActiveWindow.None;
        var title = new StringBuilder(512);
        GetWindowTextW(window, title, title.Capacity);
        GetWindowThreadProcessId(window, out uint process);
        if (process != knownProcess)
        {
            knownProgram = ProgramName(process);
            knownProcess = process;
        }
        return new ActiveWindow(window, knownProgram, title.ToString());
    }

    static string ProgramName(uint process)
    {
        IntPtr handle = OpenProcess(QueryLimitedInformation, false, process);
        if (handle != IntPtr.Zero)
            try
            {
                var path = new StringBuilder(1024);
                uint length = (uint)path.Capacity;
                if (QueryFullProcessImageNameW(handle, 0, path, ref length))
                    return Path.GetFileName(path.ToString()).ToLowerInvariant();
            }
            finally
            {
                CloseHandle(handle);
            }
        // A program of another account may refuse the query; the process list still knows its name.
        try
        {
            using var found = Process.GetProcessById((int)process);
            return (found.ProcessName + ".exe").ToLowerInvariant();
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return "";
        }
    }

    /// <summary>
    /// False while another desktop has the input: the lock screen, a UAC prompt, a screen saver. The user's
    /// work is not on screen then, so no frame is taken.
    /// </summary>
    public static bool UserDesktopShown()
    {
        IntPtr desktop = OpenInputDesktop(0, false, DesktopReadObjects);
        if (desktop == IntPtr.Zero)
            return false;
        try
        {
            var name = new StringBuilder(64);
            return GetUserObjectInformationW(desktop, ObjectName, name, name.Capacity * 2, out _)
                && name.ToString().Equals("Default", StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            CloseDesktop(desktop);
        }
    }
}
