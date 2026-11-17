using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

/// <summary>
/// WT-12: the small always-on-top sign shown to the user while the screen of the session is being recorded, or
/// watched live by the information security officer (the «Контроль» page; nothing is recorded then).
/// It takes no input and never gets the focus: clicks go through it to the window underneath. The helper may
/// run as LocalSystem, so the sign offers nothing a user could operate.
/// </summary>
sealed class RecordingIndicator
{
    public static string Caption => Texts.Say("Ведётся запись экрана (особый контроль)");
    public static string LiveCaption => Texts.Say("Экран просматривается службой ИБ (контроль)");

    Banner? banner;
    bool shown;
    string caption = Caption;

    public void Set(bool show, string? text = null)
    {
        text ??= Caption;
        if (show == shown && (!show || text == caption))
            return;
        shown = show;
        caption = text;
        if (banner == null)
        {
            // The sign needs a thread that serves its window. If that thread dies, the process dies with it:
            // recording must not go on without the sign.
            Exception? failure = null;
            using var ready = new ManualResetEventSlim();
            var thread = new Thread(() =>
            {
                try
                {
                    banner = new Banner();
                    _ = banner.Handle;
                }
                catch (Exception ex)
                {
                    failure = ex;
                }
                ready.Set();
                if (failure == null)
                    Application.Run();
            })
            {
                IsBackground = true,
            };
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            ready.Wait();
            if (failure != null)
                throw new InvalidOperationException("indicator_unavailable", failure);
        }
        var sign = banner!;
        sign.BeginInvoke(() => sign.Display(show, text));
    }

    sealed class Banner : Form
    {
        const int TopMostStyle = 0x8;
        const int ClickThrough = 0x20;
        const int ToolWindow = 0x80;
        const int NoActivate = 0x08000000;

        string message = Caption;

        public Banner()
        {
            Text = Caption;
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            TopMost = true;
            StartPosition = FormStartPosition.Manual;
            BackColor = Color.FromArgb(32, 31, 30);
            ForeColor = Color.White;
            Opacity = 0.9;
            Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            DoubleBuffered = true;
        }

        protected override bool ShowWithoutActivation => true;

        protected override CreateParams CreateParams
        {
            get
            {
                var parameters = base.CreateParams;
                parameters.ExStyle |= TopMostStyle | ClickThrough | ToolWindow | NoActivate;
                return parameters;
            }
        }

        // The red dot and the margins are half a line of text high, so the sign scales with the display.
        int Unit => TextRenderer.MeasureText(message, Font).Height / 2;

        public void Display(bool show, string text)
        {
            if (!show)
            {
                Hide();
                return;
            }
            message = Text = text;
            Invalidate();
            // Placed anew each time: the resolution or the primary monitor may have changed since the last showing.
            var size = TextRenderer.MeasureText(message, Font);
            Size = new Size(size.Width + Unit * 4, size.Height + Unit);
            var screen = Screen.PrimaryScreen!.Bounds;
            Location = new Point(screen.Left + (screen.Width - Width) / 2, screen.Top);
            Show();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            using var dot = new SolidBrush(Color.FromArgb(232, 17, 35));
            e.Graphics.FillEllipse(dot, Unit, (Height - Unit) / 2, Unit, Unit);
            TextRenderer.DrawText(e.Graphics, message, Font, new Point(Unit * 3, Unit / 2), ForeColor);
        }
    }
}
