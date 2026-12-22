using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace GeminiPCCoreTray {
    static class Native {
        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool DestroyIcon(IntPtr hIcon);
    }

    static class MiniJson {
        private static int SkipWs(string s, int i) {
            while (i < s.Length) {
                char c = s[i];
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') i++;
                else break;
            }
            return i;
        }

        private static int SkipString(string s, int i) {
            if (i >= s.Length || s[i] != '"') return i;
            i++;
            while (i < s.Length) {
                char c = s[i++];
                if (c == '\\') {
                    if (i < s.Length) i++;
                } else if (c == '"') {
                    return i;
                }
            }
            return s.Length;
        }

        private static string DecodeString(string s, int startQuote, out int endPos) {
            endPos = startQuote;
            if (startQuote < 0 || startQuote >= s.Length || s[startQuote] != '"') return null;
            var sb = new StringBuilder();
            int i = startQuote + 1;
            while (i < s.Length) {
                char c = s[i++];
                if (c == '"') {
                    endPos = i;
                    return sb.ToString();
                }
                if (c == '\\' && i < s.Length) {
                    char esc = s[i++];
                    switch (esc) {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (i + 4 <= s.Length) {
                                int code;
                                if (int.TryParse(s.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code)) {
                                    sb.Append((char)code);
                                    i += 4;
                                }
                            }
                            break;
                        default:
                            sb.Append(esc);
                            break;
                    }
                } else {
                    sb.Append(c);
                }
            }
            endPos = s.Length;
            return sb.ToString();
        }

        private static int FindTopLevelValueStart(string jsonObj, string key) {
            if (string.IsNullOrEmpty(jsonObj) || string.IsNullOrEmpty(key)) return -1;
            int i = SkipWs(jsonObj, 0);
            if (i >= jsonObj.Length || jsonObj[i] != '{') return -1;
            int depth = 0;
            while (i < jsonObj.Length) {
                char c = jsonObj[i];
                if (c == '"') {
                    if (depth == 1) {
                        int afterKey;
                        string parsedKey = DecodeString(jsonObj, i, out afterKey);
                        int colonPos = SkipWs(jsonObj, afterKey);
                        if (colonPos < jsonObj.Length && jsonObj[colonPos] == ':') {
                            int valPos = SkipWs(jsonObj, colonPos + 1);
                            if (string.Equals(parsedKey, key, StringComparison.OrdinalIgnoreCase)) {
                                return valPos;
                            }
                            i = valPos;
                            continue;
                        }
                        i = afterKey;
                        continue;
                    }
                    i = SkipString(jsonObj, i);
                    continue;
                }
                if (c == '{' || c == '[') depth++;
                else if (c == '}' || c == ']') depth--;
                i++;
            }
            return -1;
        }

        public static string ExtractObject(string jsonObj, string key) {
            int valPos = FindTopLevelValueStart(jsonObj, key);
            if (valPos < 0 || valPos >= jsonObj.Length || jsonObj[valPos] != '{') return null;
            int depth = 0;
            int i = valPos;
            while (i < jsonObj.Length) {
                char c = jsonObj[i];
                if (c == '"') {
                    i = SkipString(jsonObj, i);
                    continue;
                }
                if (c == '{') depth++;
                else if (c == '}') {
                    depth--;
                    if (depth == 0) return jsonObj.Substring(valPos, i - valPos + 1);
                }
                i++;
            }
            return null;
        }

        public static string ReadString(string jsonObj, string key, string fallback) {
            int valPos = FindTopLevelValueStart(jsonObj, key);
            if (valPos < 0 || valPos >= jsonObj.Length || jsonObj[valPos] != '"') return fallback;
            int endPos;
            string decoded = DecodeString(jsonObj, valPos, out endPos);
            return decoded ?? fallback;
        }

        public static long ReadLong(string jsonObj, string key, long fallback) {
            int valPos = FindTopLevelValueStart(jsonObj, key);
            if (valPos < 0 || valPos >= jsonObj.Length) return fallback;
            int e = valPos;
            if (e < jsonObj.Length && jsonObj[e] == '-') e++;
            while (e < jsonObj.Length && char.IsDigit(jsonObj[e])) e++;
            if (e <= valPos) return fallback;
            long parsed;
            return long.TryParse(jsonObj.Substring(valPos, e - valPos), NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed)
                ? parsed
                : fallback;
        }

        public static double ReadDouble(string jsonObj, string key, double fallback) {
            int valPos = FindTopLevelValueStart(jsonObj, key);
            if (valPos < 0 || valPos >= jsonObj.Length) return fallback;
            int e = valPos;
            if (e < jsonObj.Length && (jsonObj[e] == '-' || jsonObj[e] == '+')) e++;
            while (e < jsonObj.Length && char.IsDigit(jsonObj[e])) e++;
            if (e < jsonObj.Length && jsonObj[e] == '.') {
                e++;
                while (e < jsonObj.Length && char.IsDigit(jsonObj[e])) e++;
            }
            if (e < jsonObj.Length && (jsonObj[e] == 'e' || jsonObj[e] == 'E')) {
                e++;
                if (e < jsonObj.Length && (jsonObj[e] == '-' || jsonObj[e] == '+')) e++;
                while (e < jsonObj.Length && char.IsDigit(jsonObj[e])) e++;
            }
            if (e <= valPos) return fallback;
            double parsed;
            if (double.TryParse(jsonObj.Substring(valPos, e - valPos), NumberStyles.Float, CultureInfo.InvariantCulture, out parsed)
                && !double.IsNaN(parsed)
                && !double.IsInfinity(parsed)) {
                return parsed;
            }
            return fallback;
        }

        public static bool ReadBool(string jsonObj, string key, bool fallback) {
            int valPos = FindTopLevelValueStart(jsonObj, key);
            if (valPos < 0 || valPos >= jsonObj.Length) return fallback;
            if (valPos + 4 <= jsonObj.Length && string.Compare(jsonObj, valPos, "true", 0, 4, StringComparison.OrdinalIgnoreCase) == 0) {
                return true;
            }
            if (valPos + 5 <= jsonObj.Length && string.Compare(jsonObj, valPos, "false", 0, 5, StringComparison.OrdinalIgnoreCase) == 0) {
                return false;
            }
            return fallback;
        }
    }

    sealed class AgentEntryToastForm : Form {
        private const int WS_EX_TOPMOST = 0x00000008;
        private const int WS_EX_TOOLWINDOW = 0x00000080;
        private const int WS_EX_NOACTIVATE = 0x08000000;
        private const double MinDurationSec = 3.0;
        private const double MaxDurationSec = 60.0;
        private const double DefaultDurationSec = 10.0;

        private readonly System.Windows.Forms.Timer _dismissTimer;
        private readonly ToolTip _toolTip;
        private readonly Label _lblNotice;
        private readonly Button _btnDismiss;
        private readonly Font _fontTitle;
        private readonly Font _fontIdentity;
        private readonly Font _fontClose;
        private readonly Font _fontBody;
        private readonly Font _fontNotice;
        private readonly Font _fontBtnBold;
        private readonly bool _isZh;
        private readonly int _totalLifetimeMs;
        private int _remainingMs;
        private int _lastDisplayedSec = -1;
        private bool _lastHovered;
        private bool _busy;

        protected override bool ShowWithoutActivation {
            get { return true; }
        }

        protected override CreateParams CreateParams {
            get {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= WS_EX_NOACTIVATE | WS_EX_TOPMOST | WS_EX_TOOLWINDOW;
                return cp;
            }
        }

        private static double ClampDuration(double seconds) {
            if (double.IsNaN(seconds) || double.IsInfinity(seconds) || seconds <= 0.0) return DefaultDurationSec;
            if (seconds < MinDurationSec) return MinDurationSec;
            if (seconds > MaxDurationSec) return MaxDurationSec;
            return seconds;
        }

        private string FormatCountdownText(int sec, bool hovered) {
            if (hovered) {
                return _isZh
                    ? "已暂停倒计时（移开鼠标继续）· 已存入接入记录"
                    : "Countdown paused on hover · Saved to Access Log";
            }
            int clamped = Math.Max(1, sec);
            return _isZh
                ? (clamped.ToString(CultureInfo.InvariantCulture) + "s 后自动关闭 · 已存入接入记录")
                : ("Closing in " + clamped.ToString(CultureInfo.InvariantCulture) + "s · Saved to Access Log");
        }

        private string FormatDismissButtonText(int sec, bool hovered) {
            if (hovered) return _isZh ? "知道了" : "Dismiss";
            int clamped = Math.Max(1, sec);
            return _isZh
                ? ("知道了 (" + clamped.ToString(CultureInfo.InvariantCulture) + "s)")
                : ("Dismiss (" + clamped.ToString(CultureInfo.InvariantCulture) + "s)");
        }

        public AgentEntryToastForm(
            bool isZh,
            string plane,
            string agentIdentity,
            bool selfReported,
            string rpcMethod,
            double durationSeconds,
            Action onDisconnectAsync,
            Action onDisconnectedUi,
            Action onStopCore
        ) {
            _isZh = isZh;
            double clampedDuration = ClampDuration(durationSeconds);
            _totalLifetimeMs = Math.Max(3000, (int)Math.Round(clampedDuration * 1000.0));
            _remainingMs = _totalLifetimeMs;

            AutoScaleMode = AutoScaleMode.None;
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.Manual;
            ShowInTaskbar = false;
            TopMost = true;
            DoubleBuffered = true;
            Size = new Size(416, 186);
            BackColor = Color.FromArgb(255, 251, 246, 236);

            Rectangle wa = Screen.PrimaryScreen != null
                ? Screen.PrimaryScreen.WorkingArea
                : new Rectangle(0, 0, 1280, 720);
            Location = new Point(Math.Max(8, wa.Right - Width - 16), Math.Max(8, wa.Bottom - Height - 16));

            string fontFamily = isZh ? "Microsoft YaHei UI" : "Segoe UI";
            _fontTitle = new Font(fontFamily, 10.5f, FontStyle.Bold);
            _fontIdentity = new Font(fontFamily, 9.5f, FontStyle.Bold);
            _fontClose = new Font("Segoe UI", 11f, FontStyle.Regular);
            _fontBody = new Font(fontFamily, 8.75f, FontStyle.Regular);
            _fontNotice = new Font(fontFamily, 8.25f, FontStyle.Regular);
            _fontBtnBold = new Font(fontFamily, 8.75f, FontStyle.Bold);
            _toolTip = new ToolTip();

            string safePlane = string.IsNullOrWhiteSpace(plane) ? (isZh ? "公网通道" : "public") : plane.Trim();
            string trimmedId = string.IsNullOrWhiteSpace(agentIdentity) ? "" : agentIdentity.Trim();
            bool hasSelfReported = selfReported && !string.IsNullOrEmpty(trimmedId);
            string identityText = hasSelfReported
                ? ("🤖 " + trimmedId)
                : (isZh ? "🤖 未自报家门（匿名 Agent）" : "🤖 Unnamed Agent");
            string rpcSuffix = string.IsNullOrWhiteSpace(rpcMethod) ? "" : ("  ·  " + rpcMethod.Trim());

            var lblTitle = new Label {
                Text = isZh ? "云端 Agent 已进入本机" : "Remote Agent Entered PC",
                Font = _fontTitle,
                ForeColor = Color.FromArgb(255, 31, 35, 40),
                BackColor = Color.Transparent,
                Location = new Point(32, 14),
                Size = new Size(340, 24),
                AutoEllipsis = true
            };

            var btnCloseX = new Button {
                Text = "×",
                Font = _fontClose,
                ForeColor = Color.FromArgb(255, 110, 119, 129),
                BackColor = BackColor,
                FlatStyle = FlatStyle.Flat,
                Location = new Point(Width - 36, 9),
                Size = new Size(26, 26),
                Cursor = Cursors.Hand,
                TabStop = false
            };
            btnCloseX.FlatAppearance.BorderSize = 0;
            btnCloseX.FlatAppearance.MouseOverBackColor = Color.FromArgb(255, 239, 231, 216);
            btnCloseX.Click += (s, e) => Close();

            var lblIdentity = new Label {
                Text = identityText,
                Font = _fontIdentity,
                ForeColor = hasSelfReported
                    ? Color.FromArgb(255, 31, 35, 40)
                    : Color.FromArgb(255, 138, 75, 24),
                BackColor = Color.FromArgb(255, 243, 235, 220),
                Location = new Point(18, 43),
                Size = new Size(380, 26),
                Padding = new Padding(8, 3, 8, 2),
                AutoEllipsis = true
            };
            _toolTip.SetToolTip(lblIdentity, identityText);

            var lblMeta = new Label {
                Text = isZh
                    ? ("入口通道：" + safePlane + rpcSuffix)
                    : ("Plane: " + safePlane + rpcSuffix),
                Font = _fontBody,
                ForeColor = Color.FromArgb(255, 56, 63, 71),
                BackColor = Color.Transparent,
                Location = new Point(18, 75),
                Size = new Size(380, 22),
                AutoEllipsis = true
            };

            _lastDisplayedSec = Math.Max(1, (int)Math.Ceiling(_remainingMs / 1000.0));
            _lblNotice = new Label {
                Text = FormatCountdownText(_lastDisplayedSec, false),
                Font = _fontNotice,
                ForeColor = Color.FromArgb(255, 110, 119, 129),
                BackColor = Color.Transparent,
                Location = new Point(18, 99),
                Size = new Size(380, 20),
                AutoEllipsis = true
            };

            _btnDismiss = new Button {
                Text = FormatDismissButtonText(_lastDisplayedSec, false),
                Font = _fontBody,
                ForeColor = Color.FromArgb(255, 31, 35, 40),
                BackColor = Color.FromArgb(255, 239, 231, 216),
                FlatStyle = FlatStyle.Flat,
                Location = new Point(18, 129),
                Size = new Size(106, 34),
                Cursor = Cursors.Hand,
                TabStop = false
            };
            _btnDismiss.FlatAppearance.BorderColor = Color.FromArgb(255, 219, 206, 184);
            _btnDismiss.FlatAppearance.BorderSize = 1;
            _btnDismiss.Click += (s, e) => Close();

            var btnDisconnect = new Button {
                Text = isZh ? "断开公网" : "Disconnect",
                Font = _fontBtnBold,
                ForeColor = Color.White,
                BackColor = Color.FromArgb(255, 217, 107, 39),
                FlatStyle = FlatStyle.Flat,
                Location = new Point(132, 129),
                Size = new Size(130, 34),
                Cursor = Cursors.Hand,
                TabStop = false
            };
            btnDisconnect.FlatAppearance.BorderSize = 0;
            btnDisconnect.Click += (s, e) => {
                if (_busy) return;
                _busy = true;
                btnDisconnect.Enabled = false;
                btnDisconnect.Text = isZh ? "断开中..." : "Disconnecting...";
                ThreadPool.QueueUserWorkItem(_ => {
                    try {
                        if (onDisconnectAsync != null) onDisconnectAsync();
                    } catch {}
                    try {
                        if (!IsDisposed && IsHandleCreated) {
                            BeginInvoke((Action)(() => {
                                try { if (onDisconnectedUi != null) onDisconnectedUi(); } catch {}
                                if (!IsDisposed) Close();
                            }));
                        }
                    } catch {}
                });
            };

            var btnStop = new Button {
                Text = isZh ? "关闭程序" : "Stop Core",
                Font = _fontBtnBold,
                ForeColor = Color.White,
                BackColor = Color.FromArgb(255, 179, 49, 44),
                FlatStyle = FlatStyle.Flat,
                Location = new Point(270, 129),
                Size = new Size(128, 34),
                Cursor = Cursors.Hand,
                TabStop = false
            };
            btnStop.FlatAppearance.BorderSize = 0;
            btnStop.Click += (s, e) => {
                if (_busy) return;
                _busy = true;
                Close();
                if (onStopCore != null) onStopCore();
            };

            Controls.Add(lblTitle);
            Controls.Add(btnCloseX);
            Controls.Add(lblIdentity);
            Controls.Add(lblMeta);
            Controls.Add(_lblNotice);
            Controls.Add(_btnDismiss);
            Controls.Add(btnDisconnect);
            Controls.Add(btnStop);

            _dismissTimer = new System.Windows.Forms.Timer();
            _dismissTimer.Interval = 200;
            _dismissTimer.Tick += (s, e) => {
                if (_busy) return;
                bool hovered = Bounds.Contains(Cursor.Position);
                if (hovered) {
                    if (!_lastHovered) {
                        _lastHovered = true;
                        _lblNotice.Text = FormatCountdownText(_lastDisplayedSec, true);
                        _btnDismiss.Text = FormatDismissButtonText(_lastDisplayedSec, true);
                    }
                    return;
                }
                _remainingMs -= _dismissTimer.Interval;
                if (_remainingMs <= 0) {
                    _dismissTimer.Stop();
                    Close();
                    return;
                }
                int secLeft = Math.Max(1, (int)Math.Ceiling(_remainingMs / 1000.0));
                if (_lastHovered || secLeft != _lastDisplayedSec) {
                    _lastHovered = false;
                    _lastDisplayedSec = secLeft;
                    _lblNotice.Text = FormatCountdownText(secLeft, false);
                    _btnDismiss.Text = FormatDismissButtonText(secLeft, false);
                }
                Invalidate(new Rectangle(0, Height - 4, Width, 4));
            };
            _dismissTimer.Start();
        }

        protected override void OnPaint(PaintEventArgs e) {
            base.OnPaint(e);
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            using (var accent = new SolidBrush(Color.FromArgb(255, 217, 107, 39))) {
                g.FillRectangle(accent, 0, 0, 4, Height);
                g.FillEllipse(accent, 16, 20, 10, 10);
            }
            using (var border = new Pen(Color.FromArgb(255, 223, 211, 190), 1)) {
                g.DrawRectangle(border, 0, 0, Width - 1, Height - 1);
            }
            int barWidth = Math.Max(0, (int)((Width - 4) * (Math.Max(0, _remainingMs) / (double)_totalLifetimeMs)));
            if (barWidth > 0) {
                using (var prog = new SolidBrush(Color.FromArgb(180, 217, 107, 39))) {
                    g.FillRectangle(prog, 4, Height - 3, barWidth, 3);
                }
            }
        }

        protected override void OnFormClosed(FormClosedEventArgs e) {
            try {
                if (_dismissTimer != null) {
                    _dismissTimer.Stop();
                    _dismissTimer.Dispose();
                }
            } catch {}
            base.OnFormClosed(e);
            try { if (_toolTip != null) _toolTip.Dispose(); } catch {}
            try { if (_fontTitle != null) _fontTitle.Dispose(); } catch {}
            try { if (_fontIdentity != null) _fontIdentity.Dispose(); } catch {}
            try { if (_fontClose != null) _fontClose.Dispose(); } catch {}
            try { if (_fontBody != null) _fontBody.Dispose(); } catch {}
            try { if (_fontNotice != null) _fontNotice.Dispose(); } catch {}
            try { if (_fontBtnBold != null) _fontBtnBold.Dispose(); } catch {}
        }
    }

    sealed class DotIconHolder : IDisposable {
        public Icon Icon { get; private set; }
        public IntPtr HIcon { get; private set; }
        public Bitmap Bitmap { get; private set; }

        public DotIconHolder(Bitmap baseImg, Color dotColor) {
            const int sz = 32;
            Bitmap = new Bitmap(sz, sz);
            using (Graphics g = Graphics.FromImage(Bitmap)) {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.Clear(Color.Transparent);
                if (baseImg != null) {
                    g.DrawImage(baseImg, 0, 0, sz, sz);
                } else {
                    using (var bg = new SolidBrush(Color.FromArgb(255, 217, 107, 39))) {
                        g.FillEllipse(bg, 2, 2, 28, 28);
                    }
                }
                int dot = 11;
                int dx = sz - dot - 1;
                int dy = sz - dot - 1;
                using (var halo = new SolidBrush(Color.FromArgb(255, 251, 246, 236))) {
                    g.FillEllipse(halo, dx - 2, dy - 2, dot + 4, dot + 4);
                }
                using (var b = new SolidBrush(dotColor)) {
                    g.FillEllipse(b, dx, dy, dot, dot);
                }
            }
            HIcon = Bitmap.GetHicon();
            Icon = Icon.FromHandle(HIcon);
        }

        public void Dispose() {
            try { if (Icon != null) Icon.Dispose(); } catch {}
            try { if (HIcon != IntPtr.Zero) Native.DestroyIcon(HIcon); } catch {}
            try { if (Bitmap != null) Bitmap.Dispose(); } catch {}
            Icon = null;
            HIcon = IntPtr.Zero;
            Bitmap = null;
        }
    }

    static class Program {
        [STAThread]
        static int Main(string[] args) {
            string installRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "GeminiPCCore"
            );
            int port = 18095;
            for (int i = 0; i < args.Length; i++) {
                string a = (args[i] ?? "").Trim().ToLowerInvariant();
                if ((a == "-installroot" || a == "--install-root") && i + 1 < args.Length) {
                    installRoot = args[++i];
                } else if ((a == "-port" || a == "--port") && i + 1 < args.Length) {
                    int parsed;
                    if (int.TryParse(args[++i], out parsed) && parsed > 0) port = parsed;
                }
            }

            installRoot = Path.GetFullPath(installRoot).TrimEnd('\\');
            string appDir = Path.Combine(installRoot, "app");
            string dataDir = Path.Combine(installRoot, "data");
            string pidFile = Path.Combine(dataDir, "tray.pid");
            string openVbs = Path.Combine(appDir, "open_panel.vbs");
            string stopPs1 = Path.Combine(appDir, "stop_core.ps1");
            string uninstVbs = Path.Combine(installRoot, "Uninstall_GeminiPCCore.vbs");
            string basePng = Path.Combine(appDir, "assets", "gemini_pc_core.png");
            string cliTokenPath = Path.Combine(dataDir, "state", "cli_session.token");

            Directory.CreateDirectory(dataDir);

            // Replace any previous tray instance for this install root
            try {
                if (File.Exists(pidFile)) {
                    int oldPid;
                    if (int.TryParse(File.ReadAllText(pidFile, Encoding.UTF8).Trim(), out oldPid) && oldPid != Process.GetCurrentProcess().Id) {
                        try {
                            using (Process oldP = Process.GetProcessById(oldPid)) {
                                if (oldP.ProcessName.IndexOf("GeminiPCCore_Tray", StringComparison.OrdinalIgnoreCase) >= 0) {
                                    oldP.Kill();
                                }
                            }
                        } catch {}
                    }
                }
            } catch {}

            int myPid = Process.GetCurrentProcess().Id;
            try { File.WriteAllText(pidFile, myPid.ToString() + "\n", new UTF8Encoding(false)); } catch {}

            Bitmap cachedBase = null;
            if (File.Exists(basePng)) {
                try {
                    using (Image tmp = Image.FromFile(basePng)) {
                        cachedBase = new Bitmap(tmp);
                    }
                } catch { cachedBase = null; }
            }

            using (var icGreen = new DotIconHolder(cachedBase, Color.FromArgb(255, 47, 111, 78)))
            using (var icAmber = new DotIconHolder(cachedBase, Color.FromArgb(255, 217, 107, 39)))
            using (var icRed   = new DotIconHolder(cachedBase, Color.FromArgb(255, 179, 49, 44)))
            using (var tray = new NotifyIcon())
            using (var menu = new ContextMenuStrip())
            using (var timer = new System.Windows.Forms.Timer()) {
                if (cachedBase != null) { try { cachedBase.Dispose(); } catch {} }

                string lastState = "init";
                bool entryBaselineInitialized = false;
                long lastSeenEntrySeq = 0;
                AgentEntryToastForm activeToast = null;

                string runtimeJsonPath = Path.Combine(dataDir, "runtime.json");
                string prefsJsonPath = Path.Combine(dataDir, "state", "ingress_prefs.json");

                Func<string, string> clampTip = (txt) => {
                    if (string.IsNullOrEmpty(txt)) return "Gemini PC Core";
                    return txt.Length <= 63 ? txt : txt.Substring(0, 63);
                };

                Func<bool> resolveIsZh = () => {
                    try {
                        if (File.Exists(prefsJsonPath)) {
                            string txt = File.ReadAllText(prefsJsonPath, Encoding.UTF8);
                            string uiObj = MiniJson.ExtractObject(txt, "ui");
                            if (!string.IsNullOrEmpty(uiObj)) {
                                string val = (MiniJson.ReadString(uiObj, "lang", "") ?? "").Trim().ToLowerInvariant();
                                if (val == "zh") return true;
                                if (val == "en") return false;
                            }
                        }
                    } catch {}
                    try {
                        return CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.Equals("zh", StringComparison.OrdinalIgnoreCase);
                    } catch {
                        return false;
                    }
                };

                bool lastIsZh = resolveIsZh();
                tray.Icon = icAmber.Icon;
                tray.Text = clampTip(lastIsZh ? "Gemini PC Core — 启动中" : "Gemini PC Core - Starting");
                tray.Visible = true;

                Func<int> resolveActivePort = () => {
                    try {
                        if (File.Exists(runtimeJsonPath)) {
                            string txt = File.ReadAllText(runtimeJsonPath, Encoding.UTF8);
                            long pParsed = MiniJson.ReadLong(txt, "control_port", 0);
                            if (pParsed > 0 && pParsed <= 65535) return (int)pParsed;
                        }
                    } catch {}
                    return port;
                };

                Func<string> readCliSessionToken = () => {
                    try {
                        if (!File.Exists(cliTokenPath)) return null;
                        string raw = File.ReadAllText(cliTokenPath, Encoding.UTF8).Trim();
                        if (string.IsNullOrEmpty(raw)) return null;
                        if (raw[0] == '{') {
                            string tok = MiniJson.ReadString(raw, "token", null);
                            return string.IsNullOrWhiteSpace(tok) ? null : tok.Trim();
                        }
                        return raw;
                    } catch {
                        return null;
                    }
                };

                Action openPanel = () => {
                    try {
                        if (File.Exists(openVbs)) {
                            Process.Start(new ProcessStartInfo("wscript.exe", "\"" + openVbs + "\"") { UseShellExecute = false, CreateNoWindow = true });
                        } else {
                            Process.Start("http://127.0.0.1:" + resolveActivePort() + "/");
                        }
                    } catch {}
                };

                Action stopCoreAndExit = () => {
                    try {
                        if (activeToast != null && !activeToast.IsDisposed) {
                            activeToast.Close();
                            activeToast.Dispose();
                            activeToast = null;
                        }
                    } catch {}
                    try {
                        if (File.Exists(stopPs1)) {
                            var psi = new ProcessStartInfo("powershell.exe",
                                "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + stopPs1 + "\" -InstallRoot \"" + installRoot + "\" -KeepTray") {
                                UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden
                            };
                            using (Process p = Process.Start(psi)) { p.WaitForExit(5000); }
                        }
                    } catch {}
                    tray.Visible = false;
                    Application.Exit();
                };

                Action disconnectPublicIngress = () => {
                    try {
                        int activePort = resolveActivePort();
                        string tok = readCliSessionToken();
                        string url = "http://127.0.0.1:" + activePort + "/api/ingress/disconnect-all";
                        var req = (HttpWebRequest)WebRequest.Create(url);
                        req.Method = "POST";
                        req.Timeout = 4000;
                        req.ReadWriteTimeout = 4000;
                        req.Proxy = null;
                        req.Host = "127.0.0.1:" + activePort;
                        req.ContentType = "application/json";
                        if (!string.IsNullOrEmpty(tok)) {
                            req.Headers["X-Core-Token"] = tok;
                        }
                        byte[] payload = Encoding.UTF8.GetBytes("{}");
                        req.ContentLength = payload.Length;
                        using (Stream s = req.GetRequestStream()) {
                            s.Write(payload, 0, payload.Length);
                        }
                        using (var resp = (HttpWebResponse)req.GetResponse()) {
                            using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) {
                                sr.ReadToEnd();
                            }
                        }
                    } catch {}
                };

                var itemOpen = new ToolStripMenuItem("", null, (s, e) => openPanel());
                var itemDir = new ToolStripMenuItem("", null, (s, e) => {
                    try { Process.Start("explorer.exe", "\"" + installRoot + "\""); } catch {}
                });
                var itemHide = new ToolStripMenuItem("", null, (s, e) => {
                    tray.Visible = false;
                    Application.Exit();
                });
                var itemStop = new ToolStripMenuItem("", null, (s, e) => stopCoreAndExit());
                var itemUninst = new ToolStripMenuItem("", null, (s, e) => {
                    try {
                        if (File.Exists(uninstVbs)) {
                            Process.Start(new ProcessStartInfo("wscript.exe", "\"" + uninstVbs + "\"") { UseShellExecute = false, CreateNoWindow = true });
                        }
                    } catch {}
                });

                Action<bool> applyMenuLang = (isZh) => {
                    itemOpen.Text = isZh ? "打开控制台面板" : "Open Control Panel";
                    itemDir.Text = isZh ? "打开安装目录" : "Open Install Folder";
                    itemHide.Text = isZh ? "仅关闭托盘图标（后台继续运行）" : "Hide Tray Icon (Keep Service Running)";
                    itemStop.Text = isZh ? "停止后台服务并退出" : "Stop Service & Exit";
                    itemUninst.Text = isZh ? "卸载 Gemini PC Core..." : "Uninstall Gemini PC Core...";
                };
                applyMenuLang(lastIsZh);

                menu.Items.Add(itemOpen);
                menu.Items.Add(itemDir);
                menu.Items.Add(new ToolStripSeparator());
                menu.Items.Add(itemHide);
                menu.Items.Add(itemStop);
                menu.Items.Add(itemUninst);

                Action updateTray = null;

                Action<bool, string, string, bool, string, double> showAgentToast = (isZh, plane, agentIdentity, selfReported, rpcMethod, durationSec) => {
                    try {
                        if (activeToast != null && !activeToast.IsDisposed) {
                            activeToast.Close();
                            activeToast.Dispose();
                            activeToast = null;
                        }
                    } catch {}
                    try {
                        var toast = new AgentEntryToastForm(
                            isZh,
                            plane,
                            agentIdentity,
                            selfReported,
                            rpcMethod,
                            durationSec,
                            disconnectPublicIngress,
                            () => { if (updateTray != null) updateTray(); },
                            stopCoreAndExit
                        );
                        toast.FormClosed += (s, e) => {
                            if (object.ReferenceEquals(activeToast, toast)) {
                                activeToast = null;
                            }
                            try { toast.Dispose(); } catch {}
                        };
                        activeToast = toast;
                        toast.Show();
                    } catch {}
                };

                updateTray = () => {
                    string nextState = "red";
                    string healthBody = "";
                    bool healthControlPlaneOk = false;
                    try {
                        string healthUrl = "http://127.0.0.1:" + resolveActivePort() + "/health";
                        var req = (HttpWebRequest)WebRequest.Create(healthUrl);
                        req.Method = "GET";
                        req.Timeout = 2000;
                        req.ReadWriteTimeout = 2000;
                        req.Proxy = null; // Bypass system proxy for loopback
                        using (var resp = (HttpWebResponse)req.GetResponse())
                        using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) {
                            healthBody = sr.ReadToEnd() ?? "";
                            string compact = healthBody.Replace(" ", "").Replace("\t", "").Replace("\r", "").Replace("\n", "");
                            if ((int)resp.StatusCode == 200
                                && compact.IndexOf("\"ok\":true", StringComparison.OrdinalIgnoreCase) >= 0
                                && compact.IndexOf("\"role\":\"control_plane\"", StringComparison.OrdinalIgnoreCase) >= 0) {
                                healthControlPlaneOk = true;
                                bool ingOk = compact.IndexOf("\"ingress\":\"OK\"", StringComparison.OrdinalIgnoreCase) >= 0;
                                bool stOk = compact.IndexOf("\"station\":\"OK\"", StringComparison.OrdinalIgnoreCase) >= 0;
                                nextState = (ingOk && stOk) ? "green" : "amber";
                            }
                        }
                    } catch { nextState = "red"; }

                    bool curIsZh = resolveIsZh();

                    if (healthControlPlaneOk && !string.IsNullOrEmpty(healthBody)) {
                        try {
                            string apObj = MiniJson.ExtractObject(healthBody, "agent_presence");
                            if (!string.IsNullOrEmpty(apObj)) {
                                long entrySeq = MiniJson.ReadLong(apObj, "entry_seq", 0);
                                bool popupEnabled = MiniJson.ReadBool(apObj, "popup_enabled", true);
                                if (!entryBaselineInitialized) {
                                    lastSeenEntrySeq = entrySeq;
                                    entryBaselineInitialized = true;
                                } else if (entrySeq < lastSeenEntrySeq) {
                                    lastSeenEntrySeq = entrySeq;
                                } else if (entrySeq > lastSeenEntrySeq) {
                                    lastSeenEntrySeq = entrySeq;
                                    if (popupEnabled) {
                                        string plane = MiniJson.ReadString(apObj, "last_plane", "");
                                        string agentIdentity = MiniJson.ReadString(apObj, "last_agent_identity", "");
                                        if (string.IsNullOrWhiteSpace(agentIdentity)) {
                                            agentIdentity = MiniJson.ReadString(apObj, "last_client_name", "");
                                        }
                                        bool selfReported = MiniJson.ReadBool(apObj, "last_self_reported", false);
                                        string rpcMethod = MiniJson.ReadString(apObj, "last_rpc_method", "");
                                        double durationSec = MiniJson.ReadDouble(apObj, "popup_duration_s", 10.0);
                                        if (durationSec < 3.0) durationSec = 3.0;
                                        if (durationSec > 60.0) durationSec = 60.0;
                                        showAgentToast(curIsZh, plane, agentIdentity, selfReported, rpcMethod, durationSec);
                                    }
                                }
                            }
                        } catch {}
                    }

                    if (nextState == lastState && curIsZh == lastIsZh) return; // Zero redundant Shell_NotifyIconW IPC!
                    if (curIsZh != lastIsZh) {
                        lastIsZh = curIsZh;
                        applyMenuLang(curIsZh);
                    }
                    lastState = nextState;
                    if (nextState == "green") {
                        tray.Icon = icGreen.Icon;
                        tray.Text = clampTip(curIsZh ? "Gemini PC Core — 公网真绿灯就绪" : "Gemini PC Core - Public Ingress Ready");
                    } else if (nextState == "amber") {
                        tray.Icon = icAmber.Icon;
                        tray.Text = clampTip(curIsZh ? "Gemini PC Core — 本机待命（未开放公网）" : "Gemini PC Core - Local Standby (Offline)");
                    } else {
                        tray.Icon = icRed.Icon;
                        tray.Text = clampTip(curIsZh ? "Gemini PC Core — 后台未响应" : "Gemini PC Core - Service Offline");
                    }
                };

                tray.ContextMenuStrip = menu;
                tray.DoubleClick += (s, e) => openPanel();

                timer.Interval = 3000;
                timer.Tick += (s, e) => updateTray();
                timer.Start();
                updateTray();

                try {
                    Application.Run();
                } finally {
                    timer.Stop();
                    try {
                        if (activeToast != null && !activeToast.IsDisposed) {
                            activeToast.Close();
                            activeToast.Dispose();
                        }
                    } catch {}
                    tray.Visible = false;
                    try {
                        if (File.Exists(pidFile) && File.ReadAllText(pidFile, Encoding.UTF8).Trim() == myPid.ToString()) {
                            File.Delete(pidFile);
                        }
                    } catch {}
                }
            }
            return 0;
        }
    }
}
