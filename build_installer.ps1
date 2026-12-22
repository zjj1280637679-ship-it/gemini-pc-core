<#
.SYNOPSIS
    构建 Gemini PC Core 零密钥、零黑框、零解压分发产物（C1 硬门禁）：
      1. dist\GeminiPCCore_Installer.zip   (白名单审计负载 + dist_manifest.json)
      2. dist\Install_GeminiPCCore.ps1     (单文件自解压可审计 PowerShell 安装脚本, UTF-8 BOM)
      3. dist\GeminiPCCore_Setup.exe       (单文件原生 WinForms 安装器, .NET csc.exe /target:winexe)
#>
[CmdletBinding()]
param(
    [string]$OutputDir = '',
    [switch]$CopySetupToDesktop
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$verPath  = Join-Path $repoRoot 'VERSION'
$AppVersion = if (Test-Path -LiteralPath $verPath) { (Get-Content -LiteralPath $verPath -Raw -Encoding UTF8).Trim() } else { '0.1.0' }
if ([string]::IsNullOrWhiteSpace($OutputDir)) { $OutputDir = Join-Path $repoRoot 'dist' }
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$zipPath      = Join-Path $OutputDir 'GeminiPCCore_Installer.zip'
$sfxPs1Path   = Join-Path $OutputDir 'Install_GeminiPCCore.ps1'
$setupExePath = Join-Path $OutputDir 'GeminiPCCore_Setup.exe'
$iconPath     = Join-Path $repoRoot 'assets\gemini_pc_core.ico'
$cscPath      = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'

$utf8Bom   = New-Object System.Text.UTF8Encoding($true)
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$stageDir  = Join-Path ([System.IO.Path]::GetTempPath()) ('geminipccore_build_' + [guid]::NewGuid().ToString('N'))

try {
    # 1. Explicit allowlist staging (ZERO state/, ZERO logs/, ZERO secrets!)
    $appStage = Join-Path $stageDir 'app'
    New-Item -ItemType Directory -Path $appStage -Force | Out-Null

    $allowAppFiles = @(
        'VERSION',
        'run_core.py',
        'server.py',
        'core\__init__.py',
        'core\decision_kernel.py',
        'core\framing.py',
        'core\config_redact.py',
        'core\tuning.py',
        'core\api_hub.py',
        'handshake\__init__.py',
        'handshake\bus.py',
        'ingress\__init__.py',
        'ingress\proxy_listener.py',
        'ingress\readiness.py',
        'ingress\line_cloudflared.py',
        'ingress\line_ssh_backup.py',
        'ingress\line_tailscale_funnel.py',
        'ingress\line_devtunnel.py',
        'ingress\line_zrok.py',
        'ingress\line_ngrok.py',
        'ingress\line_custom_domain.py',
        'ingress\guidance.py',
        'station\__init__.py',
        'station\builtin_win_control.py',
        'station\file_ops.py',
        'station\shell_ops.py',
        'station\desktop_ops.py',
        'station\agy_cli.py',
        'station\ws_core.py',
        'station\browser_cdp.py',
        'station\browser_ext_bridge.py',
        'station\gemini_pc_adapter.py',
        'station\gpc_client.py',
        'browser_extension\manifest.json',
        'browser_extension\background.js',
        'browser_extension\popup.html',
        'browser_extension\popup.js',
        'ui\index.html',
        'ui\app.js',
        'assets\gemini_pc_core.svg',
        'assets\gemini_pc_core.png',
        'assets\gemini_pc_core.ico'
    )
    foreach ($rel in $allowAppFiles) {
        $src = Join-Path $repoRoot $rel
        if (-not (Test-Path -LiteralPath $src)) { throw "Missing allowlisted file: $src" }
        $dst = Join-Path $appStage $rel
        New-Item -ItemType Directory -Path (Split-Path -Parent $dst) -Force | Out-Null
        Copy-Item -LiteralPath $src -Destination $dst -Force
    }

    $allowInstFiles = @(
        'install.ps1',
        'uninstall.ps1',
        'tray_icon.ps1',
        'open_panel.ps1',
        'stop_core.ps1',
        'Install_GeminiPCCore.vbs',
        'Uninstall_GeminiPCCore.vbs'
    )
    foreach ($f in $allowInstFiles) {
        $src = Join-Path $repoRoot "installer\$f"
        if (-not (Test-Path -LiteralPath $src)) { throw "Missing installer file: $src" }
        $dst = Join-Path $stageDir $f
        if ($f -like '*.ps1') {
            $txt = [System.IO.File]::ReadAllText($src, [System.Text.Encoding]::UTF8)
            [System.IO.File]::WriteAllText($dst, $txt, $utf8Bom)
        } else {
            Copy-Item -LiteralPath $src -Destination $dst -Force
        }
    }

    # 1b. Compile native lightweight WinForms Tray.exe (~15 KB binary, <18 MB RAM vs 76 MB PS tray!)
    if (-not (Test-Path -LiteralPath $cscPath)) { throw "csc.exe not found at $cscPath" }
    $trayCsPath  = Join-Path $repoRoot 'installer\GeminiPCCoreTray.cs'
    $trayExeOut  = Join-Path $stageDir 'GeminiPCCore_Tray.exe'
    if (Test-Path -LiteralPath $trayCsPath) {
        & $cscPath /nologo /target:winexe /optimize+ "/win32icon:$iconPath" /reference:System.Windows.Forms.dll /reference:System.Drawing.dll "/out:$trayExeOut" $trayCsPath
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $trayExeOut)) {
            throw "GeminiPCCore_Tray.exe compilation failed with exit code $LASTEXITCODE"
        }
    }

    # 2. Strict zero-secret value & filename audit (FORBIDDEN_COUNT must be 0!)
    $forbiddenNames = @('config.json', 'local_secrets.json', 'ingress_prefs.json', 'runtime_tuning.json', 'agent_access_log.json', 'browser_ext_token.json', 'cli_session.token', 'runtime.json', 'endpoint.json', 'secret.txt', '.env', 'core.lock')
    $secretRegex = [regex]'(\b(?:gpc|pcb|bpc|thk|wtk|edk|sshtok|cdtk|rhk|bext)_[A-Za-z0-9_\-]{16,}\b|\bcore_[A-Za-z0-9_\-]{24,}\b|\bAIza[0-9A-Za-z_\-]{20,}\b|\bghp_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bsk-[A-Za-z0-9]{16,}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----)'
    $allFiles = Get-ChildItem -LiteralPath $stageDir -Recurse -File | Sort-Object FullName
    $manifestFiles = @()
    $forbiddenCount = 0

    foreach ($af in $allFiles) {
        if ($forbiddenNames -contains $af.Name.ToLowerInvariant()) {
            $forbiddenCount++
            throw "SECURITY STOP: Forbidden file in stage: $($af.FullName)"
        }
        if ($af.Extension -in @('.py', '.js', '.html', '.ps1', '.vbs', '.md', '.json', '.svg', '.txt')) {
            $txt = [System.IO.File]::ReadAllText($af.FullName, [System.Text.Encoding]::UTF8)
            if ($secretRegex.IsMatch($txt)) {
                $forbiddenCount++
                throw "SECURITY STOP: Secret value pattern detected in $($af.FullName)"
            }
        }
        $rel = $af.FullName.Substring($stageDir.Length).TrimStart('\', '/').Replace('\', '/')
        $sha = (Get-FileHash -LiteralPath $af.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $manifestFiles += [ordered]@{ path = $rel; size = [int64]$af.Length; sha256 = $sha }
    }

    $distManifest = [ordered]@{
        schema_version  = 1
        app_id          = 'local.gemini.pc.core'
        version         = $AppVersion
        forbidden_count = $forbiddenCount
        carrier         = [ordered]@{
            kind      = 'single_exe_csc'
            available = @('single_exe_csc', 'self_extract_ps1', 'vbs_ps1_zip')
        }
        files           = $manifestFiles
    }
    [System.IO.File]::WriteAllText((Join-Path $stageDir 'dist_manifest.json'), ($distManifest | ConvertTo-Json -Depth 6) + "`n", $utf8NoBom)

    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stageDir, $zipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)

    $zipBytes  = [System.IO.File]::ReadAllBytes($zipPath)
    $zipSha256 = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $zipB64    = [Convert]::ToBase64String($zipBytes)

    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $zipB64.Length; $i += 100) {
        [void]$sb.AppendLine($zipB64.Substring($i, [Math]::Min(100, $zipB64.Length - $i)))
    }
    $b64Wrapped = $sb.ToString().TrimEnd()

    # 3. Emit single-file self-extracting Install_GeminiPCCore.ps1
    $sfx = @"
<#
.SYNOPSIS
    Gemini PC Core single-file self-extracting installer (bilingual ZH/EN, SHA-256 verified).
#>
[CmdletBinding()]
param(
    [switch]`$VerifyOnly,
    [switch]`$Quiet,
    [switch]`$SkipBrowser,
    [switch]`$SkipDesktopShortcut,
    [switch]`$NoTray,
    [switch]`$NoStart,
    [ValidateSet('auto','zh','en')][string]`$Lang = 'auto'
)
`$ErrorActionPreference = 'Stop'
`$EXPECTED = '$zipSha256'
`$B64 = @'
$b64Wrapped
'@
`$bytes = [Convert]::FromBase64String((`$B64 -replace '\s+', ''))
`$sha = ([BitConverter]::ToString(([System.Security.Cryptography.SHA256]::Create()).ComputeHash(`$bytes))).Replace('-', '').ToLowerInvariant()
if (`$sha -ne `$EXPECTED) { throw "SHA-256 mismatch: expected `$EXPECTED got `$sha" }
if (`$VerifyOnly) { Write-Output "VERIFY_OK SHA256=`$sha BYTES=`$(`$bytes.Length)"; exit 0 }
Add-Type -AssemblyName System.IO.Compression.FileSystem
`$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('gpc_sfx_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path `$tmp -Force | Out-Null
try {
    `$z = Join-Path `$tmp 'payload.zip'
    `$ex = Join-Path `$tmp 'ex'
    [System.IO.File]::WriteAllBytes(`$z, `$bytes)
    [System.IO.Compression.ZipFile]::ExtractToDirectory(`$z, `$ex)
    `$args = @('-NoProfile','-ExecutionPolicy','Bypass','-NonInteractive','-File',(Join-Path `$ex 'install.ps1'))
    if (-not `$Quiet) { `$args += '-Gui' }
    if (`$SkipBrowser) { `$args += '-SkipBrowser' }
    if (`$SkipDesktopShortcut) { `$args += '-SkipDesktopShortcut' }
    if (`$NoTray) { `$args += '-NoTray' }
    if (`$NoStart) { `$args += '-NoStart' }
    `$args += @('-Lang', `$Lang)
    & powershell.exe @args
    exit `$LASTEXITCODE
} finally {
    Remove-Item -LiteralPath `$tmp -Recurse -Force -ErrorAction SilentlyContinue
}
"@
    [System.IO.File]::WriteAllText($sfxPs1Path, $sfx, $utf8Bom)

    # 4. Compile single-file native WinForms GeminiPCCore_Setup.exe via built-in .NET csc.exe
    if (-not (Test-Path -LiteralPath $cscPath)) { throw "csc.exe not found at $cscPath" }
    $csPath = Join-Path $stageDir 'GeminiPCCoreSetup.cs'
    $csCode = @"
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

namespace GeminiPCCoreSetup {
    static class Program {
        private const string EXPECTED_SHA256 = "$zipSha256";
        private const string APP_VERSION = "$AppVersion";

        static string NormalizeLang(string raw) {
            string v = (raw ?? "").Trim().ToLowerInvariant();
            if (v == "zh" || v.StartsWith("zh-")) return "zh";
            if (v == "en" || v.StartsWith("en-")) return "en";
            return "auto";
        }

        static string ResolveInitialLang(string requested) {
            string norm = NormalizeLang(requested);
            if (norm == "zh" || norm == "en") return norm;
            try {
                string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string prefs = Path.Combine(localApp, "GeminiPCCore", "data", "state", "ingress_prefs.json");
                if (File.Exists(prefs)) {
                    string txt = File.ReadAllText(prefs, Encoding.UTF8);
                    Match m = Regex.Match(txt, "\"ui\"\\s*:\\s*\\{[^{}]*\"lang\"\\s*:\\s*\"(zh|en)\"", RegexOptions.IgnoreCase);
                    if (m.Success) return m.Groups[1].Value.ToLowerInvariant();
                }
            } catch {}
            return CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.Equals("zh", StringComparison.OrdinalIgnoreCase) ? "zh" : "en";
        }

        static void PersistUiLang(string lang) {
            if (lang != "zh" && lang != "en") return;
            try {
                string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string stateDir = Path.Combine(localApp, "GeminiPCCore", "data", "state");
                string prefsPath = Path.Combine(stateDir, "ingress_prefs.json");
                string script = "`$ErrorActionPreference='Stop';`$p=[Environment]::GetEnvironmentVariable('GPC_PREFS_PATH');`$l=[Environment]::GetEnvironmentVariable('GPC_LANG_VAL');New-Item -ItemType Directory -Path (Split-Path -Parent `$p) -Force|Out-Null;`$obj=[ordered]@{};if(Test-Path -LiteralPath `$p){try{`$raw=Get-Content -LiteralPath `$p -Raw -Encoding UTF8|ConvertFrom-Json;if(`$raw -is [pscustomobject]){foreach(`$prop in `$raw.PSObject.Properties){`$obj[`$prop.Name]=`$prop.Value}}}catch{}};if(-not `$obj.Contains('ui') -or -not (`$obj['ui'] -is [pscustomobject] -or `$obj['ui'] -is [System.Collections.IDictionary])){`$obj['ui']=[ordered]@{lang=`$l}}elseif(`$obj['ui'] -is [System.Collections.IDictionary]){`$obj['ui']['lang']=`$l}else{`$uiObj=[ordered]@{};foreach(`$up in `$obj['ui'].PSObject.Properties){`$uiObj[`$up.Name]=`$up.Value};`$uiObj['lang']=`$l;`$obj['ui']=`$uiObj};`$tmp=`$p+'.tmp';[System.IO.File]::WriteAllText(`$tmp,(`$obj|ConvertTo-Json -Depth 12),(New-Object System.Text.UTF8Encoding(`$false)));Move-Item -LiteralPath `$tmp -Destination `$p -Force";
                var psi = new ProcessStartInfo("powershell.exe", "-NoProfile -ExecutionPolicy Bypass -NonInteractive -WindowStyle Hidden -Command \"" + script + "\"") {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                psi.EnvironmentVariables["GPC_PREFS_PATH"] = prefsPath;
                psi.EnvironmentVariables["GPC_LANG_VAL"] = lang;
                using (Process p = Process.Start(psi)) {
                    p.WaitForExit(8000);
                }
            } catch {}
        }

        static int RunInstaller(string instPath, bool quiet, bool skipBrowser, bool noTray, bool noStart, bool skipShortcut, string langArg) {
            var psArgs = new List<string> { "-NoProfile", "-ExecutionPolicy", "Bypass", "-NonInteractive", "-WindowStyle", "Hidden", "-File", "\"" + instPath + "\"" };
            if (!quiet) psArgs.Add("-Gui");
            if (skipBrowser) psArgs.Add("-SkipBrowser");
            if (noTray) psArgs.Add("-NoTray");
            if (noStart) psArgs.Add("-NoStart");
            if (skipShortcut) psArgs.Add("-SkipDesktopShortcut");
            psArgs.Add("-Lang");
            psArgs.Add(langArg == "zh" || langArg == "en" ? langArg : "auto");

            var psi = new ProcessStartInfo("powershell.exe", string.Join(" ", psArgs.ToArray())) {
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using (Process p = Process.Start(psi)) {
                p.WaitForExit();
                return p.ExitCode;
            }
        }

        [STAThread]
        static int Main(string[] args) {
            bool verifyOnly = false, quiet = false, skipBrowser = false, noTray = false, noStart = false, skipShortcut = false;
            string cliLang = "auto";
            for (int i = 0; i < args.Length; i++) {
                string raw = (args[i] ?? "").Trim();
                string a = raw.ToLowerInvariant();
                if (a == "-verifyonly" || a == "--verify-only") verifyOnly = true;
                else if (a == "-quiet" || a == "--quiet") quiet = true;
                else if (a == "-skipbrowser" || a == "--skip-browser") skipBrowser = true;
                else if (a == "-notray" || a == "--no-tray") noTray = true;
                else if (a == "-nostart" || a == "--no-start") noStart = true;
                else if (a == "-skipdesktopshortcut") skipShortcut = true;
                else if ((a == "-lang" || a == "--lang") && i + 1 < args.Length) {
                    cliLang = NormalizeLang(args[++i]);
                } else if (a.StartsWith("-lang=") || a.StartsWith("--lang=")) {
                    cliLang = NormalizeLang(raw.Substring(raw.IndexOf('=') + 1));
                }
            }

            string curLang = ResolveInitialLang(cliLang);
            bool langToggledByUser = false;

            byte[] payload;
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip")) {
                if (s == null) return 2;
                using (MemoryStream ms = new MemoryStream()) { s.CopyTo(ms); payload = ms.ToArray(); }
            }
            string actual;
            using (SHA256 sha = SHA256.Create()) {
                actual = BitConverter.ToString(sha.ComputeHash(payload)).Replace("-", "").ToLowerInvariant();
            }
            if (!string.Equals(actual, EXPECTED_SHA256, StringComparison.OrdinalIgnoreCase)) {
                if (!quiet) {
                    string shaErr = curLang == "en"
                        ? "Installer integrity check failed (SHA-256 mismatch)."
                        : "安装包完整性校验失败 (SHA-256 mismatch)。";
                    MessageBox.Show(shaErr, "Gemini PC Core", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                return 3;
            }
            if (verifyOnly) return 0;

            string tmp = Path.Combine(Path.GetTempPath(), "gpc_exe_" + Guid.NewGuid().ToString("N"));
            try {
                Directory.CreateDirectory(tmp);
                string z = Path.Combine(tmp, "payload.zip");
                string ex = Path.Combine(tmp, "ex");
                File.WriteAllBytes(z, payload);
                ZipFile.ExtractToDirectory(z, ex);
                string inst = Path.Combine(ex, "install.ps1");

                if (quiet) {
                    return RunInstaller(inst, true, skipBrowser, noTray, noStart, skipShortcut, cliLang);
                }

                // Minimalist 1-Click Install Progress Splash (zero extra wizard clicks -> strict 3-step UX!)
                Application.EnableVisualStyles();
                int exitCode = 1;
                string errMsg = null;
                using (var form = new Form()) {
                    form.Text = "Gemini PC Core v" + APP_VERSION;
                    form.StartPosition = FormStartPosition.CenterScreen;
                    form.FormBorderStyle = FormBorderStyle.FixedDialog;
                    form.MaximizeBox = false;
                    form.MinimizeBox = false;
                    form.ControlBox = false;
                    form.ClientSize = new Size(468, 162);
                    form.BackColor = Color.FromArgb(251, 246, 236);
                    try { form.Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch {}

                    var barTop = new Panel { Dock = DockStyle.Top, Height = 5, BackColor = Color.FromArgb(217, 107, 39) };
                    var lblTitle = new Label {
                        Font = new Font("Microsoft YaHei UI", 10.8F, FontStyle.Bold),
                        ForeColor = Color.FromArgb(34, 43, 53),
                        AutoSize = false,
                        Location = new Point(22, 22),
                        Size = new Size(364, 28)
                    };
                    var btnLang = new Button {
                        Font = new Font("Microsoft YaHei UI", 8.0F, FontStyle.Regular),
                        ForeColor = Color.FromArgb(90, 82, 70),
                        BackColor = Color.FromArgb(245, 238, 224),
                        FlatStyle = FlatStyle.Flat,
                        Location = new Point(392, 20),
                        Size = new Size(54, 24),
                        Cursor = Cursors.Hand,
                        TabStop = false
                    };
                    btnLang.FlatAppearance.BorderColor = Color.FromArgb(214, 204, 186);
                    btnLang.FlatAppearance.BorderSize = 1;

                    var lblSub = new Label {
                        Font = new Font("Microsoft YaHei UI", 8.8F),
                        ForeColor = Color.FromArgb(112, 106, 96),
                        AutoSize = false,
                        Location = new Point(22, 54),
                        Size = new Size(424, 34)
                    };
                    var pb = new ProgressBar {
                        Style = ProgressBarStyle.Marquee,
                        MarqueeAnimationSpeed = 28,
                        Location = new Point(22, 94),
                        Size = new Size(424, 18)
                    };
                    var lblHint = new Label {
                        Font = new Font("Microsoft YaHei UI", 8.2F),
                        ForeColor = Color.FromArgb(112, 106, 96),
                        AutoSize = false,
                        Location = new Point(22, 120),
                        Size = new Size(424, 32)
                    };

                    Action<string> applyLang = (ln) => {
                        if (ln == "en") {
                            lblTitle.Text = "Gemini PC Core v" + APP_VERSION + " · Step 1/3: Installing";
                            lblSub.Text = "Installing local runtime and app files only (no public tunnel opened automatically).";
                            lblHint.Text = "No extra clicks required (downloads official Python if missing).";
                            btnLang.Text = "中文";
                        } else {
                            lblTitle.Text = "Gemini PC Core v" + APP_VERSION + " · 第 1/3 步：一键安装中";
                            lblSub.Text = "仅安装本地依赖与程序载体（绝不擅自开放公网），完成后由你点击连接...";
                            lblHint.Text = "无需任何额外点击（首次缺 Python 时会自动静默拉取官方运行时）";
                            btnLang.Text = "EN";
                        }
                    };
                    applyLang(curLang);

                    btnLang.Click += (s, e) => {
                        curLang = (curLang == "zh") ? "en" : "zh";
                        langToggledByUser = true;
                        applyLang(curLang);
                    };

                    form.Controls.Add(barTop);
                    form.Controls.Add(lblTitle);
                    form.Controls.Add(btnLang);
                    form.Controls.Add(lblSub);
                    form.Controls.Add(pb);
                    form.Controls.Add(lblHint);

                    form.Shown += (s, e) => {
                        var worker = new Thread(() => {
                            try {
                                exitCode = RunInstaller(inst, false, skipBrowser, noTray, noStart, skipShortcut, cliLang);
                                if (exitCode == 0 && langToggledByUser) {
                                    PersistUiLang(curLang);
                                }
                            } catch (Exception exRun) {
                                errMsg = exRun.Message;
                                exitCode = 1;
                            } finally {
                                try {
                                    if (!form.IsDisposed) {
                                        form.BeginInvoke((Action)(() => form.Close()));
                                    }
                                } catch {}
                            }
                        });
                        worker.IsBackground = true;
                        worker.Start();
                    };
                    Application.Run(form);
                }
                if (errMsg != null) {
                    string prefix = curLang == "en" ? "Installation failed to start: " : "安装启动异常：";
                    MessageBox.Show(prefix + errMsg, "Gemini PC Core", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                return exitCode;
            } catch (Exception e) {
                if (!quiet) {
                    string prefix = curLang == "en" ? "Installation failed to start: " : "安装启动异常：";
                    MessageBox.Show(prefix + e.Message, "Gemini PC Core", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                return 1;
            } finally {
                try { if (Directory.Exists(tmp)) Directory.Delete(tmp, true); } catch {}
            }
        }
    }
}
"@
    [System.IO.File]::WriteAllText($csPath, $csCode, $utf8NoBom)
    if (Test-Path -LiteralPath $setupExePath) { Remove-Item -LiteralPath $setupExePath -Force }

    & $cscPath /nologo /target:winexe /optimize+ "/win32icon:$iconPath" "/resource:$zipPath,payload.zip" /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.IO.Compression.FileSystem.dll "/out:$setupExePath" $csPath
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $setupExePath)) {
        throw "csc.exe compilation failed with exit code $LASTEXITCODE"
    }

    if ($CopySetupToDesktop) {
        $desk = [Environment]::GetFolderPath('Desktop')
        if ($desk -and (Test-Path -LiteralPath $desk)) {
            Copy-Item -LiteralPath $setupExePath -Destination (Join-Path $desk 'GeminiPCCore_Setup.exe') -Force
        }
    }

    Write-Output ("BUILD_OK VERSION={0} FORBIDDEN_COUNT={1} PAYLOAD_FILES={2} ZIP_SHA256={3}" -f $AppVersion, $forbiddenCount, $manifestFiles.Count, $zipSha256)
    Write-Output ("ZIP={0} ({1}B)" -f $zipPath, (Get-Item $zipPath).Length)
    Write-Output ("PS1={0} ({1}B)" -f $sfxPs1Path, (Get-Item $sfxPs1Path).Length)
    Write-Output ("EXE={0} ({1}B)" -f $setupExePath, (Get-Item $setupExePath).Length)
} finally {
    if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue }
}
