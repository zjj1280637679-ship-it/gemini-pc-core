<#
.SYNOPSIS
    Gemini PC Core 独立、幂等、零黑框安装脚本（支持 GUI 双击轨与 CLI 可审计轨）。
    安装至 %LOCALAPPDATA%\GeminiPCCore\app + data，生成高清桌面快捷方式，通过 Explorer
    ShellExecute 脱离任何调用方作业对象拉起独立常驻后台 + 系统托盘，并注册系统卸载项。
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "$env:LOCALAPPDATA\GeminiPCCore",
    [int]$Port = 18095,
    [string]$Upstream = 'http://127.0.0.1:18765',
    [string]$StartLine = 'none',
    [switch]$Gui,
    [switch]$SkipDesktopShortcut,
    [switch]$SkipBrowser,
    [switch]$SkipRegistry,
    [switch]$NoStart,
    [switch]$NoTray,
    [ValidateSet('auto', 'zh', 'en')][string]$Lang = 'auto'
)

$ErrorActionPreference = 'Stop'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}

$UninstallKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\GeminiPCCore'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$utf8Bom   = New-Object System.Text.UTF8Encoding($true)

function Resolve-EffectiveLang([string]$RequestedLang, [string]$DataDirPath) {
    $req = if ($RequestedLang) { $RequestedLang.Trim().ToLowerInvariant() } else { 'auto' }
    if ($req -eq 'zh' -or $req -eq 'en') { return $req }
    if ($DataDirPath) {
        $prefsPath = Join-Path $DataDirPath 'state\ingress_prefs.json'
        try {
            if (Test-Path -LiteralPath $prefsPath) {
                $obj = Get-Content -LiteralPath $prefsPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($obj -and $obj.ui -and $obj.ui.lang) {
                    $saved = ([string]$obj.ui.lang).Trim().ToLowerInvariant()
                    if ($saved -eq 'zh' -or $saved -eq 'en') { return $saved }
                }
            }
        } catch {}
    }
    try {
        if ([System.Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -ieq 'zh') {
            return 'zh'
        }
    } catch {}
    return 'en'
}

$initDataDir = Join-Path ([System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')) 'data'
$script:EffLang = Resolve-EffectiveLang $Lang $initDataDir

function T([string]$Key) {
    $isZh = ($script:EffLang -eq 'zh')
    switch ($Key) {
        'fail_title'          { return $(if ($isZh) { 'Gemini PC Core 安装失败' } else { 'Gemini PC Core Installation Failed' }) }
        'err_prefix'          { return $(if ($isZh) { '错误' } else { 'Error' }) }
        'py_downloading'      { return $(if ($isZh) { '未检测到本机 Python 3.10+，正在自动下载官方免安装 Python 3.12 Embeddable 运行时...' } else { 'Python 3.10+ not found; downloading official Python 3.12 Embeddable runtime...' }) }
        'py_failed'           { return $(if ($isZh) { '官方免安装 Python 拉取失败：' } else { 'Failed to fetch official embeddable Python: ' }) }
        'cf_downloading'      { return $(if ($isZh) { '未检测到可用 cloudflared，尝试自动拉取官方单文件至本地 runtime\bin\...' } else { 'No working cloudflared found; trying to fetch official binary into runtime\bin\...' }) }
        'cf_bad_download'     { return $(if ($isZh) { '下载的 cloudflared 未通过可执行性验活，已丢弃。' } else { 'Downloaded cloudflared failed executable probe and was discarded.' }) }
        'missing_payload'     { return $(if ($isZh) { '未找到有效程序负载 run_core.py（检查目录：{0}）。' } else { 'Valid payload run_core.py not found (checked: {0}).' }) }
        'no_python'           { return $(if ($isZh) { '未检测到 Python 3.10+ 且自动拉取官方免安装 Python 失败，请检查网络连接或安装 Python 3.10+。' } else { 'Python 3.10+ was not found and automatic embeddable download failed. Check network access or install Python 3.10+.' }) }
        'py_ready'            { return $(if ($isZh) { 'Python 就绪：{0} ({1} -> {2})' } else { 'Python ready: {0} ({1} -> {2})' }) }
        'stopping_old'        { return $(if ($isZh) { '平滑停止旧版 Gemini PC Core 实例...' } else { 'Stopping previous Gemini PC Core instance cleanly...' }) }
        'shortcut_step'       { return $(if ($isZh) { '在桌面创建高清快捷方式 ({0}\Gemini PC Core.lnk)...' } else { 'Creating Desktop shortcut ({0}\Gemini PC Core.lnk)...' }) }
        'shortcut_desc'       { return $(if ($isZh) { 'Gemini PC Core — 三支柱公网穿透与 Gemini Agent 电脑控制工位' } else { 'Gemini PC Core — Multi-ingress tunnel & local Windows MCP console' }) }
        'reg_step'            { return $(if ($isZh) { '注册 Windows 已安装的应用卸载入口 (HKCU)...' } else { 'Registering Windows Uninstall entry (HKCU)...' }) }
        'starting_daemon'     { return $(if ($isZh) { '通过 Explorer 脱离拉起独立后台守护进程 (127.0.0.1:{0})...' } else { 'Launching detached background daemon via Explorer (127.0.0.1:{0})...' }) }
        'health_timeout'      { return $(if ($isZh) { '后台守护进程未能在预期时间内通过 /health 200 就绪门禁（目标端口 {0}）。' } else { 'Background daemon did not pass /health 200 readiness gate in time (port {0}).' }) }
        'daemon_ready'        { return $(if ($isZh) { '后台守护进程已通过 /health 200 真绿灯门禁（127.0.0.1:{0}）！' } else { 'Background daemon passed /health 200 readiness gate (127.0.0.1:{0})!' }) }
        'starting_tray'       { return $(if ($isZh) { '拉起独立系统托盘图标...' } else { 'Launching system tray icon...' }) }
        'install_done'        { return $(if ($isZh) { 'Gemini PC Core v{0} 安装完成！安装目录：{1}' } else { 'Gemini PC Core v{0} installed successfully! Folder: {1}' }) }
        'vbs_no_python'       { return $(if ($isZh) { 'Gemini PC Core 未找到 Python 3.10+。请安装 Python 3.10+ 并加入 PATH，或将便携运行时放置于：' } else { 'Gemini PC Core could not find Python 3.10+. Install Python 3.10+ on PATH or place a portable runtime at:' }) }
        default               { return $Key }
    }
}

function Save-ExplicitUiLang([string]$DataDirPath, [string]$TargetLang) {
    if ($TargetLang -ne 'zh' -and $TargetLang -ne 'en') { return }
    try {
        $stDir = Join-Path $DataDirPath 'state'
        New-Item -ItemType Directory -Path $stDir -Force | Out-Null
        $prefsPath = Join-Path $stDir 'ingress_prefs.json'
        $obj = $null
        if (Test-Path -LiteralPath $prefsPath) {
            try { $obj = Get-Content -LiteralPath $prefsPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $obj = $null }
        }
        if (-not $obj -or -not ($obj -is [pscustomobject])) {
            $obj = [pscustomobject]@{}
        }
        if ($obj.PSObject.Properties.Match('ui').Count -eq 0 -or -not ($obj.ui -is [pscustomobject])) {
            $obj | Add-Member -NotePropertyName 'ui' -NotePropertyValue ([pscustomobject]@{}) -Force
        }
        $obj.ui | Add-Member -NotePropertyName 'lang' -NotePropertyValue $TargetLang -Force
        $json = ($obj | ConvertTo-Json -Depth 12) + "`n"
        $tmp = Join-Path $stDir ('.ingress_prefs_' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.tmp')
        [System.IO.File]::WriteAllText($tmp, $json, $utf8NoBom)
        Move-Item -LiteralPath $tmp -Destination $prefsPath -Force
    } catch {}
}

function Show-GuiError([string]$Title, [string]$Msg) {
    if (-not $Gui) { return }
    try {
        Add-Type -AssemblyName System.Windows.Forms | Out-Null
        [System.Windows.Forms.MessageBox]::Show($Msg, $Title, 'OK', 'Error') | Out-Null
    } catch {}
}

function Fail-Install([string]$Msg, [int]$Code = 1) {
    if ($Gui) { Show-GuiError (T 'fail_title') $Msg }
    else { Write-Host "[$(T 'err_prefix')] $Msg" -ForegroundColor Red }
    exit $Code
}

function Write-Step([string]$Msg) {
    if (-not $Gui) { Write-Host "[Gemini PC Core] $Msg" -ForegroundColor Cyan }
}

function Ensure-Python310Plus([string]$InstallRootPath) {
    $candidates = @()
    # 1. Prefer previously bootstrapped local embeddable runtime inside InstallRoot
    $localEmbed = Join-Path $InstallRootPath 'runtime\python\python.exe'
    if (Test-Path -LiteralPath $localEmbed) { $candidates += $localEmbed }
    # 2. Standard PATH pythons (zero hardcoded developer/AstrBot paths!)
    foreach ($name in @('python', 'python3')) {
        $c = Get-Command $name -ErrorAction SilentlyContinue
        if ($c -and $c.Source -and ($c.Source -notlike '*WindowsApps*')) { $candidates += $c.Source }
    }

    foreach ($exe in ($candidates | Select-Object -Unique)) {
        try {
            $verStr = (& $exe -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}')" 2>$null).Trim()
            if ($LASTEXITCODE -eq 0 -and $verStr -and ([version]$verStr -ge [version]'3.10.0')) {
                return [pscustomobject]@{ Executable = $exe; Version = $verStr; Source = 'existing' }
            }
        } catch {}
    }

    # 3. Zero-preinstall bootstrap (solves Q2/Fork 4): fetch official Python 3.12 Embeddable zip into InstallRoot\runtime\python (zero UAC!)
    Write-Step (T 'py_downloading')
    $pyDir = Join-Path $InstallRootPath 'runtime\python'
    $stageDir = Join-Path $InstallRootPath ('runtime\python_stage_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $pyBackup = Join-Path $InstallRootPath ('runtime\python_backup_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $zipTmp = Join-Path ([System.IO.Path]::GetTempPath()) ('gpc_pyembed_' + [guid]::NewGuid().ToString('N') + '.zip')
    $expectedPySha256 = '8d3f33be9eb810f23c102f08475af2854e50484b8e4e06275e937be61ce3d2fb'
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        New-Item -ItemType Directory -Path (Split-Path -Parent $pyDir) -Force | Out-Null
        $url = 'https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip'
        Invoke-WebRequest -Uri $url -OutFile $zipTmp -UseBasicParsing -TimeoutSec 90
        $actualPySha256 = (Get-FileHash -LiteralPath $zipTmp -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualPySha256 -ne $expectedPySha256) {
            throw "Python 3.12.8 Embeddable SHA-256 mismatch (expected $expectedPySha256, got $actualPySha256)"
        }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($zipTmp, $stageDir)
        # Ensure app folder imports work cleanly alongside embeddable stdlib
        foreach ($pth in (Get-ChildItem -LiteralPath $stageDir -Filter 'python*._pth' -ErrorAction SilentlyContinue)) {
            $txt = Get-Content -LiteralPath $pth.FullName -Raw -Encoding UTF8
            $lines = @($txt -split "`r?`n" | Where-Object { $_ -ne '' })
            if ($lines -notcontains '.') { $lines += '.' }
            if ($lines -notcontains '..\..\app') { $lines += '..\..\app' }
            [System.IO.File]::WriteAllText($pth.FullName, (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
        }
        # Probe staged python.exe BEFORE replacing any existing runtime directory
        $stageExe = Join-Path $stageDir 'python.exe'
        if (-not (Test-Path -LiteralPath $stageExe)) {
            throw "Staged runtime missing python.exe"
        }
        $stageVerStr = (& $stageExe -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}')" 2>$null | Select-Object -First 1)
        if ($stageVerStr) { $stageVerStr = $stageVerStr.Trim() }
        if ($LASTEXITCODE -ne 0 -or -not $stageVerStr -or ([version]$stageVerStr -lt [version]'3.10.0')) {
            throw "Staged Python verification failed (exit=$LASTEXITCODE, ver=$stageVerStr)"
        }
        # Transactional directory swap with rollback on failure
        $hadOld = Test-Path -LiteralPath $pyDir
        if ($hadOld) {
            Move-Item -LiteralPath $pyDir -Destination $pyBackup -Force
        }
        try {
            Move-Item -LiteralPath $stageDir -Destination $pyDir -Force
        } catch {
            if ($hadOld -and (Test-Path -LiteralPath $pyBackup) -and -not (Test-Path -LiteralPath $pyDir)) {
                Move-Item -LiteralPath $pyBackup -Destination $pyDir -Force -ErrorAction SilentlyContinue
            }
            throw
        }
        if (Test-Path -LiteralPath $localEmbed) {
            return [pscustomobject]@{ Executable = $localEmbed; Version = $stageVerStr; Source = 'bootstrapped_embed' }
        }
    } catch {
        Write-Step ("$(T 'py_failed')" + $_.Exception.Message)
    } finally {
        if (Test-Path -LiteralPath $zipTmp) { Remove-Item -LiteralPath $zipTmp -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $pyBackup) { Remove-Item -LiteralPath $pyBackup -Recurse -Force -ErrorAction SilentlyContinue }
    }
    return $null
}

function Test-CloudflaredExecutable([string]$ExePath) {
    try {
        if (-not $ExePath -or -not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { return $false }
        $item = Get-Item -LiteralPath $ExePath -ErrorAction Stop
        if ($item.Length -le 65536) { return $false }
        $null = (& $ExePath --version 2>$null)
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

function Ensure-CloudflaredOptional([string]$InstallRootPath) {
    $cmdCf = Get-Command cloudflared -ErrorAction SilentlyContinue
    if ($cmdCf -and $cmdCf.Source -and (Test-CloudflaredExecutable $cmdCf.Source)) { return $true }
    foreach ($p in @(
        (Join-Path $InstallRootPath 'runtime\bin\cloudflared.exe'),
        'C:\Program Files (x86)\cloudflared\cloudflared.exe',
        'C:\Program Files\cloudflared\cloudflared.exe'
    )) {
        if (Test-CloudflaredExecutable $p) { return $true }
    }
    # Best-effort zero-UAC download into InstallRoot\runtime\bin\cloudflared.exe (non-fatal: Windows ssh.exe still works!)
    Write-Step (T 'cf_downloading')
    $binDir = Join-Path $InstallRootPath 'runtime\bin'
    $dstExe = Join-Path $binDir 'cloudflared.exe'
    $tmpExe = Join-Path $binDir ('cloudflared_' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.tmp.exe')
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        New-Item -ItemType Directory -Path $binDir -Force | Out-Null
        Invoke-WebRequest -Uri 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe' -OutFile $tmpExe -UseBasicParsing -TimeoutSec 60
        if (-not (Test-CloudflaredExecutable $tmpExe)) {
            Write-Step (T 'cf_bad_download')
            return $false
        }
        Move-Item -LiteralPath $tmpExe -Destination $dstExe -Force
        return $true
    } catch {
        return $false
    } finally {
        if (Test-Path -LiteralPath $tmpExe) { Remove-Item -LiteralPath $tmpExe -Force -ErrorAction SilentlyContinue }
    }
}

function Launch-ViaExplorer([string]$File, [string]$Arguments, [string]$WorkDir = '') {
    # Truly out-of-process launch via explorer.exe desktop IShellDispatch2 (SWC_DESKTOP=8, SWFO_NEEDDISPATCH=1).
    # In-proc Shell.Application.ShellExecute() inherits caller Job Objects; FindWindowSW routes CreateProcess
    # directly into explorer.exe (Session 1) so daemon & tray survive IDE/terminal exits permanently!
    try {
        $shell = New-Object -ComObject Shell.Application
        $hwnd = 0
        $desk = $shell.Windows().FindWindowSW(0, 0, 8, [ref]$hwnd, 1)
        if ($desk -and $desk.Document -and $desk.Document.Application) {
            $desk.Document.Application.ShellExecute($File, $Arguments, $WorkDir, 'open', 0)
            return $true
        }
    } catch {}
    Start-Process -FilePath $File -ArgumentList $Arguments -WindowStyle Hidden | Out-Null
    return $true
}

# 1. Locate payload source (either packaged app\ sibling or repo root parent)
$srcAppDir = Join-Path $scriptDir 'app'
if (-not (Test-Path -LiteralPath (Join-Path $srcAppDir 'run_core.py'))) {
    $repoParent = Split-Path -Parent $scriptDir
    if (Test-Path -LiteralPath (Join-Path $repoParent 'run_core.py')) {
        $srcAppDir = $repoParent
    } else {
        Fail-Install ((T 'missing_payload') -f $scriptDir)
    }
}

$InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
$appDir  = Join-Path $InstallRoot 'app'
$dataDir = Join-Path $InstallRoot 'data'
$script:EffLang = Resolve-EffectiveLang $Lang $dataDir

$pyInfo = Ensure-Python310Plus $InstallRoot
if (-not $pyInfo) {
    Fail-Install (T 'no_python')
}
Write-Step ((T 'py_ready') -f $pyInfo.Version, $pyInfo.Source, $pyInfo.Executable)
$null = Ensure-CloudflaredOptional $InstallRoot

# 2. Stop only existing processes owned by THIS $InstallRoot (never touch old EdgeDock/EdgeLite/PC Bridge!)
$existingStop = Join-Path $appDir 'stop_core.ps1'
if (Test-Path -LiteralPath $existingStop) {
    Write-Step (T 'stopping_old')
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File $existingStop -InstallRoot $InstallRoot | Out-Null
    Start-Sleep -Milliseconds 400
}

# 3. Copy clean app payload idempotently (preserving data\)
New-Item -ItemType Directory -Path $appDir -Force | Out-Null
New-Item -ItemType Directory -Path $dataDir -Force | Out-Null

$copyDirs = @('core', 'handshake', 'ingress', 'station', 'ui', 'assets', 'browser_extension')
foreach ($d in $copyDirs) {
    $srcD = Join-Path $srcAppDir $d
    $dstD = Join-Path $appDir $d
    if (Test-Path -LiteralPath $srcD) {
        if (Test-Path -LiteralPath $dstD) { Remove-Item -LiteralPath $dstD -Recurse -Force }
        Copy-Item -LiteralPath $srcD -Destination $dstD -Recurse -Force
        # Strip __pycache__
        Get-ChildItem -LiteralPath $dstD -Recurse -Directory -Filter '__pycache__' -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
    }
}

foreach ($f in @('run_core.py', 'server.py', 'VERSION')) {
    $srcF = Join-Path $srcAppDir $f
    if (Test-Path -LiteralPath $srcF) {
        Copy-Item -LiteralPath $srcF -Destination (Join-Path $appDir $f) -Force
    }
}

$verFile = Join-Path $appDir 'VERSION'
$AppVersion = if (Test-Path -LiteralPath $verFile) { (Get-Content -LiteralPath $verFile -Raw -Encoding UTF8).Trim() } else { '0.1.0' }

# Copy installer helper scripts into installed layout (UTF-8 BOM for PS 5.1 Chinese safety)
foreach ($psName in @('tray_icon.ps1', 'open_panel.ps1', 'stop_core.ps1')) {
    $srcPs = Join-Path $scriptDir $psName
    if (Test-Path -LiteralPath $srcPs) {
        $txt = [System.IO.File]::ReadAllText($srcPs, [System.Text.Encoding]::UTF8)
        [System.IO.File]::WriteAllText((Join-Path $appDir $psName), $txt, $utf8Bom)
    }
}
$srcTrayExe = Join-Path $scriptDir 'GeminiPCCore_Tray.exe'
if (Test-Path -LiteralPath $srcTrayExe) {
    Copy-Item -LiteralPath $srcTrayExe -Destination (Join-Path $appDir 'GeminiPCCore_Tray.exe') -Force
}
$srcUninst = Join-Path $scriptDir 'uninstall.ps1'
if (Test-Path -LiteralPath $srcUninst) {
    $txt = [System.IO.File]::ReadAllText($srcUninst, [System.Text.Encoding]::UTF8)
    [System.IO.File]::WriteAllText((Join-Path $InstallRoot 'uninstall.ps1'), $txt, $utf8Bom)
}
$srcUninstVbs = Join-Path $scriptDir 'Uninstall_GeminiPCCore.vbs'
if (Test-Path -LiteralPath $srcUninstVbs) {
    Copy-Item -LiteralPath $srcUninstVbs -Destination (Join-Path $InstallRoot 'Uninstall_GeminiPCCore.vbs') -Force
}

# Persist chosen python path (zero secrets!)
[System.IO.File]::WriteAllText((Join-Path $dataDir 'python_exe.txt'), $pyInfo.Executable + "`n", $utf8NoBom)

# Persist explicit user-selected UI language into ingress_prefs.json (leave untouched when -Lang auto)
if ($Lang -eq 'zh' -or $Lang -eq 'en') {
    Save-ExplicitUiLang $dataDir $script:EffLang
}

# Write zero-blackbox portable launchers inside appDir (zero hardcoded absolute paths)
$openVbsBody = @"
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
appDir = fso.GetParentFolderName(WScript.ScriptFullName)
installRoot = fso.GetParentFolderName(appDir)
cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -File """ & appDir & "\open_panel.ps1"" -InstallRoot """ & installRoot & """ -Port $Port"
sh.Run cmd, 0, False
"@
[System.IO.File]::WriteAllText((Join-Path $appDir 'open_panel.vbs'), $openVbsBody, $utf8NoBom)

$startDaemonVbsBody = @"
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
appDir = fso.GetParentFolderName(WScript.ScriptFullName)
installRoot = fso.GetParentFolderName(appDir)
dataDir = installRoot & "\data"

Function IsValidPython(p)
    IsValidPython = False
    If Len(p) = 0 Then Exit Function
    If InStr(1, p, "WindowsApps", 1) > 0 Then Exit Function
    If fso.FileExists(p) Then IsValidPython = True
End Function

Function ResolvePythonExe()
    Dim bundled, cfgPath, ts, line, envPath, parts, i, d, cand
    bundled = installRoot & "\runtime\python\python.exe"
    If IsValidPython(bundled) Then
        ResolvePythonExe = bundled
        Exit Function
    End If

    cfgPath = dataDir & "\python_exe.txt"
    If fso.FileExists(cfgPath) Then
        On Error Resume Next
        Set ts = fso.OpenTextFile(cfgPath, 1, False)
        If Err.Number = 0 And Not ts.AtEndOfStream Then
            line = Trim(Replace(Replace(Replace(ts.ReadLine, vbCr, ""), vbLf, ""), Chr(9), ""))
            If Left(line, 3) = Chr(239) & Chr(187) & Chr(191) Then line = Mid(line, 4)
            ts.Close
            If IsValidPython(line) Then
                ResolvePythonExe = line
                Exit Function
            End If
        ElseIf Not ts Is Nothing Then
            ts.Close
        End If
        On Error GoTo 0
    End If

    envPath = sh.ExpandEnvironmentStrings("%PATH%")
    parts = Split(envPath, ";")
    For i = LBound(parts) To UBound(parts)
        d = Trim(Replace(parts(i), """", ""))
        If Right(d, 1) = "\" Then d = Left(d, Len(d) - 1)
        If Len(d) > 0 And InStr(1, d, "WindowsApps", 1) = 0 Then
            cand = d & "\python.exe"
            If IsValidPython(cand) Then
                ResolvePythonExe = cand
                Exit Function
            End If
            cand = d & "\python3.exe"
            If IsValidPython(cand) Then
                ResolvePythonExe = cand
                Exit Function
            End If
        End If
    Next
    ResolvePythonExe = ""
End Function

pyExe = ResolvePythonExe()
If Len(pyExe) = 0 Then
    MsgBox "$((T 'vbs_no_python').Replace('"', '""'))" & vbCrLf & installRoot & "\runtime\python\python.exe", 16, "Gemini PC Core"
    WScript.Quit 1
End If

sh.CurrentDirectory = appDir
cmd = """" & pyExe & """ """ & appDir & "\run_core.py"" --port $Port --data-dir """ & dataDir & """ --upstream ""$Upstream"" --start-line ""$StartLine"""
sh.Run cmd, 0, False
"@
[System.IO.File]::WriteAllText((Join-Path $appDir 'start_daemon.vbs'), $startDaemonVbsBody, $utf8NoBom)

$startTrayVbsBody = @"
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
appDir = fso.GetParentFolderName(WScript.ScriptFullName)
installRoot = fso.GetParentFolderName(appDir)
trayExe = appDir & "\GeminiPCCore_Tray.exe"
If fso.FileExists(trayExe) Then
    cmd = """" & trayExe & """ -InstallRoot """ & installRoot & """ -Port $Port"
Else
    cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -File """ & appDir & "\tray_icon.ps1"" -InstallRoot """ & installRoot & """ -Port $Port"
End If
sh.Run cmd, 0, False
"@
[System.IO.File]::WriteAllText((Join-Path $appDir 'start_tray.vbs'), $startTrayVbsBody, $utf8NoBom)

# 4. Create HiDPI Desktop Shortcut (.lnk) on real Desktop
$iconPath = Join-Path $appDir 'assets\gemini_pc_core.ico'
$desktopDir = [Environment]::GetFolderPath('Desktop')
if (-not $SkipDesktopShortcut -and $desktopDir -and (Test-Path -LiteralPath $desktopDir)) {
    Write-Step ((T 'shortcut_step') -f $desktopDir)
    $wsh = New-Object -ComObject WScript.Shell
    $lnk = $wsh.CreateShortcut((Join-Path $desktopDir 'Gemini PC Core.lnk'))
    $lnk.TargetPath = 'wscript.exe'
    $lnk.Arguments  = "`"$appDir\open_panel.vbs`""
    $lnk.WorkingDirectory = $appDir
    $lnk.Description = (T 'shortcut_desc')
    if (Test-Path -LiteralPath $iconPath) { $lnk.IconLocation = "$iconPath,0" }
    $lnk.Save()
}

# 5. Register HKCU Uninstall entry (zero UAC!)
if (-not $SkipRegistry) {
    Write-Step (T 'reg_step')
    New-Item -Path $UninstallKeyPath -Force | Out-Null
    Set-ItemProperty -Path $UninstallKeyPath -Name 'DisplayName'     -Value 'Gemini PC Core'
    Set-ItemProperty -Path $UninstallKeyPath -Name 'DisplayVersion'  -Value $AppVersion
    Set-ItemProperty -Path $UninstallKeyPath -Name 'Publisher'       -Value 'Gemini PC Core (Local)'
    Set-ItemProperty -Path $UninstallKeyPath -Name 'InstallLocation' -Value $InstallRoot
    Set-ItemProperty -Path $UninstallKeyPath -Name 'UninstallString' -Value "wscript.exe `"$InstallRoot\Uninstall_GeminiPCCore.vbs`""
    Set-ItemProperty -Path $UninstallKeyPath -Name 'QuietUninstallString' -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$InstallRoot\uninstall.ps1`" -KeepData"
    Set-ItemProperty -Path $UninstallKeyPath -Name 'NoModify' -Type DWord -Value 1
    Set-ItemProperty -Path $UninstallKeyPath -Name 'NoRepair' -Type DWord -Value 1
    if (Test-Path -LiteralPath $iconPath) {
        Set-ItemProperty -Path $UninstallKeyPath -Name 'DisplayIcon' -Value $iconPath
    }
}

# 6. Start truly detached background daemon + verify real /health 200 readiness gate!
if (-not $NoStart) {
    Write-Step ((T 'starting_daemon') -f $Port)
    $null = Launch-ViaExplorer 'wscript.exe' "`"$appDir\start_daemon.vbs`""

    $healthy = $false
    $activePort = $Port
    $rtJsonPath = Join-Path $dataDir 'runtime.json'
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 300
        try {
            if (Test-Path -LiteralPath $rtJsonPath) {
                $rtObj = Get-Content -LiteralPath $rtJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($rtObj -and $rtObj.control_port) { $activePort = [int]$rtObj.control_port }
            }
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:$activePort/health" -TimeoutSec 2 -ErrorAction Stop
            if ($h -and $h.ok -and $h.role -eq 'control_plane') {
                $healthy = $true
                break
            }
        } catch {}
    }
    if (-not $healthy) {
        Fail-Install ((T 'health_timeout') -f $activePort)
    }
    Write-Step ((T 'daemon_ready') -f $activePort)

    if (-not $NoTray) {
        Write-Step (T 'starting_tray')
        $null = Launch-ViaExplorer 'wscript.exe' "`"$appDir\start_tray.vbs`""
    }

    if (-not $SkipBrowser) {
        $null = Launch-ViaExplorer 'wscript.exe' "`"$appDir\open_panel.vbs`""
    }
}

Write-Step ((T 'install_done') -f $AppVersion, $InstallRoot)
exit 0
