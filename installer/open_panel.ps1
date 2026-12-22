<#
.SYNOPSIS
    打开 Gemini PC Core 独立应用窗口（Chrome --app= → Edge --app= → 默认浏览器）。
    若后台未运行，先无黑框拉起独立后台并实测 /health 200 后再打开窗口。
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "$env:LOCALAPPDATA\GeminiPCCore",
    [int]$Port = 18095
)

$ErrorActionPreference = 'SilentlyContinue'
$InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
$appDir  = Join-Path $InstallRoot 'app'
$dataDir = Join-Path $InstallRoot 'data'
$rtJson  = Join-Path $dataDir 'runtime.json'

function Resolve-ActivePort {
    try {
        if (Test-Path -LiteralPath $rtJson) {
            $obj = Get-Content -LiteralPath $rtJson -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($obj -and $obj.control_port) { return [int]$obj.control_port }
        }
    } catch {}
    return $Port
}

function Test-Healthy {
    try {
        $p = Resolve-ActivePort
        $r = Invoke-RestMethod -Uri "http://127.0.0.1:$p/health" -TimeoutSec 2 -ErrorAction Stop
        return ($r -and $r.ok -and $r.role -eq 'control_plane')
    } catch { return $false }
}

function Launch-ViaExplorer([string]$File, [string]$Arguments, [string]$WorkDir = '') {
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

function Resolve-PythonExe {
    $bundledPy = Join-Path $InstallRoot 'runtime\python\python.exe'
    if (Test-Path -LiteralPath $bundledPy) { return $bundledPy }

    $pyCfg = Join-Path $dataDir 'python_exe.txt'
    if (Test-Path -LiteralPath $pyCfg) {
        $cand = (Get-Content -LiteralPath $pyCfg -Raw -Encoding UTF8).Trim()
        if ($cand -and ($cand -notlike '*WindowsApps*') -and (Test-Path -LiteralPath $cand)) {
            return $cand
        }
    }

    foreach ($cmdName in @('python', 'python3')) {
        $cmds = Get-Command $cmdName -All -ErrorAction SilentlyContinue
        foreach ($c in $cmds) {
            if ($c -and $c.Source -and ($c.Source -notlike '*WindowsApps*') -and (Test-Path -LiteralPath $c.Source)) {
                return $c.Source
            }
        }
    }
    return $null
}

if (-not (Test-Healthy)) {
    $startVbs = Join-Path $appDir 'start_daemon.vbs'
    $trayVbs  = Join-Path $appDir 'start_tray.vbs'
    if (Test-Path -LiteralPath $startVbs) {
        $null = Launch-ViaExplorer 'wscript.exe' "`"$startVbs`"" $appDir
    } else {
        $pyExe = Resolve-PythonExe
        if ($pyExe) {
            $runPy = Join-Path $appDir 'run_core.py'
            Start-Process -FilePath $pyExe -ArgumentList @($runPy, '--port', "$Port", '--data-dir', $dataDir, '--start-line', 'none') -WorkingDirectory $appDir -WindowStyle Hidden | Out-Null
        }
    }
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 300
        if (Test-Healthy) { break }
    }
    if ((Test-Healthy) -and (Test-Path -LiteralPath $trayVbs)) {
        $trayPidFile = Join-Path $dataDir 'tray.pid'
        $trayAlive = $false
        if (Test-Path -LiteralPath $trayPidFile) {
            $tpid = (Get-Content -LiteralPath $trayPidFile -Raw -Encoding UTF8).Trim()
            if ($tpid -match '^\d+$' -and (Get-Process -Id ([int]$tpid) -ErrorAction SilentlyContinue)) { $trayAlive = $true }
        }
        if (-not $trayAlive) {
            $null = Launch-ViaExplorer 'wscript.exe' "`"$trayVbs`"" $appDir
        }
    }
}

$activePort = Resolve-ActivePort
$url = "http://127.0.0.1:$activePort/"
try {
    $tokFile = Join-Path $dataDir 'state\cli_session.token'
    if (Test-Path -LiteralPath $tokFile) {
        $rawTok = (Get-Content -LiteralPath $tokFile -Raw -Encoding UTF8).Trim()
        $tok = $rawTok
        try {
            $parsedTok = $rawTok | ConvertFrom-Json
            if ($parsedTok -and $parsedTok.token) {
                $tok = [string]$parsedTok.token
            } elseif ($parsedTok -and $parsedTok.session_token) {
                $tok = [string]$parsedTok.session_token
            }
        } catch {}
        if ($tok) {
            $resp = Invoke-RestMethod -Uri "http://127.0.0.1:$activePort/api/panel/bootstrap-ticket" -Method Post -Headers @{ 'X-Core-Token' = $tok } -Body '{}' -ContentType 'application/json' -TimeoutSec 2 -ErrorAction Stop
            if ($resp -and $resp.ok -and $resp.ticket) {
                $url = "http://127.0.0.1:$activePort/#ticket=$($resp.ticket)"
            }
        }
    }
} catch {}

$browsers = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    "$env:LOCALAPPDATA\Microsoft\Edge\Application\msedge.exe"
)

foreach ($b in $browsers) {
    if ($b -and (Test-Path -LiteralPath $b)) {
        Start-Process -FilePath $b -ArgumentList @("--app=$url", "--window-size=1080,760") | Out-Null
        exit 0
    }
}

Start-Process $url | Out-Null
exit 0
