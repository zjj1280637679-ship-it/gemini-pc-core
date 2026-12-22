<#
.SYNOPSIS
    仅停止归属于指定 $InstallRoot 的 Gemini PC Core 后台进程与托盘进程（绝不误伤旧版或其他程序）。
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "$env:LOCALAPPDATA\GeminiPCCore",
    [switch]$KeepTray
)

$ErrorActionPreference = 'SilentlyContinue'
$rootNorm = [System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
$dataDir  = Join-Path $rootNorm 'data'

function Invoke-GracefulDisconnect {
    try {
        $rtPath = Join-Path $dataDir 'runtime.json'
        $tokPath = Join-Path $dataDir 'state\cli_session.token'
        if (-not (Test-Path -LiteralPath $rtPath) -or -not (Test-Path -LiteralPath $tokPath)) { return }
        $rtObj = Get-Content -LiteralPath $rtPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $activePort = 0
        if ($rtObj -and $rtObj.control_port) { $activePort = [int]$rtObj.control_port }
        if ($activePort -le 0 -or $activePort -gt 65535) { return }

        $rawTok = (Get-Content -LiteralPath $tokPath -Raw -Encoding UTF8).Trim()
        if (-not $rawTok) { return }
        $cliTok = $rawTok
        if ($rawTok.StartsWith('{')) {
            $tokObj = $rawTok | ConvertFrom-Json
            $cliTok = if ($tokObj -and $tokObj.token) { ([string]$tokObj.token).Trim() } else { '' }
        }
        if (-not $cliTok) { return }

        $req = [System.Net.HttpWebRequest]::Create("http://127.0.0.1:$activePort/api/ingress/disconnect-all")
        $req.Method = 'POST'
        $req.Timeout = 2000
        $req.ReadWriteTimeout = 2000
        $req.Proxy = $null
        $req.Host = "127.0.0.1:$activePort"
        $req.ContentType = 'application/json'
        $req.Headers['X-Core-Token'] = $cliTok
        $bytes = [System.Text.Encoding]::UTF8.GetBytes('{}')
        $req.ContentLength = $bytes.Length
        $stream = $req.GetRequestStream()
        try {
            $stream.Write($bytes, 0, $bytes.Length)
        } finally {
            $stream.Close()
        }
        $resp = $req.GetResponse()
        if ($resp) { $resp.Close() }
    } catch {}
}

function Stop-ByCommandMatch([string]$ProcFilter, [string]$Needle) {
    $escapedRoot = [System.Management.Automation.WildcardPattern]::Escape($rootNorm)
    $escapedNeedle = [System.Management.Automation.WildcardPattern]::Escape($Needle)
    $procs = Get-CimInstance Win32_Process -Filter $ProcFilter -ErrorAction SilentlyContinue
    foreach ($p in $procs) {
        if ($p.ProcessId -eq $PID) { continue }
        if ($p.CommandLine -and $p.CommandLine -like "*$escapedNeedle*" -and $p.CommandLine -like "*$escapedRoot*") {
            # Terminate the entire process tree atomically (daemon + tunnels + grandchildren)
            & taskkill.exe /F /T /PID $p.ProcessId 2>$null | Out-Null
            if (Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue) {
                Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

# Gracefully disconnect public ingress first so daemon marks _stopping and tears down tunnels cleanly
Invoke-GracefulDisconnect

if (-not $KeepTray) {
    Stop-ByCommandMatch "Name LIKE 'GeminiPCCore_Tray%'" "GeminiPCCore_Tray"
    Stop-ByCommandMatch "Name LIKE 'powershell%'" "tray_icon.ps1"
    Remove-Item -LiteralPath (Join-Path $dataDir 'tray.pid') -Force -ErrorAction SilentlyContinue
}

Stop-ByCommandMatch "Name LIKE 'python%'" "run_core.py"
Remove-Item -LiteralPath (Join-Path $dataDir 'runtime.json') -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $dataDir 'core.lock') -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $dataDir 'state\cli_session.token') -Force -ErrorAction SilentlyContinue
exit 0
