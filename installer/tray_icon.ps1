<#
.SYNOPSIS
    Gemini PC Core 零依赖系统托盘常驻进程（绿/黄/红状态灯 + 右键打开面板/退出托盘不杀后台/停机）。
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "$env:LOCALAPPDATA\GeminiPCCore",
    [int]$Port = 18095
)

$ErrorActionPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Windows.Forms | Out-Null
Add-Type -AssemblyName System.Drawing | Out-Null
try {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class GpcNativeIcon {
    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool DestroyIcon(IntPtr hIcon);
}
"@ -ErrorAction SilentlyContinue
} catch {}

$InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
$appDir      = Join-Path $InstallRoot 'app'
$dataDir     = Join-Path $InstallRoot 'data'
$pidFile     = Join-Path $dataDir 'tray.pid'
$openVbs     = Join-Path $appDir 'open_panel.vbs'
$stopPs1     = Join-Path $appDir 'stop_core.ps1'
$uninstVbs   = Join-Path $InstallRoot 'Uninstall_GeminiPCCore.vbs'

New-Item -ItemType Directory -Path $dataDir -Force | Out-Null

# 清理同安装目录的旧托盘进程（绝不碰其他软件）
try {
    if (Test-Path -LiteralPath $pidFile) {
        $oldPid = [int]((Get-Content -LiteralPath $pidFile -Raw -Encoding UTF8).Trim())
        if ($oldPid -and $oldPid -ne $PID) {
            $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $oldPid" -ErrorAction SilentlyContinue
            $rootEsc = [System.Management.Automation.WildcardPattern]::Escape($InstallRoot)
            if ($cim -and $cim.CommandLine -like '*tray_icon.ps1*' -and $cim.CommandLine -like "*$rootEsc*") {
                Stop-Process -Id $oldPid -Force -ErrorAction SilentlyContinue
            }
        }
    }
} catch {}

[System.IO.File]::WriteAllText($pidFile, "$PID`n", (New-Object System.Text.UTF8Encoding($false)))

$basePng = Join-Path $appDir 'assets\gemini_pc_core.png'
$cachedBase = $null
if (Test-Path -LiteralPath $basePng) {
    try {
        $tmpImg = [System.Drawing.Image]::FromFile($basePng)
        $cachedBase = New-Object System.Drawing.Bitmap $tmpImg
        $tmpImg.Dispose()
    } catch { $cachedBase = $null }
}

function New-DotIcon([System.Drawing.Color]$DotColor) {
    $sz = 32
    $bmp = New-Object System.Drawing.Bitmap $sz, $sz
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.Clear([System.Drawing.Color]::Transparent)
    if ($cachedBase) {
        $g.DrawImage($cachedBase, 0, 0, $sz, $sz)
    } else {
        $bg = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 217, 107, 39))
        $g.FillEllipse($bg, 2, 2, 28, 28)
        $bg.Dispose()
    }
    $dot = 11
    $dx = $sz - $dot - 1
    $dy = $sz - $dot - 1
    $halo = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 251, 246, 236))
    $g.FillEllipse($halo, ($dx - 2), ($dy - 2), ($dot + 4), ($dot + 4))
    $b = New-Object System.Drawing.SolidBrush $DotColor
    $g.FillEllipse($b, $dx, $dy, $dot, $dot)
    $halo.Dispose(); $b.Dispose(); $g.Dispose()
    $h = $bmp.GetHicon()
    $ic = [System.Drawing.Icon]::FromHandle($h)
    return [pscustomobject]@{ Icon = $ic; HIcon = $h; Bitmap = $bmp }
}

$icGreen = New-DotIcon ([System.Drawing.Color]::FromArgb(255, 47, 111, 78))
$icAmber = New-DotIcon ([System.Drawing.Color]::FromArgb(255, 217, 107, 39))
$icRed   = New-DotIcon ([System.Drawing.Color]::FromArgb(255, 179, 49, 44))
if ($cachedBase) { try { $cachedBase.Dispose() } catch {} }

$tray = New-Object System.Windows.Forms.NotifyIcon
$tray.Icon = $icAmber.Icon
$tray.Text = 'Gemini PC Core — 启动中'
$tray.Visible = $true
$script:lastTrayState = 'init'

function Resolve-ActivePort {
    $rtPath = Join-Path $dataDir 'runtime.json'
    try {
        if (Test-Path -LiteralPath $rtPath) {
            $rt = Get-Content -LiteralPath $rtPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($rt -and $rt.control_port) { return [int]$rt.control_port }
        }
    } catch {}
    return $Port
}

function Update-Tray {
    $newState = 'red'
    try {
        $activePort = Resolve-ActivePort
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:$activePort/health" -TimeoutSec 2 -ErrorAction Stop
        if ($h -and $h.ok -and $h.role -eq 'control_plane') {
            if ($h.stages -and $h.stages.ingress -eq 'OK' -and $h.stages.station -eq 'OK') {
                $newState = 'green'
            } else {
                $newState = 'amber'
            }
        }
    } catch {}
    if ($newState -eq $script:lastTrayState) { return }
    $script:lastTrayState = $newState
    if ($newState -eq 'green') {
        $tray.Icon = $icGreen.Icon
        $tray.Text = 'Gemini PC Core — 公网真绿灯就绪'
    } elseif ($newState -eq 'amber') {
        $tray.Icon = $icAmber.Icon
        $tray.Text = 'Gemini PC Core — 本机待命（未开放公网）'
    } else {
        $tray.Icon = $icRed.Icon
        $tray.Text = 'Gemini PC Core — 后台未响应'
    }
}

$menu = New-Object System.Windows.Forms.ContextMenuStrip

$miOpen = $menu.Items.Add('打开控制台面板')
$miOpen.add_Click({
    if (Test-Path -LiteralPath $openVbs) {
        Start-Process -FilePath 'wscript.exe' -ArgumentList @("`"$openVbs`"") -WindowStyle Hidden
    } else {
        Start-Process "http://127.0.0.1:$(Resolve-ActivePort)/"
    }
})

$miFolder = $menu.Items.Add('打开安装目录')
$miFolder.add_Click({ Start-Process 'explorer.exe' -ArgumentList "`"$InstallRoot`"" })

$menu.Items.Add('-') | Out-Null

$miHideTray = $menu.Items.Add('仅关闭托盘图标（后台继续运行）')
$miHideTray.add_Click({
    $tray.Visible = $false
    [System.Windows.Forms.Application]::Exit()
})

$miStopAll = $menu.Items.Add('停止后台服务并退出')
$miStopAll.add_Click({
    if (Test-Path -LiteralPath $stopPs1) {
        Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',$stopPs1,'-InstallRoot',$InstallRoot) -WindowStyle Hidden -Wait
    }
    $tray.Visible = $false
    [System.Windows.Forms.Application]::Exit()
})

$miUninst = $menu.Items.Add('卸载 Gemini PC Core...')
$miUninst.add_Click({
    if (Test-Path -LiteralPath $uninstVbs) {
        Start-Process -FilePath 'wscript.exe' -ArgumentList @("`"$uninstVbs`"") -WindowStyle Hidden
    }
})

$tray.ContextMenuStrip = $menu
$tray.add_DoubleClick({
    if (Test-Path -LiteralPath $openVbs) {
        Start-Process -FilePath 'wscript.exe' -ArgumentList @("`"$openVbs`"") -WindowStyle Hidden
    }
})

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 10000
$timer.add_Tick({ Update-Tray })
$timer.Start()
Update-Tray

try {
    [System.Windows.Forms.Application]::Run()
} finally {
    $timer.Stop(); $timer.Dispose()
    $tray.Visible = $false; $tray.Dispose()
    foreach ($icObj in @($icGreen, $icAmber, $icRed)) {
        try { if ($icObj.Icon) { $icObj.Icon.Dispose() } } catch {}
        try { if ($icObj.HIcon) { [GpcNativeIcon]::DestroyIcon($icObj.HIcon) | Out-Null } } catch {}
        try { if ($icObj.Bitmap) { $icObj.Bitmap.Dispose() } } catch {}
    }
    try { if (Test-Path -LiteralPath $pidFile) { Remove-Item -LiteralPath $pidFile -Force } } catch {}
}
