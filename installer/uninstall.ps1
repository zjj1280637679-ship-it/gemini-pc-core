<#
.SYNOPSIS
    Gemini PC Core 零黑框干净卸载脚本（支持双语 -Lang auto|zh|en、-KeepData 默认保留数据 / -PurgeData 彻底清除 / -Gui 可实时切换语言弹窗）。
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "$env:LOCALAPPDATA\GeminiPCCore",
    [switch]$Gui,
    [switch]$KeepData,
    [switch]$PurgeData,
    [switch]$SkipRegistry,
    [switch]$SkipDesktopShortcut,
    [ValidateSet('auto', 'zh', 'en')][string]$Lang = 'auto'
)

$ErrorActionPreference = 'SilentlyContinue'
$InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
$appDir  = Join-Path $InstallRoot 'app'
$dataDir = Join-Path $InstallRoot 'data'
$UninstallKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\GeminiPCCore'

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

$script:EffLang = Resolve-EffectiveLang $Lang $dataDir

function Show-BilingualUninstallDialog {
    Add-Type -AssemblyName System.Windows.Forms | Out-Null
    Add-Type -AssemblyName System.Drawing | Out-Null
    try { [System.Windows.Forms.Application]::EnableVisualStyles() } catch {}

    $paperBg  = [System.Drawing.Color]::FromArgb(255, 251, 246, 236)
    $inkFg    = [System.Drawing.Color]::FromArgb(255, 31, 35, 40)
    $mutedFg  = [System.Drawing.Color]::FromArgb(255, 92, 100, 110)
    $accentBg = [System.Drawing.Color]::FromArgb(255, 217, 107, 39)
    $dangerBg = [System.Drawing.Color]::FromArgb(255, 179, 49, 44)
    $softBg   = [System.Drawing.Color]::FromArgb(255, 239, 231, 216)
    $borderC  = [System.Drawing.Color]::FromArgb(255, 219, 206, 184)

    $form = New-Object System.Windows.Forms.Form
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::None
    $form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
    $form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.Size = New-Object System.Drawing.Size(486, 232)
    $form.BackColor = $paperBg
    $form.ForeColor = $inkFg

    $icoPath = Join-Path $appDir 'assets\gemini_pc_core.ico'
    if (Test-Path -LiteralPath $icoPath) {
        try { $form.Icon = New-Object System.Drawing.Icon($icoPath) } catch {}
    }

    $lblTitle = New-Object System.Windows.Forms.Label
    $lblTitle.Location = New-Object System.Drawing.Point(22, 18)
    $lblTitle.Size = New-Object System.Drawing.Size(348, 28)

    $btnLang = New-Object System.Windows.Forms.Button
    $btnLang.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $btnLang.FlatAppearance.BorderColor = $borderC
    $btnLang.FlatAppearance.BorderSize = 1
    $btnLang.BackColor = $softBg
    $btnLang.ForeColor = $inkFg
    $btnLang.Location = New-Object System.Drawing.Point(382, 16)
    $btnLang.Size = New-Object System.Drawing.Size(74, 28)
    $btnLang.Cursor = [System.Windows.Forms.Cursors]::Hand
    $btnLang.TabStop = $false

    $lblBody = New-Object System.Windows.Forms.Label
    $lblBody.Location = New-Object System.Drawing.Point(22, 54)
    $lblBody.Size = New-Object System.Drawing.Size(434, 72)
    $lblBody.ForeColor = $mutedFg

    $btnKeep = New-Object System.Windows.Forms.Button
    $btnKeep.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $btnKeep.FlatAppearance.BorderSize = 0
    $btnKeep.BackColor = $accentBg
    $btnKeep.ForeColor = [System.Drawing.Color]::White
    $btnKeep.Location = New-Object System.Drawing.Point(22, 140)
    $btnKeep.Size = New-Object System.Drawing.Size(160, 38)
    $btnKeep.Cursor = [System.Windows.Forms.Cursors]::Hand

    $btnPurge = New-Object System.Windows.Forms.Button
    $btnPurge.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $btnPurge.FlatAppearance.BorderSize = 0
    $btnPurge.BackColor = $dangerBg
    $btnPurge.ForeColor = [System.Drawing.Color]::White
    $btnPurge.Location = New-Object System.Drawing.Point(194, 140)
    $btnPurge.Size = New-Object System.Drawing.Size(172, 38)
    $btnPurge.Cursor = [System.Windows.Forms.Cursors]::Hand

    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $btnCancel.FlatAppearance.BorderColor = $borderC
    $btnCancel.FlatAppearance.BorderSize = 1
    $btnCancel.BackColor = $softBg
    $btnCancel.ForeColor = $inkFg
    $btnCancel.Location = New-Object System.Drawing.Point(378, 140)
    $btnCancel.Size = New-Object System.Drawing.Size(78, 38)
    $btnCancel.Cursor = [System.Windows.Forms.Cursors]::Hand

    $script:dialogChoice = 'cancel'

    $applyLang = {
        $isZh = ($script:EffLang -eq 'zh')
        $ff = if ($isZh) { 'Microsoft YaHei UI' } else { 'Segoe UI' }
        $lblTitle.Font = New-Object System.Drawing.Font($ff, 12.0, [System.Drawing.FontStyle]::Bold)
        $lblBody.Font  = New-Object System.Drawing.Font($ff, 9.0, [System.Drawing.FontStyle]::Regular)
        $btnFontBold   = New-Object System.Drawing.Font($ff, 8.75, [System.Drawing.FontStyle]::Bold)
        $btnFontNorm   = New-Object System.Drawing.Font($ff, 8.75, [System.Drawing.FontStyle]::Regular)
        $btnKeep.Font   = $btnFontBold
        $btnPurge.Font  = $btnFontBold
        $btnCancel.Font = $btnFontNorm
        $btnLang.Font   = $btnFontNorm
        if ($isZh) {
            $form.Text      = '卸载 Gemini PC Core'
            $lblTitle.Text  = '确定要卸载 Gemini PC Core 吗？'
            $lblBody.Text   = "安装目录：$InstallRoot`r`n`r`n请选择保留运行数据（便于下次升级/重装），或彻底清除全部本地数据与日志。"
            $btnKeep.Text   = '卸载并保留数据'
            $btnPurge.Text  = '彻底清除全部数据'
            $btnCancel.Text = '取消'
            $btnLang.Text   = 'EN'
        } else {
            $form.Text      = 'Uninstall Gemini PC Core'
            $lblTitle.Text  = 'Uninstall Gemini PC Core?'
            $lblBody.Text   = "Install folder: $InstallRoot`r`n`r`nChoose whether to keep runtime data for future reinstalls, or purge all local data and logs."
            $btnKeep.Text   = 'Uninstall (Keep Data)'
            $btnPurge.Text  = 'Uninstall && Purge Data'
            $btnCancel.Text = 'Cancel'
            $btnLang.Text   = '中文'
        }
    }

    & $applyLang

    $btnLang.add_Click({
        $script:EffLang = if ($script:EffLang -eq 'zh') { 'en' } else { 'zh' }
        & $applyLang
    })
    $btnKeep.add_Click({
        $script:dialogChoice = 'keep'
        $form.Close()
    })
    $btnPurge.add_Click({
        $script:dialogChoice = 'purge'
        $form.Close()
    })
    $btnCancel.add_Click({
        $script:dialogChoice = 'cancel'
        $form.Close()
    })

    $form.Controls.Add($lblTitle)
    $form.Controls.Add($btnLang)
    $form.Controls.Add($lblBody)
    $form.Controls.Add($btnKeep)
    $form.Controls.Add($btnPurge)
    $form.Controls.Add($btnCancel)
    $form.AcceptButton = $btnKeep
    $form.CancelButton = $btnCancel

    [void]$form.ShowDialog()
    $form.Dispose()
    return $script:dialogChoice
}

if ($Gui -and (-not $KeepData) -and (-not $PurgeData)) {
    $choice = Show-BilingualUninstallDialog
    if ($choice -eq 'cancel') { exit 0 }
    if ($choice -eq 'purge') { $PurgeData = $true }
    else { $KeepData = $true }
}

# 1. Stop only owned daemon & tray
$stopPs1 = Join-Path $appDir 'stop_core.ps1'
if (Test-Path -LiteralPath $stopPs1) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File $stopPs1 -InstallRoot $InstallRoot | Out-Null
    Start-Sleep -Milliseconds 400
}

# 2. Remove Desktop shortcut
if (-not $SkipDesktopShortcut) {
    $desktopDir = [Environment]::GetFolderPath('Desktop')
    if ($desktopDir) {
        $lnk = Join-Path $desktopDir 'Gemini PC Core.lnk'
        if (Test-Path -LiteralPath $lnk) { Remove-Item -LiteralPath $lnk -Force }
    }
}

# 3. Remove HKCU Uninstall entry
if (-not $SkipRegistry -and (Test-Path -LiteralPath $UninstallKeyPath)) {
    Remove-Item -LiteralPath $UninstallKeyPath -Recurse -Force
}

# 4. Remove app files (and optionally data)
if (Test-Path -LiteralPath $appDir) { Remove-Item -LiteralPath $appDir -Recurse -Force }
if ($PurgeData) {
    if (Test-Path -LiteralPath $InstallRoot) { Remove-Item -LiteralPath $InstallRoot -Recurse -Force }
}

if ($Gui) {
    Add-Type -AssemblyName System.Windows.Forms | Out-Null
    if ($script:EffLang -eq 'zh') {
        [System.Windows.Forms.MessageBox]::Show('Gemini PC Core 已卸载完成。', '卸载完成', 'OK', 'Information') | Out-Null
    } else {
        [System.Windows.Forms.MessageBox]::Show('Gemini PC Core has been uninstalled.', 'Uninstall Complete', 'OK', 'Information') | Out-Null
    }
} else {
    if ($script:EffLang -eq 'zh') {
        Write-Host "[OK] Gemini PC Core 已卸载 ($InstallRoot)。" -ForegroundColor Green
    } else {
        Write-Host "[OK] Gemini PC Core uninstalled ($InstallRoot)." -ForegroundColor Green
    }
}
exit 0
