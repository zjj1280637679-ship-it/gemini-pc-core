# L1 任务卡：补齐实体桌面载体（安装包 + 高清桌面图标 + 系统托盘 + 脱离 IDE 独立后台）

> **卡片 ID**：`CHG-20261220-core-v02-carrier` · **状态**：`Verified` · **日期**：`2026-12-20`  
> **对应本体契约**：`Spec 01 / 02 / 03` · **承载练手实现**：`gemini-pc-core` · **关联 ADR**：`ADR-003`

## 1. Goal / Non-Goals（预期效果 `2`）

- **Goal**：把 `gemini-pc-core` 从“源码目录 + IDE 子进程”升级为**真正可安装、桌面可见、脱离反重力常驻的 Windows 原型软件**，100% 兑现 `Spec 01` 实体交付六项硬指标（`C1–C6`）：
  1. 生成 7 帧 HiDPI 矢量/位图图标（`assets/gemini_pc_core.{svg,ico,png}`，米黄纸质+橘色徽章风格）并挂载 `/favicon.svg` + `/manifest.json`；
  2. `run_core.py` 补齐跨进程单实例锁 `data\core.lock` 与 `data\runtime.json`（含活 PID、`control_port`、`health_url`）；
  3. 构建零黑框安装/卸载/面板打开/独立托盘脚本套件（`installer/`），并通过 `build_installer.ps1` 编译产出零密钥单文件 `dist\GeminiPCCore_Setup.exe`、`dist\GeminiPCCore_Installer.zip`、`dist\Install_GeminiPCCore.ps1` 与 `dist_manifest.json`；
  4. **实机执行安装**：落盘 `%LOCALAPPDATA%\GeminiPCCore\`，在真实桌面（`%USERPROFILE%\Desktop`，经 `[Environment]::GetFolderPath('Desktop')` 定位）生成高清图标快捷方式 `Gemini PC Core.lnk`（+ 安装包副本可选），注册 `HKCU\...\Uninstall\GeminiPCCore`，独立拉起脱离反重力的常驻后台 + 系统托盘，并复验公网 HTTPS 真绿灯！
- **Non-Goals**：不改动现有 `EdgeDock`（`:18080/:18081`）、`EdgeLite v4`（`:18090`）、`PC Bridge`（`:18765`）或 `AstrBot` 任何文件、端口与进程。

## 2. Preconditions（硬条件依赖 `1, 1`）

- Windows 内置 `.NET csc.exe`（`v4.0.30319`）、PowerShell 5.1、`wscript.exe`、Python 3.12（零第三方 pip 包，纯标准库生成 7 帧 PNG/ICO！）、真实桌面目录 `[Environment]::GetFolderPath('Desktop')`。

## 3. Policy / Constraints（约束 `+`）

- 严格遵守 `priors/05`：零黑框（禁 `cmd.exe` 黑框 / `pause` / `Read-Host`）、GUI/CLI 双轨分离、按命令行归属仅停自身 `%LOCALAPPDATA%\GeminiPCCore` 进程（绝不误伤旧版）、白名单零密钥打包（`FORBIDDEN_COUNT=0`）、托盘异常绝不连坐核心后台。

## 4. Metrics / Ready-Gate（量化验收 `=`）

| 指标 | 达标断言 | 实测方式 |
| :--- | :--- | :--- |
| **C1 安装包与零密钥** | `dist\GeminiPCCore_Setup.exe` + `.zip` + `.ps1` 构建通过，`FORBIDDEN_COUNT=0`，`-VerifyOnly` 校验 SHA-256 退出 `0` | `build_installer.ps1` + `GeminiPCCore_Setup.exe -VerifyOnly` |
| **C2 高清桌面图标** | 7 帧 `.ico`（16/24/32/48/64/128/256px）有效；桌面 `Gemini PC Core.lnk` 存在且指向 `.ico` 与零黑框 `open_panel.vbs` | Python 核验 `.ico` 帧头 + PowerShell 核验 `.lnk` |
| **C3 脱离 IDE 常驻后台** | 停掉旧反重力后台任务 `task-6812` 后，由独立安装的 `%LOCALAPPDATA%\GeminiPCCore` 进程在 `:18095` 独立存活（父进程非反重力命令壳），`runtime.json` 活 PID 匹配 | `Get-CimInstance Win32_Process` + `GET /health 200` |
| **C4 系统托盘存在感** | 独立托盘进程运行、`data\tray.pid` 存活，具备绿/黄/红状态灯与右键菜单 | `Get-Process` 核验 `tray.pid` |
| **C5 系统卸载注册 & 隔离回归** | `HKCU\...\Uninstall\GeminiPCCore` 存在；`16/16+` 单测 + `node --check ui/app.js` 全绿；实测公网 HTTPS 真绿灯 | 自动化测试 + 实机公网探活 |

## 5. Closure（关单核验）

- **实测结论**：✅ **`C1–C6` 全项实机通过（Verified）**
  - **C1 安装包与零密钥**：`build_installer.ps1` 产出 `GeminiPCCore_Setup.exe`（`142,848 B`，SHA-256 `3253ceef...d6e`，可选 `-CopySetupToDesktop` 同步至用户桌面）、`.zip`（`105,216 B`）、`.ps1`（`144,742 B`）；白名单 29 文件，`FORBIDDEN_COUNT=0`；`-VerifyOnly` 校验退出 `0`。
  - **C2 高清桌面图标**：7 帧 `.ico`（16/24/32/48/64/128/256px）+ `/favicon.svg` + `/icon.png` + `/manifest.json` 验真通过；桌面快捷方式 `%USERPROFILE%\Desktop\Gemini PC Core.lnk` 指向 `wscript.exe` + `open_panel.vbs` + 7 帧 `.ico`。
  - **C3 真脱离 IDE 常驻后台**：首次实测抓出进程内 `Shell.Application.ShellExecute` 仍留在调用方 Job Object 的真缺陷，修正为 `FindWindowSW(0, 0, 8, [ref]$hwnd, 1).Document.Application.ShellExecute` 经 `explorer.exe` 跨进程拉起；`GeminiPCCore_Setup.exe -Quiet -SkipBrowser` 在 `3090 ms` 内干净退出（`exit 0`），全新终端核验守护进程 PID `33720`、`core.lock`、专属隧道 PID `39516` 完整存活。
  - **C4/C5 托盘、卸载与公网回归**：系统托盘 PID `3008`（`tray.pid`）独立存活；`HKCU\...\Uninstall\GeminiPCCore` 注册完整；`18/18` 单测全绿 + `node --check ui/app.js` 退出 `0`；旧版 `EdgeDock`/`EdgeLite v4`/`PC Bridge`/`AstrBot` 零受扰；实测公网入口 `https://experiences-wheel-sonic-somehow.trycloudflare.com` 原生 `system_dns` TLS 连通（`1078 ms`），4 条公网管理接口严格 `403`，RFC 9728、真实 `PC Bridge :18765` 401/Keep-Alive 200 及自包含 Prompt（`2619` 字符）全绿。
