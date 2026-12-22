# Slide 5 护栏卡 · 实体 Windows 桌面软件交付闭环

> 返回中心：[LIBRARY_PPT.md](../LIBRARY_PPT.md) · 所属支柱：`桌面软件载体 C1–C6`

- **预期效果（主观×抽象）**：交给用户的是能放桌面、能双击、有高清图标与系统托盘、关掉反重力照样常驻、能在 Windows「已安装的应用」里干净升级和卸载的真正软件，而不是一个源码文件夹。
- **依赖条件（客观×具象）**：Windows 真实桌面位于 `[Environment]::GetFolderPath('Desktop')`（本机为 OneDrive 桌面）；内置 `.NET csc.exe` 可零依赖编译 WinForms 安装器；进程内 `Shell.Application.ShellExecute` 会继承调用方 Job Object，必须经 `explorer.exe` 的 `FindWindowSW(SWC_DESKTOP)` 跨进程脱离至 Session 1。
- **当前分支策略（主观×具象 · 可推翻）**：纯 Python stdlib SDF 渲染 7 帧 `.ico`（16–256px）；安装至 `%LOCALAPPDATA%\GeminiPCCore\app + data`（零 UAC，升级保留 `data\`）；安装/卸载脚本与 `GeminiPCCore_Setup.exe` / Install_GeminiPCCore.ps1 全链路中英双语（`-Lang`/`--lang auto|zh|en`，三级语言解析同步 Windows `CurrentUICulture` 与 `ingress_prefs.json` `ui.lang`，安装/卸载窗口右上角内置实时 `EN / 中文` 切换且零额外强制点击）；单实例锁 `core.lock`（防 PID 复用）+ `runtime.json`；原生 C# `csc.exe` 编制的 `GeminiPCCore_Tray.exe` 独立托盘（状态变更才刷 IPC + `DestroyIcon` + 无抢焦点 Agent 接入倒计时弹窗）；`Python 3.12.8` embed 校验官方 SPDX SBOM SHA-256 并在 `$stageDir` 实跑验活后再事务替换 `$pyDir`（失败回滚）；`cloudflared` 下载至唯一 `.tmp.exe` 并经 `Test-CloudflaredExecutable`（`>64 KiB` 且 `--version` 退 `0`）后再原子替换。
- **测谎机器指标（客观×抽象）**：`build_installer.ps1` 白名单 37 文件打包 `FORBIDDEN_COUNT = 0`；`Setup.exe --verify-only` 退出 `0`；覆盖安装耗时 `< 5s` 且新终端验证守护进程与托盘脱离存活；`STALE_TMP_LEFT = 0`；截断 100KB `MZ` 假 PE 必被 `Test-CloudflaredExecutable` 与 `find_cloudflared_binary()` 拒收；核心 Python 稳态内存 `< 30 MB` / `0% CPU`。
- **熵度下钻锚点**：
  - 低熵具象（契约）：`Spec 01 §三 M_carrier` / `priors/05 §6`
  - 高熵抽象（轨迹）：`docs/changes/2026-12-20-core-v02-desktop-carrier.md`
  - 高熵具象（源码）：`build_installer.ps1`, `installer/install.ps1`, `installer/tray_icon.ps1`, `run_core.py`, `assets/gen_icons.py`
