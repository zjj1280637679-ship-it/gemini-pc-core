# Gemini PC Core · L0 当前态（STATE）

> **更新时间**：`2026-12-22` · **版本**：`v1.5.6` · **实现槽状态**：`Public OSS Release Baseline (双坐标系 × 反早停 × F9 共存 × F10 反事实 × F11 载体/运动分离 × F12 M01–M23 闭世界 × M21 热调 / M22 ApiHub / M23 独立 SDK + 全层 Fail-Closed rhk_* HMAC + 弹窗审计主权 + S5 原子下载验活 + 双阶段邀请函⇄技能文档解耦 + 全链路双语安装/卸载)`  
> **核心契约与方法论**：[README.md](./README.md) · [README.zh-CN.md](./README.zh-CN.md) · [docs/METHODOLOGY.md](./docs/METHODOLOGY.md) · [SECURITY.md](./SECURITY.md)  
> **控制面**：`http://127.0.0.1:18095/`（严格回环六重防 DNS Rebinding · 中英双语切换 · 零第三方 `pip` 依赖）

## 一、运行架构与诚实三阶验证基线（V5 Anti-Early-Stop）

- **三支柱零依赖内核**：只保留「公网穿透（5 条隔离通道，物理零互导，默认 `--start-line none` 静态待命 + 一键物理断连 `disconnect-all`）⇄ 握手契约零信任总线（`HandshakeBus` + 纯传输层零信任 + `M01–M23` 31 文件闭世界防漂移 + `M21` 热调 / `M22` `ApiHub`）⇄ Gemini 原生 PC 工位（内置 8 工具零依赖 Windows MCP 引擎 + `M23` 独立按线分桶客户端 SDK，取消人工白名单改为原生接入弹窗 + 持久化接入日志主权闭环）」，外挂插件槽 `K_plug = ∅`。
- **六轴固有 × 多重反事实世界动态依赖排序（`F10` · 覆盖 `W0–W6` 7 个异构世界，杜绝本机特例预设）**：
  - 排序严格解耦为「固有六轴（`cold`/`upgrade`）× 当前世界可执行性与有效摩擦（`effective.feasibility_v5` / `effective_cold`）」，统一公式 `(feasibility_rank↓, effective_cold↓, upgrade↓, tier_rank↑)` 在 `W0–W6` 中自然产生 **5 个不同 #1 赢家**（`cloudflared` / `ssh_backup` / `tailscale_funnel` / `custom_domain` / `ngrok`）。
  - **6 分免注册直连冷启动**：`cloudflared Quick`（固有 `S_cold=6, S_upg=4`）+ `ssh_backup`（Windows 内置 OpenSSH 纯银单质：`provider="auto"` 帕累托异源双槽 `a.pinggy.io:443` 60分钟 \> `localhost.run:22` 稳定性优先排序 + 热备换域不打断主槽 + 分级主动轮换 `2700s/600s` + 客户端良币晋升与 60s 温和回迁 + `M04` 线上真实送达追踪 + 12s 优雅扫描收集窗，固有 `S_cold=6, S_upg=3`）。
  - **5→3 分固定域升级阶梯**：`Tailscale Funnel`（固有 `S_cold=5, S_upg=6`，在 `W3` 已登录世界实时升至 `effective_cold=6` 夺冠）· `ngrok Free`（`5+4=9`）· `自定义域名 / 反代`（`3+6=9`，在 `W4` 企业防火墙世界唯一 `T` 夺冠）。
- **单文件实体软件交付载体（C1–C5）**：
  - 安装根目录：`%LOCALAPPDATA%\GeminiPCCore\`（零 UAC，注册 `HKCU\...\Uninstall\GeminiPCCore`，升级保留 `data/`；缺 Python 3.10+ 时自动拉取官方 Python 3.12 Embeddable）。
  - 桌面快捷方式：通过 `[Environment]::GetFolderPath('Desktop')` 写入 7 帧 HiDPI `.ico` 快捷方式，零黑框独立启动。
  - 零密钥分发产物：`build_installer.ps1` 白名单编译生成 `dist/GeminiPCCore_Setup.exe`、`dist/GeminiPCCore_Installer.zip`、`dist/Install_GeminiPCCore.ps1`（含原生 C# `GeminiPCCore_Tray.exe`，硬门禁 `FORBIDDEN_COUNT = 0`）。
- **V5 反早停三阶验证真值（拒绝低阶假绿，详见 [verification_report.json](./library/verification_report.json)）**：
  - **Tier 1 · 沙盒双向等价（`sandbox_bidir_v5 = T`）**：`python -m verify` 全量通过（双坐标系与 `C0` 闭世界 `M01–M23` 注册表 / `PS01–PS06` 伪代码治理 / `CLIENT_SDK_VERSION == VERSION` 审计 `0` 故障 + `17/17` 正向 4 阶段串行 + `5/5` 多轮解耦并发竞态 + `0` 双向偏差 + `0` 反向传播故障）+ 全量自动化单测（含 `CF-1`–`CF-7`、全层 Fail-Closed `rhk_*` HMAC、截断 PE/安装验活、双阶段邀请函⇄技能文档解耦与全链路双语安装/卸载）+ `node --check ui/app.js` 退出 `0` + 双坐标系图书馆 AST、公开链接与路径泄漏 `0` 异常。
  - **Tier 2 · 真公网稳态驻留（`live_public_tier2_v5 = SUSP` · 离线 CI）**：按 F8 分层契约解耦，离线 CI 绝不擅自开公网隧道；需真公网实测时请显式运行 `python -m verify --include-live --dwell-samples 3`（单次实测快照保存在 [verification_report.json](./library/verification_report.json)）。
  - **Tier 3 · 裸机无 Python 实机抽检（`terminal_expectation_v5 = SUSP`）**：`S5` 需要未预装 Python 的干净 Windows 实体机完成一次完整冷安装抽检；在实机完成前，账本诚实保持 `SUSP` 并输出 `early_stop_gaps`，严禁早停假绿。

## 二、一等公民 CLI 与可索引双坐标系图书馆

- **刷新并审计双坐标系图书馆**：`python -m library`（或安装后 `gpc-distill`）
- **运行双向与反早停验证循环**：`python -m verify --race-rounds 3`（或 `gpc-verify`；真公网多点驻留附加 `--include-live`）
- **核心馆藏**：[library/LIBRARY_PPT.md](./library/LIBRARY_PPT.md) · [library/DEPENDENCIES.md](./library/DEPENDENCIES.md) · [library/STRATEGIES_AND_METRICS.md](./library/STRATEGIES_AND_METRICS.md) · [library/MODULE_REGISTRY.json](./library/MODULE_REGISTRY.json) · [library/entropy/INDEX.md](./library/entropy/INDEX.md) · [library/OPEN_QUESTIONS.md](./library/OPEN_QUESTIONS.md) · [library/library.json](./library/library.json)

## 三、近期变更任务卡（L1）与本仓索引

- [2026-12-20-core-v02-fallback-and-guidance.md](./docs/changes/2026-12-20-core-v02-fallback-and-guidance.md)（`Verified`）
- [2026-12-20-core-v02-desktop-carrier.md](./docs/changes/2026-12-20-core-v02-desktop-carrier.md)（`Verified`）
- [2026-12-20-core-v01-gemini-connect.md](./docs/changes/2026-12-20-core-v01-gemini-connect.md)（`Verified`）
- 仓库文档总索引：[docs/INDEX.md](./docs/INDEX.md) · 任务卡归档：[docs/changes/INDEX.md](./docs/changes/INDEX.md) · 变更日志：[CHANGELOG.md](./CHANGELOG.md)
- *注：本仓库完全自包含，不依赖任何外部宿主机路径或旁路生态仓库即可独立克隆、验证、构建与分发。*
