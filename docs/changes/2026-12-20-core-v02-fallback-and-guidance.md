# L1 任务卡：补齐四层展开式兜底连接、自动化配置注册引导与双通道主备实测（v0.2.0）

> **卡片 ID**：`CHG-20261220-core-v02-fallback` · **状态**：`Verified` · **日期**：`2026-12-20`  
> **对应本体契约**：`Spec 01`（含新增 `M_fallback_ux`） · **承载练手实现**：`gemini-pc-core` · **关联 ADR**：`ADR-003`

## 1. Goal / Non-Goals（预期效果 `2`）

- **Goal**：根治重装打开后「缺少兜底连接、缺少公网穿透注册与自动配置引导、前端吞错、仅单网址提示词」问题：
  1. 补齐 AST 零互导 4 层通道（`cloudflared` Quick/Named、`ssh_backup` 一键 `ssh-keyscan` 钉选、`ngrok` Authtoken/静态域名、`custom_domain` 固定本机端口 `:18096` + 可剥离边缘网关密钥 `cdtk_*` 管理）；
  2. 控制台 4 卡 2×2 全展开永不折叠 + 默认展开「自动化配置与注册引导工作台」+「一键复制给本地 Agent 帮忙配置的指令」+ 中英双语切换 + 零静默报错提示；
  3. 重装默认自动拉起主入口 + 热备兜底，并将多入口自动编入 Gemini Agent 提示词的 `BASE_URLS` 故障自动降级脚本。
- **Non-Goals**：不改动旧版 `EdgeDock` / `EdgeLite v4` / `PC Bridge` / `AstrBot` 任何文件、端口或进程；严禁任何本地密钥进入安装包或 `/api/overview`。

## 2. Preconditions（硬条件依赖 `1, 1`）

- 本机已具备 `cloudflared.exe`、`ssh.exe`、`ssh-keyscan.exe`、`ngrok.exe` 与 `.NET csc.exe`；`Spec 01` 与 `build_installer.ps1` 同步把 `local_secrets.json` / `ingress_prefs.json` / `cdtk_*` 纳入打包黑名单。

## 3. Policy / Constraints（约束 `+`）

- 所有 4 条通道 + `guidance.py` 保持严格 AST 零互导；`ssh_backup` 坚持 `StrictHostKeyChecking=yes` 绝不降级；密钥仅落盘 `%LOCALAPPDATA%\GeminiPCCore\data\state\local_secrets.json`（升级幂等保留，打包 `FORBIDDEN_COUNT=0`）。

## 4. Metrics / Ready-Gate（量化验收 `=`）

- `22/22` 单测全绿 + `node --check ui/app.js` 退出 `0` + `FORBIDDEN_COUNT=0`（31 文件）；
- 实机覆盖安装 `v0.2.0` `GeminiPCCore_Setup.exe` 后自动实现主备双活真绿灯（`ready_count=2/4`，`has_hot_standby=True`），公网 4 条管理接口严格 `403`，Prompt 自动含双入口 `BASE_URLS`。

## 5. Closure（关单核验）

- **实测结论**：✅ **全部通过（Verified）**
  - 实机排查并修复两处并发/协议真缺陷：① `localhost.run` 去掉 `-N` 改 `-- --output json` 并放宽 `*.app.lhr.life` 正则；② 修复 `readiness.py` 多通道并发时全局 `e_route` 递增把先启通道误杀为 `stale_route_epoch` 的竞态（改为 `actual < expected` 单调判断并补回归单测）。
  - 最终实装 `v0.2.0`（`Setup.exe` `4079 ms` 退出 `0`，SHA-256 `e0b36f5a...477f`）：脱离反重力守护进程 PID `31136` + 托盘 PID `13488` 存活；主入口 `https://modem-consistently-convert-packing.trycloudflare.com` 与热备兜底 `https://fc8fb4991b2b7a.app.lhr.life` 双双 `READY_VERIFIED`，`BASE_URLS` 含双入口，全量公网 E2E 与 `22/22` 单测全绿。
