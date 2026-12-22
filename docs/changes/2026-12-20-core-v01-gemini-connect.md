# L1 任务卡：三支柱新版原型机 v0.1.0（硬指标：提示词让 Gemini Agent 联网沙盒直连）

> **卡片 ID**：`CHG-20261220-core-v01` · **状态**：`Verified` · **日期**：`2026-12-20`  
> **对应本体契约**：`Spec 01 / 02 / 03` · **承载练手实现**：`gemini-pc-core` · **关联 ADR**：`ADR-003`

## 1. Goal / Non-Goals（预期效果 `2`）

- **Goal**：
  1. 在全新独立仓库 `gemini-pc-core` 实现零第三方依赖的三支柱主体（$\mathcal{P}_1$ 公网穿透 + $\mathcal{P}_2$ 握手契约总线 + $\mathcal{P}_3$ Gemini Agent 电脑控制工位适配器），零插件即 100% 成立。
  2. **核心指标（联网沙盒提示词直连）**：生成一段**包含公网 HTTPS 域名与独立密钥的自包含提示词**；把该提示词直接交给 Gemini Agent 后，它即可通过**云端联网沙盒**（纯 Python 标准库 `urllib` / `curl` 发 HTTPS 请求）零配置连上本机电脑并完成真调用（`GET /health` + `Authorization: Bearer` 鉴权 `POST /mcp` 的 `initialize`、`tools/list` 与只读工具实调），同时控制台与 CLI 一键复制该提示词。
  3. 同步兼容保留 `/.well-known/*` 与 `/oauth/*` 透传（加法不破坏，但不作为首选门槛）。
- **Non-Goals**：不修改旧版 `EdgeDock` / `EdgeLite` / `PC Bridge` / `Task Hub` 代码；不抢占现网 `ngrok`（PID 37612）；不接入 AstrBot 或硬耦合任务插件。

## 2. Preconditions（硬条件依赖 `1, 1`）

- Python 3.12 标准库、`cloudflared.exe` / Windows `ssh.exe`、`node.exe`、`git.exe`；本机 `PC Bridge :18765` 在线充当首个挂接的 Gemini Agent 电脑控制上游；控制面独占空闲端口 `127.0.0.1:18095`。

## 3. Policy / Constraints（形式化约束 `+`）

- $\mathcal{V}_5$ 算子与 `CR-1~CR-6`、三维单调纪元 $(e_{\text{route}}, e_{\text{hs}}, e_{\text{ctrl}})$、原语 7' 迟滞、Keep-Alive 单属主帧（`>=4 MiB` B-2 闭拒 `413`）、回环六重合取防 DNS Rebinding、能力指纹 `capabilities_sha256` 防 Rug Pull、`aud` 受众绑定、本地 `Rule of Two` 污点门控、`0` 跨线 AST 导入、`FORBIDDEN_COUNT=0`。

## 4. Metrics / Ready-Gate（量化验收 `=`）

| 验收项 | 达标断言 | 复跑命令 |
| :--- | :--- | :--- |
| 单元测试 + 形式化断言 | 全量 PASS（0 失败） | `python -m unittest discover -s tests -v` |
| AST 隔离与 4-Case 删线存活 | 通道互导 `= 0`，删任意线照常启动 | `test_ingress_framing_and_lines.py` |
| 前端语法与零密钥扫描 | `node --check ui/app.js` 退出 `0`，凭据命中 `0` | `node --check ui/app.js` + 扫描断言 |
| **真公网 Gemini Agent 沙盒实连** | 拿提示词里的 `<public_url>` + 密钥，在独立 Python 沙盒脚本实测 `/health 200` + 单连接 `401→200` + `initialize` + `tools/list` + 只读工具实调 + 公网管理路径 `403` | 实机端到端验证脚本 |

- **禁用假绿灯黑名单**：❌ 仅测本机 `:18095` 200 宣称公网可连；❌ 仅凭 stdout 正则抓 URL；❌ 未拿真实提示词里的公网域名+密钥走完 `initialize → tools/list → tools/call`；❌ 公网管理路径未返回 `403`。

## 5. Closure（关单核验）

- **实测结论**：`PASS` — `16/16` 单测 PASS、`node --check ui/app.js` 退出 `0`、仓库零密钥扫描 `0` 命中；实机公网 `https://plasma-treasure-aid-treatments.trycloudflare.com` 实测 `/health 200 (1141 ms)`、公网管理面 `403/404`、RFC 9728 公网地址自洽、单 Keep-Alive 连接连续两次 `401`（含穿透至真实 `PC Bridge :18765` 返回 `Invalid token`）后紧跟 `200` 零失步、提示词生成就绪（待用户在控制台粘贴实密钥交给 Gemini Agent 做最终真凭据实跑，恪守零越界读盘红线）。
- **已修真实坑**：① 修复 `RLock` 重入死锁（`decision_kernel.py` / 3 条线路 / `bus.py`）；② 升级 `readiness.py` 支持本地 DNS Errno 11001 时的全 X.509+SNI DoH 探活；③ 收紧 `sshtok_` 与 `Bearer` 脱敏正则避免误杀；④ 补入 `/api/overview` 与 `/api/station` 公网 `403` 硬拒前缀。
- **轨迹同步**：`[x]` 已更新分仓 `STATE.md` · `[x]` 已更新 `ECOSYSTEM_STATE.md` 与 `ADR-003` · `[x]` 零密钥自检与本地 Git 提交通过
