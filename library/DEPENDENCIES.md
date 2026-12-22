# 依赖条件总账（客观 × 具象 · Hard Substrate Dependencies）

> **定位**：与 [LIBRARY_PPT.md](./LIBRARY_PPT.md)（主观×抽象）成对角线；本页只记录**不以人的意志为转移的现实前提、协议上限与开源生态底座**，绝不写空想，也不把假设退化为“用户一无所有”。  
> **上游假设基线（已具备，不从零造轮子）**：Windows 10/11 电脑 · 现代浏览器（Chrome/Edge）· **Google 账号 / Google AI 订阅（Gemini）** · 可选已安装 **Antigravity（反重力）**。

---

## 一、前提分层：已有基线 vs 必须满足的客观硬条件

| 层面 | 假设用户已拥有（零成本复用） | 必须满足的客观硬条件（不满足即物理/协议不可通） |
| :--- | :--- | :--- |
| **1. 云端接入侧（Gemini）** | Google 账号、Chrome/Edge、Gemini 网页版或企业/CLI 权限 | **联网沙盒直连**：仅支持主动出站 HTTPS（禁入站）、必须由**公网受信任 CA 签发 TLS**（拒自签）、响应走 StreamableHTTP（JSON/兼容 SSE）且不被中继拦截页污染。<br>**自定义 MCP 连接器**：强制 **StreamableHTTP** + 公网 HTTPS + **OAuth 2.1 3LO + PKCE** + 路径精确匹配的 **RFC 9728** 元数据，且高度依赖**重启不换的固定域名**。 |
| **2. 免付费公网穿透侧** | Google 账号（可 SSO 登录 Tailscale/Cloudflare/ngrok）、Windows 10/11 内置 `ssh.exe` + `ssh-keyscan.exe` | 家庭宽带普遍无公网 IPv4 / 封 80/443，必须走**本机主动出站反向隧道**；合规前提是遵守各服务商免费 ToS、不绕过 TLS/公钥校验、不泄露密钥。 |
| **3. 本地运行与分发侧** | 若装了 **Antigravity**：自带本地 Agent、MCP 宿主与终端，可直接代装/托管；<br>若仅有普通 Windows：自带 PowerShell 5.1、`.NET 4.x`、`winget`、`OpenSSH` | 普通 Windows **不默认预装 Python 3.10+ 或 Node.js**。若要“分享给陌生人双击即用”，必须依赖 **单文件静态二进制（Go / Rust / .NET Native AOT）**、**内嵌 `uv` / Python Embeddable**，或依托 **MCPB (`.mcpb`) / 反重力插件宿主** 免去手工装环境。 |
| **4. Windows 桌面操控侧** | Windows 10/11 原生 Win32 / UI Automation (UIA) API、Chrome/Edge 浏览器 | **UIPI 权限隔离**：非管理员普通进程物理上无法操作提权窗口、UAC 弹窗和锁屏（属于系统合规安全边界，不可绕过）；**渲染盲区**：未暴露 UIA 的自绘/Electron 界面需辅以截图/OCR，浏览器深度操作需走 CDP 或官方扩展中继；**DPI 缩放**需显式声明 Per-Monitor DPI Aware 否则点击偏移。 |

---

## 二、公网穿透通道 · 三正交轴客观对照（2025–2026 调研实证）

> **防混淆硬规则**：严禁把「**直连 ↔ 复杂注册流程**」、「**免费 ↔ 付费**」和「**临时域 ↔ 托管固定子域 ↔ 自有域名**」三条正交轴混为一谈——免费不等于免注册直连，不用买域名也不等于“免域名”。

| 方案 | 轴 1 · 接入摩擦（直连 ↔ 复杂注册） | 轴 2 · 资金成本（免费 ↔ 付费） | 轴 3 · 域名形态与稳定性 | 真实协议/额度与合规硬边界 |
| :--- | :--- | :--- | :--- | :--- |
| **Windows 内置 OpenSSH**（纯银帕累托族：`a.pinggy.io:443` ⇄ `localhost.run:22`） | **极简直连**（零账号、零注册、零额外软件，Windows 自带 `ssh.exe`） | **$0 免费** | 异源双槽随机临时域（`a.pinggy.io` 固定 **60 分钟** + `localhost.run` 闲时 ~14m / 忙时 ~9.1s 保进程换域） | 443/22 双端口抗企业网封锁；中继可终结 TLS（`untrusted_relay`），全部转发隧道 100% `StrictHostKeyChecking=yes` + 每槽短期 `sshtok_*`；默认 `provider="auto"` 组成异源帕累托双槽并支持单源故障自动路由降级（见 §二·1 / §二·2） |
| **Cloudflare Quick Tunnel** (`*.trycloudflare.com`) | **近直连**（零账号、零注册，仅需下载 `cloudflared.exe`） | **$0 免费** | 厂商随机临时域（重启必换） | 官方硬限 **200 并发请求**（超限 `429`）；**官方声明不保证 SSE 长流**；无 SLA；**ToS 限定开发/测试用途** |
| **Tailscale Funnel** (`*.ts.net`) | **中等注册流程**（需装 Tailscale 客户端 + Google SSO 登录 + 控制台开 Funnel + CLI 启用） | **$0 永久免费**（不要信用卡，无需买域名） | 厂商托管**永久固定子域**（重启不换，官方 Let's Encrypt 证书） | 个人免费版 6 用户/无限设备；仅开放 `443/8443/10000`；走 DERP 中继有公平带宽限制；**ToS 限非商用个人使用**，无浏览器警告拦截页 |
| **ngrok Free** (`*.ngrok-free.app/.dev`) | **中等注册流程**（需注册登录 + 领 Authtoken + 可选领 1 个静态域 + 配本地客户端） | **$0 免费**（个人免费档，无需买域名） | 随机域或 1 个厂商托管静态子域 | **1 在线端点 / 1 GB 月流量 / ~20k 请求月上限**；带**浏览器警告拦截页**；ToS 禁 24/7 生产与批量建隧道 |
| **zrok**（OpenZiti，Apache 2.0） | **中等注册流程**（免费托管需邀请/注册启用；自建需配控制器） | 托管 **$0** / 自建开源免费 | 支持保留固定分享子域 | 免费托管限 **5 GB/天**；全开源无厂商锁死，无默认浏览器拦截页 |
| **Cloudflare Named / 自有反代** | **复杂配置流程**（需注册账号 + 买/托管域名 + 配 DNS/Tunnel Token 或反代） | **需付费买自有域名**（Cloudflare Zero Trust 隧道本身免费） | **自有永久固定域名** | 免费高达 1,000 隧道、不限流、完整支持 SSE/WS 与 WAF |

> **接入侧协议同样分清「直连 ↔ 复杂注册」**：  
> - **Gemini 联网沙盒 Prompt 注入** = **直连**（零 OAuth 应用创建、零回调配置，粘贴提示词即跑）；  
> - **Gemini 官方自定义 MCP 连接器** = **复杂注册流程**（需创建连接器 + 记重定向 URL + 配 OAuth 2.1 3LO/PKCE + RFC 9728 精确路径匹配，且强依赖固定域名，与是否免费无关）。

### 二·1、`Q2` 纯银单质（`nokey@localhost.run` OpenSSH）客观物理实测硬事实（`v1.2.0`）

> **高纯单质原则（`F6` 反提前杂糅）**：零依赖 OS 原生 OpenSSH 直连是项目的“纯银”底座，绝不可拿 `cloudflared`（纯金）的长时稳定去掩盖纯银的短命缺陷；以下为隔离端口实测采集的不可辩驳物理性质，直接决定 `F13` 纯银单质自闭环提纯设计：

| 物理维度 | 客观实测硬事实（`Windows System32 OpenSSH` → `nokey@localhost.run -- --output json`） | 对 `M07 / M04 / M14` 架构的硬约束 |
| :--- | :--- | :--- |
| **同 IP 双并发独立分配与粘滞窗** | 同一宿主 IP 并发拉起双槽可获配两个互异 `*.app.lhr.life` 子域（`HTTP 200` 精准路由至各自本地端口，不踢宿主机既有进程）；但真机实测若在 `slot_0` 完成 `registered`（~`3.7s`）**之前**就起 `slot_1`（如仅隔 `2s`），会撞进 `localhost.run` **同 IP 粘滞分配窗**导致双槽分到完全相同的子域名；**先等 `slot_0` 注册拿到首个域名再延 `stagger_s = 2.0s` 起 `slot_1`** 即可稳定获配 2 个互异子域。 | **后注册错峰 + 重名拒收**：`M07` 必须先等 `slot_0` 首次 `registered` 后再延 `2.0s` 启动 `slot_1`，对撞名域执行拒收与有限退避重试（`<=3` 次），并按唯一 URL 去重诚实统计 `active_slot_count`，杜绝假双槽。 |
| **CloudEvents v1.0 保进程换域** | `-- --output json` 实为 **CloudEvents v1.0** 事件流（域名位于 `subject` / `data.address`）：免费层繁忙时先发 `run.localhost.tunnel.notice`，随后发送 **`run.localhost.tunnel.removed`**（旧域立即返回 `HTTP 502 No tunnel here`），仅 **`~63ms`** 后在**同一未退出 SSH 进程**内下发新的 **`run.localhost.tunnel.registered`**。 | **仅靠 `proc.poll()` 必失效**：`M07` 必须原生解析 `notice` / `removed` / `registered` 事件流，收到 `removed` 立即摘除失效旧域并在新 `registered` 时签发每槽独立 `sshtok_*`。 |
| **域名真实寿命波动** | 闲时寿命约 `~14 分钟`，免费层繁忙时实测可短至 **`~9.1 秒`** 即触发 `removed` 换域（进程本身未退出、未互踢）。 | **必须同级带内续租**：单靠人工重贴提示词或跨线借力 `cloudflared` 无法解决纯银短命；须经 `M04` 注入单通道同信任级 `X-Core-Line-Renew` 响应头 + `M14` `_post_mcp()` 原地合并，使物理删掉 `cloudflared` 后的 100% 纯银单质仍能双槽蛙跳无感续租。 |

### 二·2、`Q2` 纯银帕累托备选族（`a.pinggy.io:443` ⇄ `localhost.run:22`）实测对照（`v1.2.1`）

> **互补不支配的帕累托前沿**：2026-12-21 真机实测（`Windows OpenSSH 9.5`）证实 `a.pinggy.io:443` 与 `localhost.run:22` 在端口穿墙、域名寿命、同 IP 并发与事件流四个维度上**互不支配**，共同构成纯银单质（`M07`）内部的帕累托多源备选族：

| 对比维度 | `a.pinggy.io:443`（长效 443 主槽） | `localhost.run:22`（高并发事件流次槽） | 异源帕累托协同（`provider="auto"`） |
| :--- | :--- | :--- | :--- |
| **出站端口与穿墙** | **TCP `443`**（天然抗企业/校园网封锁 22 端口） | TCP `22`（企业严防内网可能封锁） | **443 + 22 双端口抗单边封锁**；任一源被墙自动路由降级至存活源 |
| **建连速度与寿命** | `~3.5s` 出地址；**固定 `60 分钟`长效寿命** | `~2.9–3.7s` 出地址；闲时 ~14m，忙时可短至 ~9.1s | `slot_0` 享 60m 长效稳定，`slot_1` 随时热备护航 |
| **MCP 协议兼容性** | 纯 Python 原生 `GET /health` 与 `POST /mcp`（无自定义头）均实测 **`HTTP 200 application/json`**，零 HTML 警告页 | 同上（偶发 502 时 63ms 后同进程下发新域） | 统一走纯透传 MCP + `X-Core-Line-Renew` 同级带内续租 |
| **2026 实际域名后缀** | `*.run.pinggy-free.link` / `*.free.pinggy.net`（兼容旧 `*.pinggy.link`） | `*.app.lhr.life` / `*.lhr.life` | 异源域名空间物理隔离，**天然零同 IP 重名碰撞** |
| **同 IP 双并发与事件流** | 同 IP 双并发易排队/超时；纯文本输出 URL | 支持同 IP 双并发；原生 CloudEvents v1.0（`notice`/`removed`/`registered`） | 单源手动指定仍保留完整同源能力；`auto` 下各展所长 |
| **主机公钥钉选硬坑** | Windows OpenSSH 9.5 的 `ssh-keyscan -p 443 a.pinggy.io` 报 `choose_kex: unsupported KEX method sntrup761x25519-sha512@openssh.com`（返 `0` 把公钥），但 **`ssh.exe` 本体完全兼容** | `ssh-keyscan -p 22 localhost.run` 直接成功 | `pin_host_key()` 逐源独立钉选；`ssh-keyscan` 返 0 密钥时回退至**零端口转发（无 `-R/-L/-D`）单次 `ssh.exe -T -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=<tmp>`** 仅用于安全提取公钥并合并入 `ssh_known_hosts`，**全部转发隧道 100% 保持 `StrictHostKeyChecking=yes`** |

---

## 三、同类开源 Windows 桌面操控 MCP 项目对照（替代/解耦本机旧上游的参考底座）

> 直接回应存在焦虑「**被分享的用户用不了**（陌生电脑没有旧 `PC Bridge :18765`）」：

| 开源项目 | 语言 / 运行时 | 操控技术栈 | 分发依赖特征 | 值得吸收的设计 |
| :--- | :--- | :--- | :--- | :--- |
| **`CursorTouch/Windows-MCP`** | Python (`uvx windows-mcp`) | Windows UIA + 键鼠 + 应用/文件控制（不强依赖重型视觉模型） | 配合 `uv` / MCPB 可零预装 Python 一行拉起 | 极简轻量、语义 UIA 优先，最贴合极简美学 |
| **`deploymenttheory/windows-mcp-server`** | **Go（单文件原生二进制）** | UIA + PowerShell + 进程/系统控制 | **零运行时依赖**，单 `.exe` 直接分发 | 内置安全审计与设备姿态核查，极契合「合规」红线 |
| **`locomorange/uiautomation-mcp`** | **.NET 9 Native AOT（单文件）** | 官方 Microsoft UI Automation（通吃 Win32/WPF/UWP/Electron） | **零运行时依赖**，协议层与 UI 操作多进程隔离 | 进程隔离防崩溃连坐，原生兼容 Windows 现代应用 |
| **`DFrostIce/PrismDesk`** | 开源桌面代理套件 | UIA + 隔离后台浏览器 PiP + **双击 Esc 急停** | 强调不强抢用户前台鼠标 | 非侵入式交互 + 物理级人类随时刹车 |
| **`harusame64/desktop-touch-mcp`** | Node (`npx`) | UIA + 截图 + **Chrome DevTools Protocol (CDP)** | 需 Node/`npx` | 把桌面 UIA 与浏览器 CDP 统一在一套 MCP 下 |
| **`AB498/computer-control-mcp`** | Python + PyAutoGUI + RapidOCR | 截图 + 本地 OCR 坐标点击 | 需打包 ONNX 模型（体积偏重） | 无 UIA 盲区时的离线 OCR 兜底思路 |

---

## 四、基于当前真实前提的「零门槛分层依赖矩阵」（面向被分享用户）

1. **Tier A（被分享用户有 Antigravity）**：**零环境痛点**——反重力本身就是本地执行宿主与 MCP 平台，可直接通过插件/指令一键拉起穿透（优先 `Tailscale Funnel` 谷歌一键固定域名，兜底 `Cloudflare Quick` / 内置 `ssh.exe`）+ 复用原生桌面/浏览器能力。
2. **Tier B（被分享用户只有 Windows + Chrome + 谷歌订阅/Gemini）**：**核心硬依赖缺口仅剩 2 项**：
   - **缺口 1（免费固定公网入口）**：把 `Tailscale Funnel`（谷歌一键登录、`*.ts.net` 永久免费固定域）补成一等穿透选项，搭配零账号 `Cloudflare Quick` + Windows 原生 `ssh.exe` 做冷启动秒连；
   - **缺口 2（零预装单文件闭环）**：消除对本机预装 Python 与旧 `PC Bridge :18765` 的隐性依赖——通过 `uv`/`.mcpb` 或内置极简合规桌面操控内核（借鉴 `Windows-MCP` / Go·AOT 单文件思路），让 `Setup.exe` 发给任何干净 Windows 电脑都能 100% 跑通。

---

## 五、多重反事实世界排序矩阵（`W0–W6` · 反单机特例过拟合）

> **核心纪律（正式律 `F10`）**：严禁把开发者本机的静态条件写成全局唯一排序。`ingress/guidance.py::compute_line_scores` 与 `rank_lines_for_world` 严格将**通道固有六轴属性**与**当前机器/网络/策略反事实态**解耦，输出 $\big(\text{Feasibility}_{\mathcal{V}_5} \in \{\mathbf{T}, \mathbf{SUSP}, \mathbf{F}\},\; S_{\text{cold}}^{\text{eff}},\; S_{\text{upg}}\big)$ 并动态重排：

| 反事实世界 ID | 环境 / 网络 / 策略前提 | 自动跃升首位通道 | 关键调制机制 |
| :--- | :--- | :---: | :--- |
| **`W0 · 常规开发机`** | `cloudflared` + `ssh.exe` 就绪、未登 Tailscale | `cloudflared` (`T, 6, 4`) | 固有冷启动 6 分基准 |
| **`W1 · 干净裸机无 `cloudflared`** | 仅 Windows 内置 `ssh.exe`，`cloudflared` 未装/下载失败 | **`ssh_backup`** (`T, 6, 3`) | `cloudflared` 诚实降为 `SUSP`，Windows 自带保底即刻接管 |
| **`W2 · Cloudflare 429 冷却`** | `cloudflared` 触发 `429` 冷却（`cooldown_remaining_s > 0`） | **`ssh_backup`** (`T, 6, 3`) | `cloudflared` 标 `F` 沉底让位 |
| **`W3 · 已登录 Tailscale 用户`** | 本机已装并登录 Tailscale（`logged_in=True`） | **`tailscale_funnel`** (`T, 6, 6 = 12/12 🏆`) | 接入摩擦归零（$A^{\text{eff}}=2$），永久固定域直接夺冠 |
| **`W4 · 企业严防内网`** | 封 22 端口 + 无 `cloudflared`，但已配自有 HTTPS 反代 | **`custom_domain`** (`T, 4, 6`) | 22 口标 `F`，已配自有域零摩擦跃升首位 |
| **`W5 · 多穿透共存抢占`** | 他家占满 Tailscale 3 端口 + `ngrok ERR_NGROK_108` 冲突 | **`cloudflared`** (`T, 6, 4`) | 冲突通道标 `F` 撤掉推荐徽章，绝不误导覆盖他家 |
| **`W6 · 严苛零中继合规策略`** | `forbid_untrusted_relay=True` + 无 `cloudflared` + 已配 `ngrok` | **`ngrok`** (`T, 6, 4`) | `ssh_backup` 依策略判 `F` 沉底 |
