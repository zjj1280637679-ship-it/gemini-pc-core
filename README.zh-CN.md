<div align="center">

# Gemini PC Core

**用一段自包含提示词 + 免费公网穿透，让云端 Gemini Agent 安全操控你的本地 Windows 电脑 —— 零第三方 `pip` 依赖，拒绝假绿与早停。**

[English](./README.md) · **简体中文**

![Python >= 3.10](https://img.shields.io/badge/python-%3E%3D3.10-1F2328?style=flat-square)
![零第三方依赖](https://img.shields.io/badge/pip%20dependencies-0%20(stdlib%20only)-1F7A52?style=flat-square)
![V5 反早停账本](https://img.shields.io/badge/V5%20ledger-honest%20SUSP-B4690E?style=flat-square)
![MIT 许可](https://img.shields.io/badge/license-MIT-D96B27?style=flat-square)

<br/>

![Gemini PC Core 双坐标系架构与反早停双向验证闭环](./assets/architecture_hero.svg)

</div>

---

## 30 秒看懂两大核心

1. **它解决什么真实痛点（零依赖 Windows 运行体）**：手握强大的云端 Gemini Agent，却因为没有公网 IP、不想长期为域名付费、又嫌 OAuth 连接器配置繁琐，导致它动不了本地 Windows 电脑一根手指头。**Gemini PC Core** 提供**极简三支柱、零第三方 `pip` 依赖**的原生运行体（`公网穿透 ⇄ 握手零信任总线 ⇄ 内置 Win32/UIA MCP 操控引擎`）：开机自动拉起免费公网通道、生成一段自带每入口故障切换的提示词直接粘贴给 Gemini，并可编译为单文件零密钥 `GeminiPCCore_Setup.exe`（安装包 `~214 KB`，原生 C# 托盘空闲内存 `≈23.3 MB` RSS）。
2. **它如何防止文档腐化与假绿（双坐标系代码图书馆 × 双向反早停验证循环）**：整个仓库由一套可直接复刻的[**双坐标系代码图书馆**](./docs/METHODOLOGY.md)（`本体论平面 × 信息熵平面 E1–E4`，AST `0` 断链自动验真）与**正向 4 阶段串行 ⇄ 多轮解耦并行双向验证循环**驱动，并以 **`F8` $\mathcal{V}_5$ 反早停律**硬性杜绝“拿沙盒通过冒充裸机可用”。

### 3 行快速命令

```powershell
# 1. 启动本地控制面与免费公网穿透级联（http://127.0.0.1:18095）
python run_core.py

# 2. 刷新双坐标系代码图书馆并执行 AST 0 断链核验
python -m library

# 3. 运行正向 4 阶段串行 ⇄ 多轮解耦并行验证并查看诚实 V5 账本
python -m verify --race-rounds 3
```

> 需要单文件桌面安装包？执行 `powershell -NoProfile -ExecutionPolicy Bypass -File build_installer.ps1` 即可编译零密钥 `dist\GeminiPCCore_Setup.exe`（`FORBIDDEN_COUNT = 0`，零 UAC，目标电脑缺失 Python 时自动拉取官方 Python 3.12 Embeddable 与 `cloudflared`）。

---

## 诚实 $\mathcal{V}_5$ 三阶验证状态（拒绝假绿）

依据形式化铁律 [`F8`](./library/entropy/E2_FORMAL_EQUATIONS.md)，低阶验证全绿**绝不允许**冒充高阶终端预期 `T`。机测最新快照写入 [`library/verification_report.json`](./library/verification_report.json)（`v1.5.6`）：

| 验证阶梯 | 客观机检范围与实测证据 | $\mathcal{V}_5$ 状态 | 反早停诚实说明 |
| :--- | :--- | :---: | :--- |
| **Tier 1 · 沙盒双向等价** | `17/17` 正向 4 阶段串行探针（`P01–P17`，含 `F9` 共存、`F10` 反事实 `W0–W6`、`F11` 掉线自愈/三步 UI、`F12` `M01–M23` 闭世界注册表与 `F13` Anti-Gresham 帕累托 `443⇄22` / 优雅收集窗 / 线上真实送达）⇄ `5/5` 并发竞态不变量（`R1–R5 × 3` 轮），`0` 偏差、`0` 反向传播故障 | **`T`** | `F7` 线性等价、`F9` 共存、`F10` 反事实、`F11` 严格三步自愈、`M01–M23` 注册表 + `PS01–PS06` 治理 + `CLIENT_SDK_VERSION == VERSION`（`F12`）、全线路 Fail-Closed `rhk_*` HMAC 续租、`CF-1`–`CF-7`、原子安装/PE 验活、双阶段邀请函⇄技能文档解耦与全链路双语安装/卸载已验真 |
| **Tier 2 · 真公网稳态驻留** | 真实双通道公网 HTTPS（`cloudflared` + Anti-Gresham 帕累托 `slot_0 = a.pinggy.io:443` + `slot_1 = localhost.run:22` 双槽 `ssh_backup`，`/health = 200`、`/admin = 403`）连续 `3` 次间隔采样 | **`SUSP`（离线 CI）** | **按 F8 分层契约解耦** —— 离线 CI 绝不擅自开公网隧道（`--start-line none`），静态文档诚实标 `SUSP`；需真公网复测时请显式运行 `python -m verify --include-live --dwell-samples 3`（单次实测快照见 `library/verification_report.json`） |
| **Tier 3 · 裸机无 Python 实机** | 未预装 Python 的干净 Windows 物理机双击 `Setup.exe` 走完外网冷启动闭环 | **`SUSP`** | **绝不提前标绿** —— 代码与沙盒模拟已闭环，异机纯裸机抽检仍待实测（`S5`，`terminal_expectation_v5 = "SUSP"`） |

---

## 核心差异对照（只陈述事实）

| 对比维度 | 通用内网穿透（`frp` / `ngrok` / `zrok`） | 独立 Windows MCP 服务端 | **Gemini PC Core** |
| :--- | :--- | :--- | :--- |
| **运行时依赖** | 单二进制（仅负责穿透，无握手与桌面操控） | 通常依赖 `uv`/`pip` 第三方包或 Node/`npx` | **0 第三方 `pip` 依赖**（纯 Python 标准库 + 原生 C# 托盘） |
| **端到端闭环** | 仅公网入口 | 仅本地操控引擎 | **三支柱合一**：5 通道级联穿透 + 握手总线 + 内置 Win32/UIA MCP |
| **零信任硬红线** | 依赖手工配置 | 通常默认本机完全可信 | **代码级锁死 `F3–F6`、`F12–F13`**：回环 6 重防 DNS Rebinding、公网管理面 `403`、未点连接绝不开公网（`--start-line none`）与物理一键断连（`disconnect-all`）、全线路无条件 Fail-Closed `rhk_*` HMAC-SHA256 `X-Core-Line-Renew` 隔离、原生 Agent 接入弹窗审计与持久化记录（替代刚性应用白名单）、`M01–M23`（31 文件）闭世界注册表、`FORBIDDEN_COUNT = 0` |
| **验证与诚实机制** | 常规单测/集成测试 | 单测或人工演示 | **双坐标系 AST 图书馆 + `F12` 防压缩漂移门禁 + 串行⇄并行双向等价 + $\mathcal{V}_5$ 反早停账本** |

---

## 六轴公网穿透阶梯 × 多重反事实动态排序（`F1` + `F10`）

严格将**固有六轴属性**（接入摩擦 `直连 ↔ 注册`、资金成本 `免费 ↔ 付费`、域名稳定性 `临时 ↔ 托管固定 ↔ 自有`）与**当前主机/网络/策略反事实可行性**（$\mathcal{V}_5 \in \{\mathbf{T}, \mathbf{SUSP}, \mathbf{F}\}$，跨 `W0–W6` 七异构世界防单机特例过拟合）正交解耦：冷启动秒连，高升级分通道就绪后按 `F1` 自动夺主，本机已备通道按 `F10` 零摩擦跃升：

| 穿透通道 | 冷启动分 (`S_cold`) | 升级分 (`S_upg`) | 域名与成本 | 隔离与合规特性 |
| :--- | :---: | :---: | :--- | :--- |
| **Cloudflare Quick** (`line_cloudflared.py`) | **6 / 6** | 4 / 6 | `$0` · 零注册随机临时域 | 公网管理面 `403`，外部 DoH/X.509 真实探活 |
| **Windows 内置 OpenSSH** (`line_ssh_backup.py`) | **6 / 6** | 3 / 6 | `$0` · 零注册帕累托双槽（`a.pinggy.io:443` 60分钟 ⇄ `localhost.run:22`） | 强钉 `StrictHostKeyChecking=yes`（KEX 零转发回退）+ 每槽 `sshtok_*` + 同级 `X-Core-Line-Renew` 双槽蛙跳 |
| **Tailscale Funnel** (`line_tailscale_funnel.py`) | 5 / 6 | **6 / 6 (11/12)** | `$0` · Google SSO 永久免费 `*.ts.net` | 就绪后自动夺主；无浏览器警告拦截页 |
| **ngrok Free** (`line_ngrok.py`) | 5 / 6 | 5 / 6 | `$0` · 免费托管静态子域 | `NGROK_AUTHTOKEN` 环境变量注入 |
| **自有域名反代** (`line_custom_domain.py`) | 3 / 6 | 6 / 6 | 自有永久域名 | 固定回环端口 `:18096` + 边缘 `cdtk_*` 鉴权头剥离 |

`ingress/line_*.py` 全部 5 条通道经 AST 静态校验实现**物理零互导**，删除任意子集均不破坏核心存活。

---

## 双坐标系代码图书馆导航

按你当前需要的阅读密度直接切入；完整可复刻方法论见 [`docs/METHODOLOGY.md`](./docs/METHODOLOGY.md)：

| 坐标平面 | 仓库入口 | 核心作用 |
| :--- | :--- | :--- |
| **坐标系 1 · Q1（灵魂与预期）** | [`library/LIBRARY_PPT.md`](./library/LIBRARY_PPT.md) | 软件灵魂四柱 + 5 页核心预期承诺（`S1–S5`） |
| **坐标系 1 · Q2（客观硬条件）** | [`library/DEPENDENCIES.md`](./library/DEPENDENCIES.md) | 协议红线、六轴 8 态全枚举表与开源 MCP 对照 |
| **坐标系 1 · Q3+Q4（分支与示波器）** | [`library/STRATEGIES_AND_METRICS.md`](./library/STRATEGIES_AND_METRICS.md) | 带反悔切枝触发器的 `Fork 1–4` + 反指标黑名单 |
| **坐标系 2 · E1–E4（四层信息熵）** | [`E1 宣传 PPT`](./library/entropy/E1_PITCH_PPT.md) · [`E2 形式化公式`](./library/entropy/E2_FORMAL_EQUATIONS.md) · [`E3 伪代码踩坑`](./library/entropy/E3_PSEUDOCODE_NOTES.md) · [`E4 源码地图`](./library/entropy/E4_PRODUCTION_CODE_MAP.md) | 30 秒故事 → `F1–F13` 硬规律 → 编号演进伪代码 `PS01–PS06` → `M01–M23` AST 零断链源码地图 |
| **闭世界编号模块注册表** | [`library/MODULE_REGISTRY.json`](./library/MODULE_REGISTRY.json) | `F12` 覆盖全部 31 个运行/UI/安装文件的闭世界双射注册表（`M01–M23`，含 `M21` 热调、`M22` `ApiHub`、`M23` `station/gpc_client.py`）+ 禁用漂移词门禁 |
| **非单调破盒开放问题** | [`library/OPEN_QUESTIONS.md`](./library/OPEN_QUESTIONS.md) | 当前待实测缺口（`Q1–Q2`）与已翻篇历史盒子 |

---

## CLI 与验证入口

支持零依赖可编辑安装（`pip install -e . --no-build-isolation`）或直接通过 `python -m` 运行：

| 命令入口 | 模块等效命令 | 用途 |
| :--- | :--- | :--- |
| `gemini-pc-core` | `python run_core.py` | 启动无头 CLI（`serve [--no-ui]` / `status` / `connect` / `disconnect` / `probe` / `prompt` / `line` / `tuning` / `topology` / `agent-log`）与本地回环控制面 |
| `gpc-distill` | `python -m library` | 刷新 `library/library.json` 并校验 AST `0` 断链 |
| `gpc-verify` | `python -m verify --race-rounds 3` | 运行双坐标系双向验证（加 `--include-live` 实测 Tier 2，加 `--json` 供 CI 机读） |

---

## 安全策略、贡献与许可

- **零信任安全红线（`F3–F6`、`F12–F13`）与漏洞披露**：详见 [`SECURITY.md`](./SECURITY.md)，严禁在公开 Issue 中披露未修复漏洞。
- **参与贡献**：详见 [`CONTRIBUTING.md`](./CONTRIBUTING.md)，遵循双坐标系同步、双向验证与反早停纪律。
- **变更记录**：详见 [`CHANGELOG.md`](./CHANGELOG.md)。
- **开源协议**：采用 [MIT License](./LICENSE)。
