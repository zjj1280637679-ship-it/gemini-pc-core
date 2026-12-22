<div align="center">

# Gemini PC Core

**三步把本地 Windows 电脑连给云端 Gemini —— 零第三方 `pip` 依赖，轻巧克制。**

[English](./README.md) · **简体中文**

[![最新发布](https://img.shields.io/github/v/release/zjj1280637679-ship-it/gemini-pc-core?style=flat-square&color=D96B27&label=%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC)](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest)
[![Windows CI](https://github.com/zjj1280637679-ship-it/gemini-pc-core/actions/workflows/ci.yml/badge.svg)](https://github.com/zjj1280637679-ship-it/gemini-pc-core/actions/workflows/ci.yml)
![Python >= 3.10](https://img.shields.io/badge/python-%3E%3D3.10-1F2328?style=flat-square)
![零第三方依赖](https://img.shields.io/badge/pip%20dependencies-0%20(stdlib%20only)-1F7A52?style=flat-square)
![支持系统: Windows](https://img.shields.io/badge/platform-Windows%2010%2F11-265978?style=flat-square)
![开源协议: MIT](https://img.shields.io/badge/license-MIT-D96B27?style=flat-square)

<br/>

![Gemini PC Core 架构概览](./assets/architecture_hero.svg)

</div>

---

## 下载正式安装包（GitHub Releases）

每个正式版本均由 GitHub Actions 在 `windows-latest` 上通过全量测试后自动打包并附带 SHA-256 校验文件：

- **[打开 GitHub Releases 正式发布页](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest)**
- **推荐大多数 Windows 用户直接下载**：[**`GeminiPCCore_Setup.exe`**](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest/download/GeminiPCCore_Setup.exe)（约 `430 KB` 单文件安装程序，无需管理员权限；若本机缺少 Python 3.10+ 会自动拉取官方嵌入式 Python 3.12）。
- **校验文件完整性**：可对照 [**`SHA256SUMS.txt`**](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest/download/SHA256SUMS.txt) 核对哈希，或在命令行运行 `.\GeminiPCCore_Setup.exe --verify-only`。

---

> **使用前的小提醒**：点击**「连接」**并把邀请函发给云端 AI 后，持有当前有效访问密钥的一方可以在你的当前 Windows 用户权限下查看窗口、读写文件或执行命令。
> - **默认不自启、不擅自联网**：程序不添加开机自启，启动后也只在本机静默待命（`127.0.0.1:18095`），只有你主动点击**「连接」**才会开放公网入口。
> - **随时一键断开并换密钥**：点击**「断开公网」**会立即关闭所有公网通道；默认自动模式下还会同步更换本地访问密钥，让旧对话里的邀请函立刻失效（也可在高级参数里切换为手动模式，随时手动更换）。
> - **本地留痕可追溯**：云端代理首次接入时会有温和的右下角桌面提醒，且每一次工具调用和文件传输都会在本地留下脱敏操作记录，方便事后随时查阅。

---

## 三步上手

1. **安装** — 前往 [Releases 页面](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest) 下载并运行 [`GeminiPCCore_Setup.exe`](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest/download/GeminiPCCore_Setup.exe)。
2. **连接** — 通过桌面快捷方式或系统托盘打开本地控制台，点击**「一键连接公网」**获取临时公网入口。
3. **复制邀请函** — 点击**「复制邀请函给 Gemini」**，直接粘贴到云端 Gemini 对话中即可开始协助；用完点击**「断开公网」**。

### 本地电脑与网页操控能力（共 15 项工具，零第三方 `pip` 依赖）

程序内置纯 Python 标准库实现的本地 MCP 服务（无需安装 Node.js、Playwright、Pillow 或任何第三方 `pip` 包），完整覆盖电脑控制与网页控制 **15 项能力**：

1. **内置原生 Windows 兜底层（13 项工具，开箱即用零外部配置）**：

| 工具 | 作用 |
| :--- | :--- |
| `Info` | 获取系统概览、屏幕分辨率、前台窗口，以及可选多屏 DPI、CPU/内存/磁盘、监听端口、进程列表与本地 `agy` 状态 |
| `Observe` | 查看可见桌面窗口并返回单调观测序号；支持按需获取零依赖无遮挡 PNG 截图（窗口或区域）与 `.NET UIA` 控件树 |
| `FileRead` / `FileEdit` / `FileWrite` | 读取文件、执行单处/多块精确文本编辑（自动保留原编码与 CRLF/LF 换行）或原子写入，每次改动自动保存预写快照 |
| `FileSearch` | 支持文件通配符查找（`files`）、正文正则/字面搜索（`text`）与代码符号索引（`symbols`） |
| `Rollback` | 查看、撤销或清空由 `FileWrite`、`FileEdit`、`Batch` 自动保存的预写文件快照 |
| `FileTransfer` | 大文件分片上传、断点续传下载与 SHA-256 校验 |
| `Shell` / `ShellTask` / `ShellTaskKill` | 支持同步命令执行与后台长耗时异步任务（Windows Job Object 整棵进程树清理 + 增量输出轮询） |
| `Act` | 窗口切换、启动应用、鼠标点击/拖拽/滚轮、Unicode 输入与快捷键、剪贴板读写、窗口等待，以及带 15 秒自动释放看门狗的按住操作（断开公网时同步释放） |
| `Batch` | 单次往返顺序执行最多 20 个步骤，并支持失败自动回滚本批文件改动（`auto_rollback`） |

2. **进阶路线：连接本地 Antigravity CLI（`AgyDelegate`）**：
   - 若本机已安装 **Antigravity CLI（`agy`）**，云端 Gemini 可通过 `AgyDelegate`（`status` / `start` / `poll` / `list` / `cancel`）将复杂多步工程、进阶桌面自动化或浏览器工作流异步委派给本地 `agy`，直接复用你本机已装好的插件与技能，无需在内核里重复堆砌功能。
   - 默认不放行跳过权限确认参数，仅可在本地高级参数里手动显式开启。

3. **双轨网页控制（`Browser` 工具：直接远程调试兜底 + 专属轻量 MV3 浏览器扩展）**：
   - **直接远程调试（零扩展兜底）**：使用纯标准库 RFC 6455 WebSocket 直连隔离配置的 Chrome/Edge 远程调试端口（默认 `9246`，`Browser(op="launch", route="cdp")`），不干扰个人浏览器配置；支持页面语义快照（`e1`/`e2` 句柄）、正文/链接/表格提取、原生 JPEG 截图、点击/输入/滚动、JS 执行与原始 CDP 指令。
   - **专属轻量 MV3 浏览器扩展（进阶路线）**：在 Chrome/Edge 扩展页（`chrome://extensions` → 加载已解压的扩展程序）加载安装包自带的 `browser_extension/` 目录（`%LOCALAPPDATA%\GeminiPCCore\app\browser_extension`），运行 `python run_core.py browser-token` 获取独立本地配对令牌后即可直接操控真实已登录标签页；默认采用「蓝色标签组（`Gemini Core`）」精准授权 + 静默 DOM 模式（无调试器黄条），按需开启 CDP 深度调试，并可随时一键「暂停远程操控」。
   - **网页安全防护**：双路线共用三层 SSRF 防护（默认屏蔽非 `http/https` 协议、云元数据 IP、控制面端口与本机/内网地址）及零权重网页文本隔离信封。

---

## 公网通道说明（免注册 vs. 注册免费）

按**「免注册 / 需注册」×「免费 / 收费」**划分，目前已完成**「免注册 + 免费」**与**「注册 + 免费」**两个象限，并遵循一个简单原则：

> **免注册通道做自动兜底，已注册通道直接单线直连、不叠加多余路由。**  
> 因为用不了的服务本来就注册不上——既然你已经完成注册和配置，就等于已经亲自选好了路，程序直接走这一条稳定固定域名即可，不再画蛇添足地叠加随机隧道或第三方中继。

| 象限 | 通道方式 | 当前状态 | 简要说明 |
| :--- | :--- | :--- | :--- |
| **免注册 · 免费** | **Cloudflare 临时隧道** | 已支持 | 无需注册账号，点击连接即生成临时随机 HTTPS 地址。 |
| **免注册 · 免费** | **Windows 内置 OpenSSH 备选** | 已支持 | 利用系统自带 `ssh.exe` 作为免注册路径的自动备选（`a.pinggy.io` / `localhost.run`）。*温馨提示：第三方免费中继会在中继端解密流量，虽然与主密钥隔离并使用短期临时凭据，仍建议敏感操作优先改用直连或注册固定域。* |
| **注册 · 免费** | **Tailscale Funnel** | 已支持（单线直连） | 用已有 Google 账号免费登录即可获得永久不变的 `*.ts.net` HTTPS 域名，无浏览器拦截页，适合轻量常驻。 |
| **注册 · 免费** | **Microsoft Dev Tunnels** | 已支持（单线直连） | 微软或 GitHub 账号免费登录（免信用卡、免 VS Code、免 VPN 驱动），免费提供 **5 GB/月** 流量与最多 10 条持久 `*.devtunnels.ms` 域名，自动跳过反钓鱼提示页。 |
| **注册 · 免费** | **zrok（OpenZiti 开源）** | 已支持（单线直连） | 邮箱免费注册免信用卡，提供 **5 GB/天（约 150 GB/月）** 免费额度，支持永久固定共享域，最适合大文件传输；同时兼容 zrok v1/v2 并自动跳过提示页。 |
| **注册 · 免费** | **ngrok 免费版** | 已支持（单线直连） | 免费账号赠送 1 个永久静态域名（`*.ngrok-free.app/.dev`），自动处理浏览器提示页；免费月额度为 **1 GB 流量 / 20,000 次请求**（最多 3 并发），适合轻度使用。 |
| **进阶 / 自有域名** | **自定义域名 / Cloudflare 固定隧道** | 可选支持 | 适合已有自有 HTTPS 域名与反代（Caddy / Nginx / Frp / Cloudflare Named Tunnel）的用户，同样单线直连。 |

---

## 从源码运行与命令行用法

只需 Windows 与 Python 3.10+，无需安装任何第三方依赖：

```powershell
# 1. 启动本地控制服务（仅本机回环待命，不会自动开放公网）
python run_core.py

# 2. 通过一次性安全票据打开本地网页控制台
python run_core.py open

# 3. 也可全程使用纯命令行控制（完全脱离浏览器界面）
python run_core.py status
python run_core.py connect
python run_core.py disconnect
python run_core.py rotate-key
python run_core.py browser-token
python run_core.py agent-log
```

如需本地打包单文件安装包：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build_installer.ps1
```

打包完成后会在 `dist\` 生成 `GeminiPCCore_Setup.exe`、`GeminiPCCore_Installer.zip` 与 `Install_GeminiPCCore.ps1`（打包前自动校验不包含任何本机运行状态或密钥文件）。

---

## 测试范围与边界说明

- **自动化流水线（`windows-latest`）**：每次发布前自动运行前端语法检查、文档与模块一致性检查、串行与并发行为测试、全量单元测试，以及单文件打包与自检，全部通过后才由流水线自动发布至 [Releases 页面](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest)。
- **诚实的测试边界**：自动化流水线在离线沙盒内执行，不会擅自开启真实公网隧道，且云端运行环境已预装 Python；真实公网长期驻留与“零预装 Python 干净电脑”冷安装体验需要真机抽检，欢迎在使用中反馈问题。

---

## 更多文档与协议

- **正式版下载**：[GitHub Releases](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest)
- **安全说明与漏洞反馈**：[`SECURITY.md`](./SECURITY.md)
- **更新日志**：[`CHANGELOG.md`](./CHANGELOG.md)
- **参与贡献**：[`CONTRIBUTING.md`](./CONTRIBUTING.md)
- **工程设计与内部文档**：[`docs/INDEX.md`](./docs/INDEX.md) · [`docs/METHODOLOGY.md`](./docs/METHODOLOGY.md)
- **开源协议**：[MIT License](./LICENSE)
