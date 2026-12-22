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
- **推荐大多数 Windows 用户直接下载**：[**`GeminiPCCore_Setup.exe`**](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest/download/GeminiPCCore_Setup.exe)（约 `345 KB` 单文件安装程序，无需管理员权限；若本机缺少 Python 3.10+ 会自动拉取官方嵌入式 Python 3.12）。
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

### 内置 Windows 操控能力

程序内置纯 Python 标准库实现的本地 MCP 服务（无需额外安装 Node.js 或第三方包），提供 8 项基础能力：

| 工具 | 作用 |
| :--- | :--- |
| `Info` | 获取系统概览、屏幕分辨率、前台窗口与当前目录 |
| `Observe` | 查看当前可见的桌面窗口列表 |
| `FileRead` / `FileWrite` / `FileSearch` | 读取、写入与搜索本地文件（自动保护程序自身配置、密钥与安装目录） |
| `FileTransfer` | 大文件分片上传、断点续传下载与 SHA-256 校验 |
| `Shell` | 带超时保护的本地 PowerShell 命令执行 |
| `Act` | 基础桌面窗口与操作交互 |

---

## 当前公网通道定位（如实说明）

按**「免注册 / 需注册」×「免费 / 收费」**四个象限划分，目前本项目**只重点打磨了「免注册 + 免费直连」这一个象限**，其余象限尚未作为正式方案完整设计：

| 通道方式 | 当前状态 | 简要说明 |
| :--- | :--- | :--- |
| **Cloudflare 临时隧道** | 已支持（免注册、免费） | 自动生成随机临时 HTTPS 地址，无需注册账号。 |
| **Windows 内置 OpenSSH 备选** | 已支持（免注册、免费） | 借助系统自带 `ssh.exe` 连接第三方免费中继（如 `a.pinggy.io` / `localhost.run`）。*温馨提示：第三方免费中继会在中继端解密流量，虽然与主密钥分离并使用短期临时凭据，仍建议涉及敏感操作时优先使用直连通道或在用完后立刻断开。* |
| **需注册 / 付费 / 自有域名通道** | 实验性 / 待后续设计 | 仓库中预留了 Tailscale、ngrok 与自有域名接口，目前仅作探索与预留，并非当前主推路径。 |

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
