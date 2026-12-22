<div align="center">

# Gemini PC Core

**Connect cloud Gemini Agents to your local Windows PC in three simple steps — zero third-party `pip` dependencies.**

**English** · [简体中文](./README.zh-CN.md)

[![Latest Release](https://img.shields.io/github/v/release/zjj1280637679-ship-it/gemini-pc-core?style=flat-square&color=D96B27)](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest)
[![Windows CI](https://github.com/zjj1280637679-ship-it/gemini-pc-core/actions/workflows/ci.yml/badge.svg)](https://github.com/zjj1280637679-ship-it/gemini-pc-core/actions/workflows/ci.yml)
![Python >= 3.10](https://img.shields.io/badge/python-%3E%3D3.10-1F2328?style=flat-square)
![Zero pip Dependencies](https://img.shields.io/badge/pip%20dependencies-0%20(stdlib%20only)-1F7A52?style=flat-square)
![Platform: Windows](https://img.shields.io/badge/platform-Windows%2010%2F11-265978?style=flat-square)
![License: MIT](https://img.shields.io/badge/license-MIT-D96B27?style=flat-square)

<br/>

![Gemini PC Core Overview](./assets/architecture_hero.svg)

</div>

---

## Download Official Release

Every release is automatically tested and packaged by GitHub Actions on `windows-latest` with SHA-256 checksums:

- **[Open GitHub Releases Page (Latest)](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest)**
- **Recommended for most Windows users**: Download [**`GeminiPCCore_Setup.exe`**](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest/download/GeminiPCCore_Setup.exe) (`~430 KB`, single-file installer, no admin/UAC prompt; automatically downloads official embedded Python 3.12 if Python 3.10+ is missing).
- **Verify integrity**: Compare against [**`SHA256SUMS.txt`**](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest/download/SHA256SUMS.txt) or run `.\GeminiPCCore_Setup.exe --verify-only`.

---

> **Security & Permissions Notice**: Once you click **Connect** and share the invitation with a cloud AI agent, anyone holding that active access key can observe windows, read or write files, and run commands under your current Windows user account.
> - **Local standby by default**: Installing or starting the app does **not** set up boot autostart and does **not** open any public tunnel until you click **Connect**.
> - **One-click cutoff & key rotation**: Clicking **Disconnect** immediately closes all public tunnels and automatically rotates your local access key (configurable to manual mode in Advanced Settings).
> - **Full local activity log**: Every connection, tool call, and file transfer is recorded locally with redacted summaries so you can review what happened at any time.

---

## How It Works (3 Steps)

1. **Install** — Download and run [`GeminiPCCore_Setup.exe`](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest/download/GeminiPCCore_Setup.exe) from the [Releases page](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest).
2. **Connect** — Open the local control panel from the Desktop icon or system tray and click **Connect** to open a temporary public endpoint.
3. **Copy Invitation** — Click **Copy Invitation for Gemini** and paste it into your cloud Gemini chat. When finished, click **Disconnect**.

### PC & Browser Control Capabilities (15 Tools, Zero `pip` Dependencies)

Gemini PC Core includes a self-contained local MCP server (Python standard library only — no Node.js, Playwright, Pillow, or external `pip` packages) exposing **15 tools** across PC Control and Browser Control:

1. **Built-in Native Windows Fallback (13 tools, zero external setup)**:

| Tool | Purpose |
| :--- | :--- |
| `Info` | System summary, screen size, foreground window, plus optional multi-monitor DPI, CPU/RAM/disk resources, listening TCP ports, processes, and local `agy` status |
| `Observe` | Visible desktop windows with monotonic `obs_epoch`, optional occlusion-safe zero-dependency PNG screenshots (`PrintWindow` / screen crop), and on-demand `.NET UIA` accessibility trees |
| `FileRead` / `FileEdit` / `FileWrite` | Read files, apply exact single/multi-block text edits (preserving encoding and CRLF/LF), or write files atomically — every edit/write automatically captures a pre-write snapshot |
| `FileSearch` | Glob file listing (`files`), regex/literal content grep (`text`), and Python AST / regex symbol indexing (`symbols`) |
| `Rollback` | List, undo, or clear pre-write atomic file snapshots captured by `FileWrite`, `FileEdit`, and `Batch` |
| `FileTransfer` | Chunked large-file upload and resumable download with SHA-256 verification |
| `Shell` / `ShellTask` / `ShellTaskKill` | Run bounded synchronous PowerShell commands or long background tasks with Windows Job Object process-tree cleanup and incremental output polling |
| `Act` | Window focus, app launch (`shell=False`), mouse clicks/drags/wheel, Unicode typing/hotkeys, clipboard read/write, window wait, and watchdog-guarded latches (auto-released within 15s and on Disconnect) |
| `Batch` | Execute up to 20 sequential tool steps in one round-trip with optional transactional `auto_rollback` on failure |

2. **Optional Local Antigravity CLI Route (`AgyDelegate`)**:
   - If you have the **Antigravity CLI (`agy`)** installed locally, cloud Gemini can call `AgyDelegate` (`status` / `start` / `poll` / `list` / `cancel`) to delegate complex multi-step engineering, desktop automation, or browser tasks directly to your local `agy` agent — reusing all plugins and skills you already installed locally without duplicating them inside Gemini PC Core.
   - Local safety guard: skipping permissions is blocked by default and can only be unlocked explicitly in local Advanced Settings.

3. **Dual-Route Browser Control (`Browser` tool — Direct CDP Fallback + Dedicated MV3 Extension)**:
   - **Direct Remote Debugging (Zero Extension Fallback)**: Uses a pure-stdlib RFC 6455 WebSocket client to drive an isolated Chrome/Edge profile on port `9246` (`Browser(op="launch", route="cdp")`) without touching your personal browser profile. Supports semantic DOM snapshots (`e1`/`e2` refs), text/link/table extraction, native JPEG screenshots, clicks/typing/scrolling, JS evaluation, and raw CDP commands.
   - **Dedicated MV3 Extension (Real Logged-in Browser Route)**: Load the bundled `browser_extension/` folder (`%LOCALAPPDATA%\GeminiPCCore\app\browser_extension`) in Chrome or Edge (`chrome://extensions` → Load unpacked), get your local pairing token via `python run_core.py browser-token`, and authorize specific tabs via the **"Gemini Core" Blue Tab Group** (silent DOM mode by default with zero debugger banner, opt-in On-Demand CDP, and a 1-click Pause button).
   - **Built-in Web Safety**: Both routes enforce a 3-layer SSRF guard (blocking non-HTTP/HTTPS schemes, cloud metadata IPs, core control ports, and private/loopback URLs by default) and isolate web text inside zero-instruction-weight envelopes.

---

## Connection Routes (No-Signup Free vs. Free Signup)

Public tunneling spans **(no signup vs. free signup) × (free vs. paid)**. Gemini PC Core supports both **No-Signup + Free** and **Free Signup + Fixed Domain**, following one simple rule:

> **Automatic fallback is used *only* for no-signup routes; registered routes connect directly as a single line with zero extra routing.**  
> If a service cannot work on your network, you would not be able to register and set it up in the first place. Once you sign in or configure it, you have already chosen your route—so Gemini PC Core connects straight over that stable domain without stacking redundant fallback tunnels or third-party relays.

| Quadrant | Route | Status | Notes |
| :--- | :--- | :--- | :--- |
| **No Signup · Free** | **Cloudflare Quick Tunnel** | Supported | Temporary random HTTPS URL with zero account required. |
| **No Signup · Free** | **Built-in OpenSSH Fallback** | Supported | Uses Windows' built-in `ssh.exe` (`a.pinggy.io` / `localhost.run`) as automatic fallback for the no-signup path. *Note: free public relays terminate TLS at the relay server; separate temporary credentials are used, and sensitive tasks are better run over a direct or registered fixed route.* |
| **Free Signup · Free** | **Tailscale Funnel** | Supported (single line) | Free personal tier (Google sign-in supported) gives a permanent `*.ts.net` HTTPS domain with zero interstitial page; great for lightweight everyday control. |
| **Free Signup · Free** | **Microsoft Dev Tunnels** | Supported (single line) | Free with a Microsoft or GitHub account (no credit card, no VS Code or VPN driver required): **5 GB/month** free bandwidth, up to 10 persistent `*.devtunnels.ms` URLs, automatic anti-phishing header bypass. |
| **Free Signup · Free** | **zrok (OpenZiti Open Source)** | Supported (single line) | Free email signup (no credit card) with **5 GB/day (~150 GB/month)** free bandwidth and persistent shares—best for large file transfers; supports both zrok v1 and v2 with automatic interstitial bypass. |
| **Free Signup · Free** | **ngrok Free** | Supported (single line) | Includes 1 permanent static domain (`*.ngrok-free.app/.dev`) with automatic browser-warning bypass; free monthly quota is **1 GB bandwidth / 20,000 requests** (up to 3 concurrent agents), best for light usage. |
| **Advanced / Own Domain** | **Custom Domain / Cloudflare Named** | Optional | Point your own HTTPS reverse proxy (Caddy / Nginx / Frp / Cloudflare Named Tunnel) to a fixed local port; also single-line direct. |

---

## Run from Source / CLI

No third-party Python packages are required (`Python >= 3.10` on Windows):

```powershell
# 1. Start the local control service in standby mode (loopback-only; does NOT open public tunnels)
python run_core.py

# 2. Open the local Web UI with a single-use authentication ticket
python run_core.py open

# 3. Or control everything headlessly from the terminal
python run_core.py status
python run_core.py connect
python run_core.py disconnect
python run_core.py rotate-key
python run_core.py browser-token
python run_core.py agent-log
```

To build the single-file Windows installer locally:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build_installer.ps1
```

Outputs `dist\GeminiPCCore_Setup.exe`, `dist\GeminiPCCore_Installer.zip`, and `dist\Install_GeminiPCCore.ps1` (verified clean of local state and secrets before packaging).

---

## Verification & Honest Boundaries

- **Automated CI (`windows-latest`)**: Every release tag runs frontend syntax checks, documentation/module consistency checks, serial vs. concurrent behavior checks, the full automated unit test suite, and installer build + self-verification before publishing artifacts automatically on [Releases](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest).
- **What automated CI does *not* claim**: CI runs offline without opening unsolicited live public tunnels, and GitHub Actions runners already have Python installed. Real-world public tunnel stability and fresh bare-metal Windows machines without Python are tested separately and welcome community feedback.

---

## Documentation & Policies

- **Releases & Downloads**: [GitHub Releases](https://github.com/zjj1280637679-ship-it/gemini-pc-core/releases/latest)
- **Security Model & Responsible Disclosure**: [`SECURITY.md`](./SECURITY.md)
- **Changelog**: [`CHANGELOG.md`](./CHANGELOG.md)
- **Contributing**: [`CONTRIBUTING.md`](./CONTRIBUTING.md)
- **Architecture & Engineering Notes**: [`docs/INDEX.md`](./docs/INDEX.md) · [`docs/METHODOLOGY.md`](./docs/METHODOLOGY.md)
- **License**: [MIT License](./LICENSE)
