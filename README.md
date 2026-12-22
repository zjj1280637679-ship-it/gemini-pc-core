<div align="center">

# Gemini PC Core

**Connect cloud Gemini Agents to your local Windows desktop with one self-contained prompt and free public ingress — zero `pip` dependencies, zero fake-green tests.**

**English** · [简体中文](./README.zh-CN.md)

![Python >= 3.10](https://img.shields.io/badge/python-%3E%3D3.10-1F2328?style=flat-square)
![Zero Dependencies](https://img.shields.io/badge/pip%20dependencies-0%20(stdlib%20only)-1F7A52?style=flat-square)
![V5 Anti-Early-Stop](https://img.shields.io/badge/V5%20ledger-honest%20SUSP-B4690E?style=flat-square)
![License: MIT](https://img.shields.io/badge/license-MIT-D96B27?style=flat-square)

<br/>

![Gemini PC Core Dual-Coordinate Architecture and Anti-Early-Stop Verification Loop](./assets/architecture_hero.svg)

</div>

---

## 30-Second Overview: Two Core Pillars

1. **The Pain It Solves (Zero-Dependency Windows Runtime)**: You have a capable cloud Gemini Agent, yet it cannot touch a single window or file on your Windows PC without paid domains, OAuth connector boilerplate, or fragile local stacks. **Gemini PC Core** packages a **3-pillar, zero-`pip`-dependency runtime** (`Public Ingress ⇄ Handshake Zero-Trust Bus ⇄ Built-in Win32/UIA MCP Station`) that launches free public tunnels, generates a single copy-paste sandbox prompt with per-endpoint failover, and ships as a single zero-secret `GeminiPCCore_Setup.exe` (`~214 KB` installer, native C# tray idle `≈23.3 MB` RSS).
2. **How It Is Engineered (Dual-Coordinate Library × Bidirectional Anti-Early-Stop Loop)**: Instead of letting docs rot and unit tests lie, the entire repository is governed by a [**Dual-Coordinate Code Library**](./docs/METHODOLOGY.md) (`Ontology Plane × Entropy Plane E1–E4` with AST `0`-broken-anchor verification) paired with a **Forward 4-Stage Serial ⇄ Multi-Round Decoupled Parallel Verification Loop** and the **`F8` $\mathcal{V}_5$ Anti-Early-Stop Law**.

### Quick Start (3 Commands)

```powershell
# 1. Start the local control plane & free public ingress cascade (http://127.0.0.1:18095)
python run_core.py

# 2. Distill the Dual-Coordinate Code Library & verify 0 broken AST anchors
python -m library

# 3. Run Forward Serial ⇄ Multi-Round Parallel verification & inspect the honest V5 ledger
python -m verify --race-rounds 3
```

> Prefer a single-file desktop installer? Run `powershell -NoProfile -ExecutionPolicy Bypass -File build_installer.ps1` to compile `dist\GeminiPCCore_Setup.exe` (`FORBIDDEN_COUNT = 0`, zero UAC, auto-bootstraps official Python 3.12 Embeddable + `cloudflared` when absent).

---

## Honest $\mathcal{V}_5$ Verification Status (No Fake Green)

Per Formal Law [`F8`](./library/entropy/E2_FORMAL_EQUATIONS.md), low-tier passes **never** masquerade as terminal user truth. Live machine output is recorded in [`library/verification_report.json`](./library/verification_report.json) (`v1.5.6`):

| Verification Tier | Scope & Objective Evidence | $\mathcal{V}_5$ State | Anti-Early-Stop Note |
| :--- | :--- | :---: | :--- |
| **Tier 1 · Sandbox Bidir** | `17/17` Forward 4-Stage Serial probes (`P01–P17`, incl. `F9` coexistence, `F10` `W0–W6` counterfactuals, `F11` auto-reconnect / 3-step UI, `F12` closed-world `M01–M23` registry & `F13` Anti-Gresham Pareto `443⇄22` / graceful settling / wire-truth delivery) ⇄ `5/5` Parallel Race Invariants (`R1–R5 × 3` rounds), `0` mismatches, `0` backprop faults | **`T`** | Linearizability (`F7`), coexistence (`F9`), counterfactuals (`F10`), self-healing 3-step UI (`F11`), `M01–M23` registry + `PS01–PS06` governance + `CLIENT_SDK_VERSION == VERSION` (`F12`), Fail-Closed `rhk_*` HMAC renewal, `CF-1`–`CF-7`, atomic installer/PE executability, two-stage invitation⇄skill_doc decoupling & bilingual installer/uninstaller verified |
| **Tier 2 · Live Public Dwell** | Real dual-channel public HTTPS (`cloudflared` + Anti-Gresham Pareto `slot_0 = a.pinggy.io:443` + `slot_1 = localhost.run:22` dual-slot `ssh_backup`, `/health = 200`, `/admin = 403`) across `3` spaced dwell samples | **`SUSP` (offline CI)** | **Decoupled per F8** — offline CI never opens unsolicited public tunnels (`--start-line none`), so static docs honestly record `SUSP`. Run `python -m verify --include-live --dwell-samples 3` to perform live Tier 2 verification on demand (latest snapshot lives in `library/verification_report.json`) |
| **Tier 3 · Bare Windows** | Clean Windows machine with **no preinstalled Python** executing `Setup.exe` cold bootstrap over public internet | **`SUSP`** | **Intentionally NOT marked green** — code & sandbox simulated; physical bare-metal check still pending (`S5`, `terminal_expectation_v5 = "SUSP"`) |

---

## Why Gemini PC Core (Factual Comparison)

| Dimension | Generic Tunnel Tools (`frp` / `ngrok` / `zrok`) | Standalone Windows MCP Servers | **Gemini PC Core** |
| :--- | :--- | :--- | :--- |
| **Runtime Dependencies** | Single binary (tunnel only, no MCP or prompt handshake) | Usually requires `uv`/`pip` packages or Node/`npx` | **0 third-party `pip` deps** (Python stdlib + native C# tray) |
| **End-to-End Scope** | Public ingress only | Local desktop control only | **All 3 pillars unified**: 5-line ingress cascade + handshake bus + built-in Win32/UIA MCP |
| **Zero-Trust Boundaries** | Varies by configuration | Typically assumes trusted local host | **Hard-coded `F3–F6`, `F12–F13`**: 6-check loopback anti-DNS-Rebinding, public admin `403`, zero unsolicited autoconnect (`--start-line none`) + physical one-click `disconnect-all`, unconditional Fail-Closed `rhk_*` HMAC-SHA256 `X-Core-Line-Renew` relay isolation, native Agent-Entry popup audit & access log sovereignty (replacing rigid app whitelists), closed-world `M01–M23` registry (31 files), `FORBIDDEN_COUNT = 0` |
| **Verification & Honesty** | Standard unit/integration tests | Unit tests or manual demos | **Dual-Coordinate AST library + `F12` anti-compaction-drift gate + Serial ⇄ Parallel equivalence + $\mathcal{V}_5$ Anti-Early-Stop ledger** |

---

## Six-Axis Public Ingress Ladder × Multi-Counterfactual Ranking (`F1` + `F10`)

We strictly separate **intrinsic onboarding friction** (*direct vs. registration*), **monetary cost** (*$0 vs. paid*), and **domain stability** (*ephemeral vs. hosted static vs. custom*) from **counterfactual host/network/policy feasibility** ($\mathcal{V}_5 \in \{\mathbf{T}, \mathbf{SUSP}, \mathbf{F}\}$ across `W0–W6` heterogeneous worlds, preventing single-machine overfitting). Cold start connects in seconds; higher-stability lines auto-promote as primary (`F1`), while already-ready lines leapfrog unconfigured ones (`F10`):

| Ingress Line | Cold Score (`S_cold`) | Upgrade Score (`S_upg`) | Domain & Cost | Isolation & Compliance |
| :--- | :---: | :---: | :--- | :--- |
| **Cloudflare Quick** (`line_cloudflared.py`) | **6 / 6** | 4 / 6 | `$0` · zero-signup ephemeral | Public admin `403`, active DoH/X.509 readiness probe |
| **Windows Built-in OpenSSH** (`line_ssh_backup.py`) | **6 / 6** | 3 / 6 | `$0` · zero-signup Pareto dual-slot (`a.pinggy.io:443` 60m ⇄ `localhost.run:22`) | Pinned `StrictHostKeyChecking=yes` (zero-forward KEX fallback) + per-slot `sshtok_*` + same-tier `X-Core-Line-Renew` leapfrog |
| **Tailscale Funnel** (`line_tailscale_funnel.py`) | 5 / 6 | **6 / 6 (11/12)** | `$0` · Google SSO permanent `*.ts.net` | Auto-promotes to primary when ready; zero warning interstitial |
| **ngrok Free** (`line_ngrok.py`) | 5 / 6 | 5 / 6 | `$0` · free static domain | `NGROK_AUTHTOKEN` env-only injection |
| **Custom Domain** (`line_custom_domain.py`) | 3 / 6 | 6 / 6 | Self-owned domain | Fixed loopback `:18096` + stripped `cdtk_*` edge header |

All 5 lines in `ingress/line_*.py` are **physically AST-isolated** (zero cross-imports; deleting any subset leaves the core alive).

---

## Dual-Coordinate Code Library Map

Explore the codebase at the exact density you need — read [`docs/METHODOLOGY.md`](./docs/METHODOLOGY.md) for the complete standalone guide:

| Plane | Entry Point | Purpose |
| :--- | :--- | :--- |
| **Coord 1 · Q1 (Soul & Pitch)** | [`library/LIBRARY_PPT.md`](./library/LIBRARY_PPT.md) | 4 Soul Pillars + 5 non-negotiable user promises (`S1–S5`) |
| **Coord 1 · Q2 (Hard Substrate)** | [`library/DEPENDENCIES.md`](./library/DEPENDENCIES.md) | Protocol limits, 6-axis 8-state matrix, open-source MCP survey |
| **Coord 1 · Q3+Q4 (Forks & Metrics)** | [`library/STRATEGIES_AND_METRICS.md`](./library/STRATEGIES_AND_METRICS.md) | Reversible `Fork 1–4` with rollback triggers + Anti-Metrics blacklist |
| **Coord 2 · E1–E4 (Entropy Levels)** | [`library/entropy/E1_PITCH_PPT.md`](./library/entropy/E1_PITCH_PPT.md) · [`E2`](./library/entropy/E2_FORMAL_EQUATIONS.md) · [`E3`](./library/entropy/E3_PSEUDOCODE_NOTES.md) · [`E4`](./library/entropy/E4_PRODUCTION_CODE_MAP.md) | 30s pitch → `F1–F13` formal laws → versioned `PS01–PS06` pseudocode → `M01–M23` AST code map |
| **Closed-World Module Registry** | [`library/MODULE_REGISTRY.json`](./library/MODULE_REGISTRY.json) | `F12` bijection over all 31 runtime/UI/installer files (`M01–M23`, incl. `M21` hot-tuning, `M22` `ApiHub`, `M23` `station/gpc_client.py`) + forbidden drift symbol gate |
| **Non-Monotonic Open Questions** | [`library/OPEN_QUESTIONS.md`](./library/OPEN_QUESTIONS.md) | Unresolved real-world gaps (`Q1–Q2`) & superseded historical boxes |

---

## CLI & Verification Entrypoints

After installing in editable mode (`pip install -e . --no-build-isolation` — still **0 external dependencies**) or running directly via `python -m`:

| Command | Equivalent | Description |
| :--- | :--- | :--- |
| `gemini-pc-core` | `python run_core.py` | Launch headless CLI (`serve [--no-ui]`, `status`, `connect`, `disconnect`, `probe`, `prompt`, `line`, `tuning`, `topology`, `agent-log`) & loopback control panel |
| `gpc-distill` | `python -m library` | Refresh `library/library.json` and check AST `0` broken anchors |
| `gpc-verify` | `python -m verify --race-rounds 3` | Run Dual-Coordinate Serial ⇄ Parallel harness (`--include-live` for Tier 2, `--json` for CI) |

---

## Security, Contributing & License

- **Security Model (`F3–F6`, `F12–F13`) & Vulnerability Disclosure**: See [`SECURITY.md`](./SECURITY.md). Never report vulnerabilities via public Issues.
- **Contributing**: See [`CONTRIBUTING.md`](./CONTRIBUTING.md) for the Dual-Coordinate workflow and mandatory anti-early-stop checks.
- **Changelog**: See [`CHANGELOG.md`](./CHANGELOG.md).
- **License**: Released under the [MIT License](./LICENSE).
