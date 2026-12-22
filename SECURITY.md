# Security Policy

Gemini PC Core is built on an explicit **compliant transport-layer zero-trust** posture: we break down usability and paywall barriers for personal Windows automation, **never** security, platform, or OS privilege boundaries—and we never smuggle undocumented heuristic "unlicensed police" interceptors into the gateway.

## Security Invariants (Formal Laws `F3`–`F6`, `F12`, `F13`)

All security and governance guarantees in this repository are encoded as formal laws in [`library/entropy/E2_FORMAL_EQUATIONS.md`](./library/entropy/E2_FORMAL_EQUATIONS.md) and verified automatically by [`verify/dual_coord_bidir_harness.py`](./verify/dual_coord_bidir_harness.py) (`P01`–`P17` / `R1`–`R5`):

### 1. Loopback Control-Plane Zero-Trust (`F3` — Anti-DNS-Rebinding)
The local control plane (`127.0.0.1:18095`) allows a request **if and only if** all six conditions hold simultaneously:

$$R_{\text{loop}}(r) \equiv \text{Peer}_{127}(r) \wedge \text{Host}_{127}(r) \wedge \text{Origin}_{\emptyset \lor 127}(r) \wedge \neg\text{HasXFF}(r) \wedge \text{ValidHdrTok}(r) \wedge \neg\text{HasQueryTok}(r)$$

- Any spoofed `Host`, cross-origin `Origin`, injected `X-Forwarded-For`, or query-string token (`?token=...`) is rejected immediately.
- Every public ingress listener unconditionally returns **`HTTP 403`** for all administrative prefixes (`/admin`, `/api/*`, `/_handshake/*`, `/status`).

### 2. Bounded Framing & HTTP/1.1 Keep-Alive Hygiene (`F4`)
- Request bodies at or above the exact boundary ($M_{\max} = 4\text{ MiB}$) return **`HTTP 413`** with `Connection: close` and graceful half-close drain (`SHUT_WR`).
- Any early `4xx` rejection on a Keep-Alive socket drains the unread request body before replying, preventing request smuggling and frame desynchronization.

### 3. Transparent MCP Passthrough, Physical One-Click Cutoff & Relay Key Isolation (`F5`)
- **Zero Unsolicited Public Exposure (`--start-line none`)**: Installation and startup remain strictly loopback-only (`loopback_only = true`, `running_count = 0`) until the user explicitly clicks **Connect**.
- **Physical One-Click Disconnect (`POST /api/ingress/disconnect-all`)**: Immediately terminates all public ingress tunnels and auto-reconnect loops (`< 1000 ms`), returning the runtime to static loopback-only standby.
- **Pure Transport-Layer Passthrough**: Authenticated `/mcp` traffic passes transparently to the upstream station without undocumented gateway-level heuristic blocking.
- **Per-Endpoint Isolated Relay Tokens (`ENDPOINTS`)**: Any `untrusted_relay` ingress line (such as `ssh_backup`) enforces `StrictHostKeyChecking=yes` via pinned `known_hosts` and pairs exclusively with an ephemeral in-memory `sshtok_*` token. Primary upstream keys (`bpc_*` or external keys) never traverse an untrusted relay.

### 4. Chemical Purity, Zero Cross-Crutching & Zero-Secret Distribution (`F6`)
- All 5 ingress modules in `ingress/line_*.py` are statically verified via AST to have **zero cross-imports**, obey **Zero Cross-Crutching** (never masking one line's lifecycle flaws by borrowing a sibling line), and survive arbitrary line ablation.
- Every installer build (`build_installer.ps1`) runs `scan_text_for_secrets()` across the entire whitelisted distribution manifest and aborts unless **`FORBIDDEN_COUNT = 0`**.
- Runtime overview endpoints (`/api/overview`) and telemetry logs redact all key patterns (`gpc_*`, `sshtok_*`, `cdtk_*`, `bpc_*`, bearer tokens).

### 5. Orthogonal `RENEW_VERIFY_KEY` (`rhk_*`), Unconditional Fail-Closed HMAC Renewal & Bootstrap Integrity (`F12` + `F13`)
- `IsolatedProxyListener` serves both `station/gpc_client.py` (`M23`, `X-Core-Bootstrap: client_sdk`) and the zero-secret Markdown skill document (`X-Core-Bootstrap: skill_doc`, `200 text/markdown`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `X-Core-Client-SHA256`) over authenticated `POST /mcp`, stripping `x-core-bootstrap` before forwarding. The clipboard defaults to a minimal zero-code first-person invitation (`build_gemini_agent_invitation`). The `boot_auth` upstream fallback is restricted exclusively to `external` mode (`builtin` fails closed with local `401`). The `GpcClient` loader verifies `SHA256(bytes) == CLIENT_SHA256` before writing to sandbox temp storage (`0o600`).
- **Orthogonal Never-On-Wire `rhk_*` & Unconditional Fail-Closed Verification (`v1.5.2`–`v1.5.3`)**: The control plane generates an in-memory `rhk_*` HMAC key (rotated on `disconnect_all()`, never sent in outbound requests or persisted in `.gpc_state`, and excluded from idle `/api/prompt` so idle output stays `SECRET_HITS = 0`). `IsolatedProxyListener` emits `X-Core-Line-Renew-Sig = HMAC-SHA256(rhk_key, "gpc-renew-v1:" || encoded)` and uses strict `compare_ep == renew_epoch` to avoid false-green skips. `GpcClient.apply_inband_renew()` is **unconditionally Fail-Closed across all trust tiers** (`self`, `provider_edge`, `untrusted_relay`): if `renew_verify_key` is empty/missing or the signature mismatches, it returns `False` without mutating routing tables (zero Fail-Open fallback). Same-wave replay protection enforces `epoch > cur`, while cross-wave `.gpc_state` binds `(initial_urls, sha256(renew_verify_key)[:16])`.
- For any `untrusted_relay` line (`ssh_backup`), the proxy enforces `all(ep["key"].startswith("sshtok_") and ep["key"] != upstream_bearer)` and blocks all prefixes derived from single-source `core/config_redact.py::ALL_SECRET_TOKEN_PREFIXES` (including `rhk_` and `core_` `{24,}`).
- **Zero-Forward Host-Key Extraction Boundary (Windows OpenSSH 9.5 KEX Fallback)**: `pin_host_key()` pins each Pareto SSH provider (`a.pinggy.io:443`, `localhost.run:22`) independently via `ssh-keyscan`. When Windows OpenSSH 9.5 `ssh-keyscan` returns `0` keys due to unsupported KEX (`sntrup761x25519-sha512@openssh.com`), fallback uses a single **zero-forwarding** (`no -R / -L / -D`) `ssh.exe -o StrictHostKeyChecking=accept-new` handshake solely to extract and atomically merge the host public key into managed `ssh_known_hosts`. **Every traffic-carrying reverse tunnel (`-R`) strictly enforces `StrictHostKeyChecking=yes` with zero downgrade.**
- **Popup Audit & Sovereignty (Replacing Rigid App Whitelists · `v1.4.0`–`v1.5.3`)**: By explicit user decision, `M13` removes `Act(launch_app)` app whitelists and user file/directory business blacklists (retaining OS physical stability, deepest-ancestor Windows 8.3 expansion, Job Object process-tree kill on timeout, and `state/` + installed `app/` write protection). User sovereignty is enforced via non-activating native Agent-Entry popups (Dismiss / one-click Disconnect / Stop Core), persistent secret-redacted `state/agent_access_log.json` (loopback-only `GET /api/agent-log`, public `403`), and the `M21` hot-tuning boundary excluding all zero-trust invariants.
- **Wire-Truth Delivery Accounting**: `IsolatedProxyListener` tracks `delivered_line_epoch` and `deliveries_count` strictly when `X-Core-Line-Renew` is actually emitted (or `compare_ep == renew_epoch`) on an authenticated response.
- On CloudEvents `run.localhost.tunnel.removed` or slot rotation, old `sshtok_*` tokens enter a bounded handoff window (`overlap_grace_s`) and are hard-revoked upon expiry or `stop()`.

### 6. Closed-World Module Registry, Version SSOT & Forbidden-Symbol Drift Gate (`F12`)
- Every runtime, UI, and installer code file (`31` files across `M01`–`M23`) is explicitly registered in [`library/MODULE_REGISTRY.json`](./library/MODULE_REGISTRY.json) with human approval and `E3` pseudocode (`PS01`–`PS06`) traceability.
- `python -m library` and `python -m verify` enforce a 100% closed-world bijection (`unregistered_files == []`, `missing_registered_files == []`), `CLIENT_SDK_VERSION == VERSION` AST lock, and scan all registered files via Python AST and source matching to ensure `forbidden_symbol_hits == []`.

## Supported Versions

| Version | Supported | Security Verification |
| :--- | :---: | :--- |
| `1.5.x` | Yes | Automated `F3`–`F6` + `F12`–`F13` probes (`P01`–`P17`), Fail-Closed `rhk_*` HMAC, `CF-1`–`CF-7`, `FORBIDDEN_COUNT = 0` release gate |
| `1.4.x` / `1.3.x` / `1.2.x` | Security fixes via `1.5.x` | Upgrade to latest `1.5.x` |
| `< 1.2.0` | No | Upgrade to latest `1.5.x` |

## Reporting a Vulnerability

**Please do not open public GitHub Issues for undisclosed security vulnerabilities.**

1. Use **GitHub Private Vulnerability Reporting** (*Security → Advisories → Report a vulnerability*) if enabled on the repository.
2. Include:
   - The violated invariant (`F3`, `F4`, `F5`, `F6`, `F12`, `F13`, or a newly discovered boundary);
   - Minimal reproduction steps or a failing probe against `verify/dual_coord_bidir_harness.py`;
   - Affected version (`VERSION`) and OS build.
3. We aim to acknowledge reports within **72 hours** and, once confirmed, encode a permanent regression probe into the bidirectional verification harness (`P01`–`P17` / `R1`–`R5`) before releasing a fix.

## Out of Scope / OS Boundaries
- **Windows UIPI**: Non-elevated processes cannot interact with elevated windows, UAC prompts, or the lock screen. This is an intentional Windows security boundary that Gemini PC Core will never attempt to bypass.
- **Self-inflicted local exposure**: Modifying the source to bind the control plane to `0.0.0.0` or disabling `StrictHostKeyChecking` violates `F3`/`F5` and voids the security model.
