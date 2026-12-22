# Security Policy

Gemini PC Core bridges a cloud AI agent to a personal Windows PC. Because granting an AI access to local files and shell commands carries real risk, this document states our security boundaries plainly and honestly.

## 1. What Access a Connected Agent Has

- **Current Windows user privileges**: Any party holding an active access key for your running session can read/write user files, inspect desktop windows, and execute PowerShell commands under your current Windows user account.
- **No privilege escalation**: The app installs per-user without UAC and never attempts to bypass Windows UIPI, UAC prompts, or lock screens.
- **No interactive approval wall**: By design, once connected, tool calls are not paused by interactive approval popups. Instead, safety relies on **explicit connection control, desktop notifications, full local activity logging, and instant one-click disconnect**.

## 2. Default Posture & User Control

- **Local standby by default**: Installing or starting the service does not register boot autostart and does not open any public network listener (`--start-line none`). Public connectivity starts only when you click **Connect** (or run `connect`).
- **One-click disconnect & automatic key rotation**: Clicking **Disconnect** closes all active public tunnels and listeners immediately. By default (**Auto mode**), disconnecting also rotates the local access key so any previously shared invitation stops working right away. Users who prefer keeping a fixed key can switch to **Manual mode** in Advanced Settings and use the **Rotate Key** button (or `python run_core.py rotate-key`) whenever needed.
- **Local visibility & fail-closed audit trail**: When a cloud agent enters, a non-intrusive desktop notification appears with quick **Disconnect** and **Stop** actions. Every connection, tool call (regardless of request body size, including `Batch` inner steps and post-send upstream timeouts), unparsed non-discovery `/mcp` request, and file transfer is recorded fail-closed in `data/state/agent_access_log.json` with a redacted summary and viewable in the console or via `python run_core.py agent-log`.

## 3. Local Control Panel & Multi-User Protection

- The local control panel binds strictly to `127.0.0.1` and checks peer address, `Host`, `Origin`, forwarded headers, and request headers to prevent browser cross-site and DNS-rebinding attacks.
- Unauthenticated `GET /` responses **never** embed the local session token in HTML. Official launchers (Desktop icon, system tray, and `python run_core.py open`) read the user-private session file under `%LOCALAPPDATA%` and exchange it for a **single-use 30-second launch ticket**, which the browser claims into an `HttpOnly; SameSite=Strict` cookie.
- **Honest multi-user / same-user boundary**: This protects against other Windows user accounts and low-integrity sandboxes that cannot read your `%LOCALAPPDATA%` profile. However, any ordinary process running under the **same** Windows user account has the same OS file permissions as you do.

## 4. Public Tunnel & Relay Boundaries

- **Admin endpoints blocked publicly**: All local management and log routes (`/admin`, `/api/*`, `/status`, `/ui/*`) return `HTTP 403` on every public listener. Query-string credentials are rejected with `HTTP 400`, and oversized request bodies are rejected cleanly with `HTTP 413`.
- **External engine fail-closed guard**: If you attach an external local MCP server that does not verify credentials itself, the public proxy refuses arbitrary `Authorization` headers and requires a valid gateway-issued credential.
- **Third-party free SSH relays**: When using free public SSH relays (such as Pinggy or localhost.run), the app verifies pinned SSH host keys and uses separate short-lived relay credentials rather than sending your primary local key over the relay. However, **a free third-party relay terminates TLS and can see traffic passing through it** — if a relay is compromised or untrusted, treat its active credential as sensitive and avoid running confidential tasks over third-party relays.
- **App self-protection**: The built-in file tools normalize Windows 8.3 short paths symmetrically on both sides and block access to the app's own private state directory and writes to the installed program directory. (Note: once shell execution is enabled, OS-level separation depends on your Windows user account boundary rather than path checks alone.)

## 5. Clean Packaging & Reporting Vulnerabilities

- Release packages are built cleanly in GitHub Actions from an explicit file allowlist and scanned before publishing to ensure no local config, logs, or secrets are included.
- **Please do not open public GitHub Issues for undisclosed security vulnerabilities.** Use **GitHub Private Vulnerability Reporting** (*Security → Advisories → Report a vulnerability*) if available, with clear reproduction steps and the affected version. We aim to acknowledge reports within 72 hours.
