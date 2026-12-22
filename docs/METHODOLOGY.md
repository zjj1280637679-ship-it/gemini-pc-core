# Methodology: Dual-Coordinate Code Library × Bidirectional Anti-Early-Stop Verification

> A self-contained, zero-dependency engineering methodology designed for human × AI collaboration. Any GitHub project can copy this structure directly without external tools or frameworks.

---

## Why Standard Docs and Unit Tests Fail AI-Era Software

Most repositories suffer from three silent failure modes:

1. **Context Drift & Monotonic Debt**: Requirements, architecture notes, and source code drift apart. Agents pile workarounds onto old design bets because nobody wrote down *why* a choice was made or *when* to abandon it.
2. **Fake-Green Early Stopping**: A test suite reports `28/28 PASS` inside a local mock sandbox, so the agent declares victory—even though a clean user machine without Python still fails on first click.
3. **Compaction Drift & Unlicensed Modules**: Across long AI sessions or context compactions, agents silently invent unapproved interceptors or extra modules that contradict the original user soul.

Gemini PC Core solves all three by pairing a **Dual-Coordinate Code Library**, a **Bidirectional Anti-Early-Stop Verification Loop**, and **Anti-Compaction-Drift Governance (`F12`)**.

---

## Part 1 · Coordinate 1: The Ontology Plane (`Subjective–Objective × Abstract–Concrete`)

Coordinate 1 separates *what we care about* from *what reality enforces*, placing the **Subjective Soul** at the center of gravity:

| Quadrant | Coordinates | Artifact in This Repo | Core Discipline |
| :--- | :--- | :--- | :--- |
| **Q1 · Pitch & Soul** | Subjective × Abstract | [`library/LIBRARY_PPT.md`](../library/LIBRARY_PPT.md) | Define the 4 Soul Pillars (*Trauma Origin, Narrative Stance, Aesthetic Polarity, Contextual Fuel*) + 3–5 concrete user promises (`S1–S5`). Code is disposable scaffolding; never compromise the soul. |
| **Q2 · Hard Substrate** | Objective × Concrete | [`library/DEPENDENCIES.md`](../library/DEPENDENCIES.md) | Record non-negotiable physical/protocol realities and existing user baselines. Separate orthogonal axes (e.g., *friction* vs. *cost* vs. *domain stability*) and enumerate all $2^3 = 8$ states + counterfactual worlds (`W0–W6`) without premature pruning. |
| **Q3 · Strategy Forks** | Subjective × Concrete | [`library/STRATEGIES_AND_METRICS.md`](../library/STRATEGIES_AND_METRICS.md) | Demote every architectural choice into a **reversible bet** with 4 columns: *Conflict*, *All Alternatives*, *Current Bet*, and *Rollback Trigger*. |
| **Q4 · Machine Oscilloscope** | Objective × Abstract | [`library/STRATEGIES_AND_METRICS.md`](../library/STRATEGIES_AND_METRICS.md) | Metrics are not a "truth machine"—they are honest red/amber/green oscilloscopes wired to Q1 anxieties and Q3 rollback triggers, paired with an explicit **Anti-Metrics Blacklist**. |

### The Non-Monotonic Loop

$$\text{Q1 Soul (Why)} \leftrightarrow \text{Q2 Substrate (Reality)} \leftrightarrow \text{Q3 Forks (Reversible Bets)} \xleftarrow{\text{Trigger Flip}} \text{Q4 Oscilloscope (Honest Signals)}$$

---

## Part 2 · Coordinate 2: The Information Entropy Plane (`Low–High Entropy × Abstract–Concrete`)

Coordinate 2 projects the **exact same software** onto four strictly bounded reading densities so humans can grasp the project in 30 seconds while AI agents lazy-load exact AST line ranges without blowing context windows:

| Level | Coordinates | Carrier | Entropy Budget | Strict Boundary (No Cross-Contamination) | Repo File |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **E1** | Low × Abstract | **Pitch PPT** | `≤ 600 tokens` | Zero code, zero ports, zero protocol acronyms. Pure human pain & outcome. | [`E1_PITCH_PPT.md`](../library/entropy/E1_PITCH_PPT.md) |
| **E2** | Low × Concrete | **Formal Laws** | `≤ 800 tokens` | Minimal mathematical/logical invariants (`F1–F13`). No proof theater. | [`E2_FORMAL_EQUATIONS.md`](../library/entropy/E2_FORMAL_EQUATIONS.md) |
| **E3** | High × Abstract | **Pseudocode Notes** | `1K–2K tokens` | Numbered architecture pseudocode (`PS01–PS06`) + real-world pitfall postmortems + versioned rationale ledger. | [`E3_PSEUDOCODE_NOTES.md`](../library/entropy/E3_PSEUDOCODE_NOTES.md) |
| **E4** | High × Concrete | **Production Code Map** | Full repo | Real source paths (`M01–M23`) + AST `file.py::Symbol` anchors verified at `0` broken links. | [`E4_PRODUCTION_CODE_MAP.md`](../library/entropy/E4_PRODUCTION_CODE_MAP.md) |

### Bidirectional Reading Discipline
- **Downward Expansion (Modifying)**: `E1` / `LIBRARY_PPT` (confirm goal) → `E2` (check `F1–F13` invariants) → `E3` (update `PS01–PS06` with version & rationale first) → `E4` (lazy-load exact AST symbols & edit).
- **Upward Distillation (Auditing)**: Run `python -m library` ([`library/distill_index.py`](../library/distill_index.py)) to rebuild [`library/library.json`](../library/library.json) and verify `broken_anchors_count == 0`, `module_registry_passed == True`, and `pseudocode_governance_passed == True`. If `E4` breaks `E2` or no longer supports `E1`, surface the category error in [`library/OPEN_QUESTIONS.md`](../library/OPEN_QUESTIONS.md).

---

## Part 3 · Bidirectional Verification Loop (`Serial ⇄ Parallel` + Backpropagation)

Unit tests alone miss lifecycle and concurrency bugs. Gemini PC Core verifies the runtime from **two opposite directions** in [`verify/dual_coord_bidir_harness.py`](../verify/dual_coord_bidir_harness.py):

### 1. Forward 4-Stage Serial Pipeline ($\mathcal{S}$)
Deterministic, step-by-step execution across four lifecycle phases (`P01`–`P17`):
1. **Main Program (`P01–P02`)**: Auto-station registration, zero-leak overview, `6→3` cold-start ordering, `F1` primary promotion.
2. **Lifecycle & Monitor (`P03–P06`)**: Multi-channel monotonic route epochs, rapid restart token survival, line ablation failover, bus sequence monotonicity.
3. **Timing & Watchdog (`P07–P09`)**: `4s → 30s` steady-state backoff, anti-Zeno hysteresis, `4 MiB` exact `413` framing, transparent MCP passthrough (`200`) + physical one-click disconnect (`disconnect-all` `<1000ms`).
4. **Virtual User & World Parity (`P10–P17`)**: End-to-end Gemini sandbox prompt execution, `Primary 530 → ssh_backup 200` failover with zero primary-key exposure, public admin `403` + loopback 6-check defense + physical cutoff, external-mode loopback key sync parity, multi-tunnel coexistence (`P14` / `F9`), 7 counterfactual worlds `W0–W6` (`P15` / `F10`), self-healing reconnect + strict 3-step UI contract + no unsolicited autoconnect (`P16` / `F11`), and 100% pure-silver dual-slot leapfrog + in-band same-tier renewal `X-Core-Line-Renew` + 4-state UI freshness (`P17` / `F6` + `F13`).

### 2. Decoupled Parallel Runtime ($\mathcal{P}$)
Concurrent production-like stress across 5 race invariants (`R1`–`R5`), repeated for **$R \ge 3$ rounds**:
- `R1`: Concurrent station cold-boot spawns at most 1 built-in MCP server.
- `R2`: Concurrent atomic config writes leave `0` `.tmp` leftovers and `0` Windows `WinError 32` failures.
- `R3`: Concurrent `HandshakeBus` events produce strictly unique, monotonic sequence numbers.
- `R4`: Mixed public traffic + 3 concurrent readiness probers + attacker probes maintain single-source `F1` primary agreement and 100% attacker `403`.
- `R5`: Concurrent URL discovery bumps `e_route` exactly once.

### 3. Equivalence Law (`F7`) & Backpropagation

$$\forall q \in \mathcal{Q},\quad \text{Effect}_{\mathcal{S}}(q) = \text{Effect}_{\mathcal{P}}(q) \;\wedge\; \text{Linearizable}(\mathcal{P}, \mathcal{S})$$

Whenever $\mathcal{S} \neq \mathcal{P}$ or any parallel invariant fails, the discrepancy triggers **backpropagation**: fix the code, record the pitfall in `E3`, and re-run until `bidirectional_equivalence_mismatches == 0` and `total_backprop_faults == 0`.

---

## Part 4 · The Anti-Early-Stop Law (`F8`) & Honest $\mathcal{V}_5$ Ledger

Traditional CI collapses truth into binary `{PASS, FAIL}`, which incentivizes **four early-stopping traps**:

| Early-Stop Trap | How It Lies | How Law `F8` Defeats It |
| :--- | :--- | :--- |
| **1. Tier Ceiling** | Declaring "users can run it" because sandbox mocks passed | Replace binary pass/fail with $\mathcal{V}_5 \in \{\mathbf{T}, \mathbf{SUSP}, \mathbf{F}\}$ across 3 tiers (`T1 Sandbox` → `T2 Live Public Dwell` → `T3 Bare Windows`). If $\text{ReachTier}(s) < \text{ReqTier}(s)$, force $v(s) \preceq \mathbf{SUSP}$. |
| **2. First-Green** | Stopping after a single `200 OK` or 1 lucky concurrency pass | Require $R \ge 3$ zero-error race rounds and $K \ge 3$ spaced live dwell samples with stable PID & RAM. |
| **3. Fail-Fast Blindness** | Short-circuiting on the first assertion hides downstream bugs | Collect full sub-assertions per probe so backpropagation sees the entire failure surface. |
| **4. Box-Closure Illusion** | Fixing tests inside the box while missing an outer user promise | Aggregate `terminal_expectation_ledger` against every `LIBRARY_PPT` slide (`S1–S5`) and publish `early_stop_gaps` in [`library/verification_report.json`](../library/verification_report.json). |

---

## Part 5 · Anti-Compaction-Drift Governance (`F12`)

Long AI conversations suffer from **context compaction drift**: once earlier turns are summarized, agents lose track of the user's original soul and silently graft unapproved "unlicensed police" logic onto the codebase. Law `F12` enforces four concrete structural defenses:

1. **Mandatory Verbatim Re-Read After Compaction / Handoff**: Before modifying any code after context compaction or in a fresh session, every agent MUST read [`library/LIBRARY_PPT.md`](../library/LIBRARY_PPT.md) and [`library/entropy/E3_PSEUDOCODE_NOTES.md`](../library/entropy/E3_PSEUDOCODE_NOTES.md) verbatim—never rely on compressed summaries.
2. **Numbered, Versioned Pseudocode First (`PS01`–`PS06`)**: Every architectural mechanism lives as a numbered section in `E3_PSEUDOCODE_NOTES.md`. Any addition, modification, or deletion MUST first cross-check `LIBRARY_PPT.md`, declare `S1–S5` outcome traceability, increment the section version (`vX.Y.Z`), and append a dated rationale row to the evolution ledger at the bottom of `E3`.
3. **Closed-World Module Registry (`M01`–`M23`) & Forbidden-Symbol Gate**: [`library/MODULE_REGISTRY.json`](../library/MODULE_REGISTRY.json) registers 100% of runtime, UI, and installer files (`31` files, incl. `M21` hot-tuning store, `M22` `ApiHub`, and `M23` standalone client SDK `station/gpc_client.py`) with explicit `role: "necessary_lifecycle"`, `approved_by_human: true`, and `pseudocode_refs`. Both `python -m library` and `python -m verify` enforce a strict bijection (`unregistered_files == []`, `missing_registered_files == []`), `CLIENT_SDK_VERSION == VERSION` AST lock, and scan all registered files via AST + source search to guarantee `forbidden_symbol_hits == []`.
4. **Dual-Carrier Separation × Sustained-Release Supply (Description Group ⇄ Implementation Group)**: A single agent carrying both the low-frequency, low-entropy **Engineering Description Carrier (Side A: `LIBRARY_PPT` + `E2` + `E3 PSxx` + `MODULE_REGISTRY.json`)** and the high-frequency, high-entropy **Implementation Carrier (Side B: source diffs, build logs, test tracebacks)** will inevitably push Side A into context compaction—causing soul distortion and unlicensed-police drift. Split the swarm by carrier instead:

| Swarm Group | Owned Carrier | Context Profile | Core Responsibilities |
| :--- | :--- | :--- | :--- |
| **Description & Gate Group** | **Side A** (`LIBRARY_PPT`, `E2`, `E3 PSxx`, `MODULE_REGISTRY.json`) | Low-entropy, clean, virtually **never compacts** (no business coding, no huge logs) | 1. **Sustained-Release Supply**: Feed Side B only the exact `S1–S5` / `PSxx` / `Mxx` slice needed for the current task.<br>2. **Factory-Exit Audit**: Inspect Side B's diffs against uncompressed Side A ground truth.<br>3. **Controlled Versioned Evolution**: Any blueprint edit reads `LIBRARY_PPT` first, bumps `PSxx` version, and logs rationale. |
| **Implementation Group** | **Side B** (source code, tests, builds, debugging) | High-frequency, high-entropy (safe to compact) | Focus purely on coding, unit/bidir testing, packaging, and troubleshooting; blueprint fidelity stays anchored by Side A's sustained-release supply and factory-exit checks. |

---

## Part 6 · Chemical Purity Principle — Anti-Premature-Alloying (`F6` + `F13`)

Treat every independent capability or ingress line as a **chemical element** (e.g., zero-dependency OS-native OpenSSH = *pure silver*; `cloudflared` = *pure gold*). **The purer each raw element, the more predictable and exact any upper-layer blend becomes.** If you alloy prematurely—using Element B's longevity to mask Element A's short-lived tunnel—you weld impurities permanently into the stack, causing silent collapse whenever Element A runs solo or hits boundary conditions.

1. **Zero Cross-Crutching (Purify Within Boundary)**: When Element A exhibits a physical defect (such as `localhost.run` rotating domains in ~9.1s during peak load), measure its physical behavior directly and purify Element A inside its own boundary (dual-slot Make-Before-Break overlap + CloudEvents `removed`/`registered` + same-tier in-band `X-Core-Line-Renew`). Never patch Element A by secretly borrowing Element B.
2. **Transparent Blending, Never Muddy Alloying**: Upper-layer orchestration and UI perform transparent blending only—honestly surfacing each element's readiness, rotation, wire-verified delivery (`latest_inband_delivered`), and per-entry copy count (`0/N`) rather than collapsing partial or stale elements into a vague green light.
3. **Anti-Gresham Graceful Settling (Best-First, Never First-Come-Locks-In)**: Fast, short-lived relays must never crowd out slower, long-lived primary channels. Combine a bounded **Graceful Settling Window** (`settle_window_s = 12.0s`, early-exiting immediately when all wave channels settle, with an amber outline CTA preserving user freedom to copy early) with stability-ranked slot ordering (`a.pinggy.io` 60m > `localhost.run`), non-disruptive standby rotation, per-provider TTL tiers (`3000s` full 50m for heterogeneous Pinggy / `0.0` event-driven for `localhost.run`, half-period stagger only on homogeneous slots), primary/standby signature decoupling (`primary_signature` vs `standby_signature` + honest `primary_countdown`), and gentle client failback (`60s`) to index `0`.

---

## Part 7 · Counterfactual Self-Heal Testing, Same-Class Isolation & Atomic Artifact Verification (`v1.5.4`)

Production failures frequently hide in **interleaved failure transitions** rather than straight-line happy paths:

1. **Counterfactual Self-Heal State-Machine Testing (`CF-1`–`CF-7`)**: Never test retry or renewal helpers in isolation. Inject mid-flight slot rotations and transient resets between steps (`initialize` rotates `s0-old → s0-new`, `notifications/initialized` drops, `upload_file`/`download_file` rotates `sshtok_*`, old `epoch` replays, server receives `compare_ep > renew_epoch`) and assert:
   - Single-point live credential resolution (`_endpoint_headers()`) eliminates stale-token `401` cascades across multi-chunk transfers;
   - Retired URLs can **never** be written back to `active_url` or `file_url`;
   - Exact equality (`compare_ep == renew_epoch`) prevents false-green skips while preserving strict same-wave replay defense (`epoch > cur`).
2. **Same-Class Heterogeneous Isolation**: Two instances sharing the same host/domain across different runtime waves or trust modes must never share state:
   - Cross-wave client state caches bind `(initial_urls, sha256(renew_verify_key)[:16])` and load strictly with `>`;
   - Bootstrap `boot_auth` fallback is restricted strictly to `external` mode (`builtin` fails closed with local `401`);
   - Online authentication bearers and offline-never-on-wire renewal HMAC keys (`rhk_*`) are strictly orthogonal and enforced **unconditionally Fail-Closed** across all trust tiers.
3. **Atomic Artifact Download & Executability Verification (`Optional ≠ Exempt from Atomicity`)**: Existence checks (`Test-Path`, `is_file()`, or even a 2-byte `MZ` header) do **not** prove executability — truncated downloads can silently poison `PATH` or shadow healthy system binaries:
   - Pinned runtimes (`Python 3.12.8` embed) verify official SPDX SBOM SHA-256, extract to `$stageDir`, execute a real version check (`>= 3.10.0`), and only then perform a transactional swap with rollback and `finally` cleanup;
   - Optional binaries (`cloudflared`) download to a unique `.tmp.exe` (`.exe` extension required on Windows to run `--version`), verify `size > 64 KiB` **and** `--version` exit `0` before replacing, and validate every runtime discovery candidate via a cached executability check keyed on `(path, size, mtime_ns)`.

---

## Part 8 · Meta-Law: Signifier ≠ Signified (The Map Is Not the Territory) (`v1.5.5`)

Across real-world iterations, the deepest recurring engineering bugs share one unifying ontological root cause: **mistaking a surface signifier (map, label, shell, or copy) for the underlying signified (territory, live capability, wave identity, or cryptographic role)**:

| Signifier (Map / Surface Token) | Signified (Territory / Reality) | Concrete Failure Avoided |
| :--- | :--- | :--- |
| Clipboard prompt / exported text (disposable **output**) | Client logic host & system **entry** | Embedding code/rules in the copy-box triggers safety false positives and makes tests `exec()` an expression artifact; demote clipboard to a ~15-line plain-text **Invitation** and keep the zero-secret **Skill Doc** & SDK behind authenticated `POST /mcp` (`X-Core-Bootstrap: skill_doc \| client_sdk`). |
| `Test-Path`, `is_file()`, or 2-byte `MZ` header | Executable binary capability (`--version` exit `0`) | Truncated 100 KB PE files pass `MZ` checks and permanently shadow healthy binaries; verify live execution in `.tmp.exe` / `$stageDir` before atomic swap. |
| Token string prefix (`gpc_`, `sshtok_`) | Cryptographic role (online auth vs wire-invisible HMAC verify) | Guessing verify roles from prefixes silently disables HMAC on `gpc_*` / Pure Silver; decouple `rhk_*` and enforce unconditional Fail-Closed. |
| Fixed domain string (`pc.example.com`) | Distinct runtime wave & monotonic epoch timeline | Reusing `.gpc_state` by URL alone leaks old wave epochs into fresh restarts and fakes green delivery; bind state files to `sha256(renew_verify_key)` and enforce strict `>` / `==`. |
| Frozen `"T"` prose in static `README.md` | Live run-state in `library/verification_report.json` | Offline CI honestly writes `SUSP` without opening unsolicited tunnels; document the `F8` tier contract statically and leave live run verdicts to the machine ledger. |

---

## Replicating This Methodology in Your Own Repository

1. Create `library/` with `LIBRARY_PPT.md` (`Q1`), `DEPENDENCIES.md` (`Q2`), `STRATEGIES_AND_METRICS.md` (`Q3+Q4`), `OPEN_QUESTIONS.md`, and `MODULE_REGISTRY.json` (`F12`).
2. Create `library/entropy/` with `E1_PITCH_PPT.md` through `E4_PRODUCTION_CODE_MAP.md` (with numbered `PS01–PSxx` sections and a versioned rationale ledger in `E3`).
3. Add a zero-dependency AST anchor + closed-world registry + pseudocode governance checker (`library/distill_index.py`) and run it in CI so docs and modules can never drift silently.
4. Build a two-way harness (`verify/`) comparing deterministic serial probes against multi-round concurrent runs, and refuse to emit `T` for any promise whose required environment tier has not been physically tested.
