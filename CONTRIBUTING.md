# Contributing to Gemini PC Core

Thank you for your interest in contributing. Gemini PC Core is not a feature-piling tool—it is a minimalist, zero-dependency Windows runtime governed by a **Dual-Coordinate Code Library** and a **Bidirectional Anti-Early-Stop Verification Loop**.

Before opening a Pull Request, please read [`docs/METHODOLOGY.md`](./docs/METHODOLOGY.md) and [`library/LIBRARY_PPT.md`](./library/LIBRARY_PPT.md) (3 minutes total).

## Core Contribution Rules

1. **Zero Third-Party `pip` Dependencies**: The runtime and verification harness use Python 3.10+ standard library only (`dependencies = []`). Do not add external PyPI packages.
2. **Respect Minimalism (No Feature Bloat)**: Every change must serve the core three-pillar loop (`Public Ingress ⇄ Handshake Zero-Trust Bus ⇄ Gemini Native PC Station`). Unrelated subsystems (chatbots, task boards, parameter walls) will be declined.
3. **No Monotonic Sunk-Cost Debt**: Design trade-offs live in [`library/STRATEGIES_AND_METRICS.md`](./library/STRATEGIES_AND_METRICS.md) as **reversible forks** (`Fork 1–4`) with explicit rollback triggers. If evidence flips a trigger, switch branches cleanly instead of layering hacks on top of a broken bet.
4. **No Fake Green / No Early Stopping (`F8`)**: Never report a low-tier pass (e.g., unit tests or sandbox) as proof that a higher-tier expectation (live public dwell or bare Windows cold boot) is solved. Honest `V5 = SUSP` is mandatory whenever a higher tier has not been physically verified.

## The Dual-Coordinate Workflow

### Downward Expansion (Before Writing Code)
1. **Check the Soul & Pitch (`E1` / `Q1`)**: Confirm your change aligns with [`library/LIBRARY_PPT.md`](./library/LIBRARY_PPT.md) and does not violate any anti-aesthetic boundary.
2. **Check the Hard Laws (`E2`)**: Confirm your change preserves all 8 invariants `F1`–`F8` in [`library/entropy/E2_FORMAL_EQUATIONS.md`](./library/entropy/E2_FORMAL_EQUATIONS.md).
3. **Check Prior Traps (`E3`)**: Read [`library/entropy/E3_PSEUDOCODE_NOTES.md`](./library/entropy/E3_PSEUDOCODE_NOTES.md) so you do not re-introduce previously fixed race conditions or Keep-Alive framing bugs.
4. **Edit Precisely (`E4`)**: Make focused edits in the relevant pillar (`core/`, `ingress/`, `handshake/`, `station/`, `ui/`, `installer/`). Keep ingress lines in `ingress/line_*.py` **AST-isolated** (zero cross-imports).

### Upward Backpropagation (Before Opening a PR)
Every PR must close the loop from code back up to the library:

```powershell
# 1. Refresh the Dual-Coordinate Code Library & verify 0 broken AST anchors
python -m library

# 2. Run Forward 4-Stage Serial ⇄ Multi-Round Decoupled Parallel verification
python -m verify --race-rounds 3

# 3. Run the full regression unit test suite
python -m unittest discover -s tests -p "test_*.py"

# 4. Verify frontend JS syntax
node --check ui/app.js
```

If you modified installer or packaging scripts, also verify zero-secret packaging:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build_installer.ps1
# Must report FORBIDDEN_COUNT = 0
```

## When to Open a "Fork Rollback / Category Error" Issue

If you believe an existing strategy bet (`Fork 1–4`) has hit its rollback trigger—or that a formal check is measuring the wrong box ("box-closure illusion")—please open an issue using the **Fork Rollback or Category Error** template and reference the specific `Slide (S1–S5)`, `Fork`, or `Law (F1–F8)`.

## PR Checklist
- [ ] `python -m library` passes with `broken_anchors_count == 0`
- [ ] `python -m verify --race-rounds 3` passes with `sandbox_bidir_v5 == "T"` and `total_backprop_faults == 0`
- [ ] `python -m unittest discover -s tests -p "test_*.py"` passes 100%
- [ ] `node --check ui/app.js` passes with 0 errors
- [ ] No hardcoded secrets, personal paths, or fake-green claims
- [ ] Updated `library/` docs (`E2`/`E3`/`E4` or `STRATEGIES_AND_METRICS.md`) if invariants, forks, or AST anchors changed
