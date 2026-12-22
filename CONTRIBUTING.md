# Contributing to Gemini PC Core

Thank you for contributing! Gemini PC Core aims to stay small, honest, and easy to run on Windows with zero third-party Python dependencies.

## Guiding Principles

1. **Zero Third-Party `pip` Dependencies**: The runtime and tests use Python 3.10+ standard library only (`dependencies = []`).
2. **Keep It Simple and Focused**: Keep the default user experience strictly three steps (Install → Connect → Copy Invitation), with advanced knobs tucked away cleanly.
3. **Preserve Security Boundaries**: Never weaken loopback-only defaults (`--start-line none`), public admin `403` isolation, single-use local panel tickets, or clean zero-secret packaging.
4. **Honest Testing Claims**: Only claim what was actually tested (offline CI vs. live public tunnels vs. fresh Windows PCs without Python).

## Before Opening a Pull Request

Run the local checks from the repository root:

```powershell
# 1. Verify frontend JS syntax
node --check ui/app.js

# 2. Run automated behavior & concurrency verification
python verify/dual_coord_bidir_harness.py --race-rounds 3

# 3. Refresh documentation & module consistency index
python library/distill_index.py

# 4. Run full automated unit tests
python -m unittest discover -s tests -p "test_*.py"
```

If you changed installer or packaging scripts, also verify a clean build:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build_installer.ps1
.\dist\GeminiPCCore_Setup.exe --verify-only
```

## PR Checklist

- [ ] `node --check ui/app.js` passes
- [ ] `python verify/dual_coord_bidir_harness.py --race-rounds 3` passes
- [ ] `python library/distill_index.py` passes with 0 broken links/anchors
- [ ] `python -m unittest discover -s tests -p "test_*.py"` passes 100%
- [ ] No hardcoded secrets, personal machine paths, or runtime `state/` / `logs/` / `dist/` files committed
- [ ] Updated relevant docs (`README.md`, `README.zh-CN.md`, `CHANGELOG.md`, or `library/` notes) if behavior changed
