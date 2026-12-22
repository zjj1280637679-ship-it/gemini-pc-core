## 变更摘要 / Summary

- **一句话说明改动与痛点 / What & Why**:
- **关联目标 / Linked Slide, Fork or Issue**: `S1–S5` / `Fork 1–4` / `#`
- **极简约束确认 / Minimalism**: 本次改动没有堆砌无必要的新配置项、菜单或第三方依赖。

---

## 双坐标系同步检查 / Dual-Coordinate Sync Check

> 凡改动架构假设、契约边界、安全红线或运行时行为，必须反向传播同步相关坐标文件。

- **坐标系 1 · 本体论 / Coordinate 1 (Ontology)**
  - [ ] `library/LIBRARY_PPT.md`（若涉及核心预期 `S1–S5` 或灵魂四柱）
  - [ ] `library/DEPENDENCIES.md`（若涉及六轴评分或 8 态条件矩阵）
  - [ ] `library/STRATEGIES_AND_METRICS.md`（若涉及 `Fork 1–4` 切枝或 `M_*` 指标）
  - [ ] `library/OPEN_QUESTIONS.md`（被推翻的旧假设直接标 `Superseded / Resolved`）
  - [ ] 本次改动不涉及上述变更（纯内部修复/重构）
- **坐标系 2 · 熵增 / Coordinate 2 (Entropy `E1–E4`)**
  - [ ] `library/entropy/E1_PITCH_PPT.md`
  - [ ] `library/entropy/E2_FORMAL_EQUATIONS.md`（`F1–F12` 硬规律）
  - [ ] `library/entropy/E3_PSEUDOCODE_NOTES.md`（`PS01–PS05` 有理版本号 + 演进台账）
  - [ ] `library/MODULE_REGISTRY.json`（闭世界 `M01–M20` 模块注册与禁用词表）
  - [ ] `library/entropy/E4_PRODUCTION_CODE_MAP.md`
  - [ ] AST 零断链：`python library/distill_index.py` 返回 `broken_anchors_count == 0`

---

## 双向验证与门禁自检 / Bidirectional Verification & Gates

- [ ] `node --check ui/app.js`
- [ ] `python library/distill_index.py`（`broken_anchors_count == 0`、`module_registry_passed == true`、`pseudocode_governance_passed == true`）
- [ ] `python verify/dual_coord_bidir_harness.py --race-rounds 3`（`sandbox_bidir_v5 == "T"`、`total_backprop_faults == 0`、`early_stop_gaps` 如实报告）
- [ ] `python -m unittest discover -s tests -p "test_*.py"`
- [ ] `powershell -NoProfile -ExecutionPolicy Bypass -File build_installer.ps1`（`FORBIDDEN_COUNT=0`，且 ZIP 内 `dist_manifest.json` 校验通过）

---

## 反早停与验证阶梯诚实声明 / Anti-Early-Stop Reach Tier Declaration

> 禁止用低阶绿灯冒充高阶 `V5.T`；未实测的阶梯请如实标 `SUSP`（或 `N/A`）。

| Reach Tier | 状态 (`T` / `SUSP` / `F` / `N/A`) | 实测依据 / Evidence Note |
| :--- | :---: | :--- |
| **Tier 1 · Sandbox**（沙盒双向等价 + 多轮竞态 + 单测） | ` ` | e.g. `sandbox_bidir_v5=T, race_rounds=3, faults=0` |
| **Tier 2 · Live Public**（本机真公网 HTTPS 稳态驻留） | ` ` | e.g. `SUSP` (not executed in this PR) |
| **Tier 3 · Bare Windows**（无预装 Python 裸机冷启动） | ` ` | e.g. `SUSP` (not executed on separate bare PC) |

---

## 零密钥与合规红线 / Zero-Secret & Compliance Redlines

- [ ] 零新增第三方 `pip` 依赖（保持 100% Python stdlib）
- [ ] 5 条穿透通道保持 AST 零互导（删任意通道仍可独立启动）
- [ ] 无硬编码密钥/令牌（`gpc_*` / `bpc_*` / `sshtok_*` / `pcb_*`）、无开发者本机绝对路径
- [ ] 未误提交 `state/`、`logs/`、`dist/` 或临时调试文件
