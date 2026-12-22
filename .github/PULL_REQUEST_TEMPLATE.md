## 变更摘要 / Summary

- **改了什么 / What & Why**:
- **关联 Issue / Linked Issue**: `#`
- **简洁确认 / Simplicity**: 未引入第三方 `pip` 依赖，也未增加不必要的默认步骤或菜单。

---

## 本地检查清单 / Verification Checklist

- [ ] `node --check ui/app.js`
- [ ] `python verify/dual_coord_bidir_harness.py --race-rounds 3`
- [ ] `python library/distill_index.py`（0 断链、模块清单同步通过）
- [ ] `python -m unittest discover -s tests -p "test_*.py"`
- [ ] 如涉及安装/打包脚本：已运行 `build_installer.ps1` 与 `--verify-only` 自检
- [ ] 已确认未包含任何真实密钥、本机个人路径、`state/`、`logs/` 或 `dist/` 文件

---

## 实际测试范围 / Tested Environments

- [ ] 本机单元测试与自动化沙盒检查
- [ ] 本机真实公网连接测试（可选）
- [ ] 无预装 Python 的干净 Windows 实机测试（可选）
