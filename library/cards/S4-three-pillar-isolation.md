# Slide 4 护栏卡 · 三支柱物理隔离与零插件自足

> 返回中心：[LIBRARY_PPT.md](../LIBRARY_PPT.md) · 所属支柱：`P2 握手契约总线`

- **预期效果（主观×抽象）**：任何单条穿透通道物理删文件不影响其余通道和控制面；任何上游能力篡改（Rug Pull）被指纹即时拦截；零外挂插件（`K_plug = ∅`）下主流程 100% 闭环，以后加邮件/任务板纯靠正规总线注册。
- **依赖条件（客观×具象）**：Python 动态模块加载（`importlib`）；SHA-256 能力指纹；每条穿透线独占独立本地代理端口 `127.0.0.1:<port>` 与独立 `LineTrustProfile`，防止策略串台。
- **当前分支策略（主观×具象 · 可推翻）**：`server.py` 动态扫描已安装通道模块列表；`HandshakeBus` 维护三纪元向量 `(e_route, e_hs, e_ctrl)`、有界事件/审计环形缓冲，并以 `capabilities_sha256` 锚定已注册实体；严格零第三方 pip 依赖、零跨仓源码导入。
- **测谎机器指标（客观×抽象）**：AST 静态检查 4 条通道 + `ingress/guidance.py` 互相零导入且零旧仓导入；4-Case 删线消融测试全部存活降级为诚实 `loopback_only`；修改已注册实体工具指纹触发 `rug_pull_detected` 拦截；`overview()["plugins_installed"] == []`。
- **熵度下钻锚点**：
  - 低熵具象（契约）：`library/entropy/E2_FORMAL_EQUATIONS.md`（上游 `Spec 02` 独立形式化规约）
  - 高熵抽象（轨迹）：`docs/METHODOLOGY.md`（三支柱物理隔离与形式化退火架构）
  - 高熵具象（源码）：`handshake/bus.py::HandshakeBus`, `server.py::CoreRuntime._load_available_lines`
