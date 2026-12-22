# Slide 1 护栏卡 · 联网沙盒提示词直连

> 返回中心：[LIBRARY_PPT.md](../LIBRARY_PPT.md) · 所属支柱：`P3 Gemini Agent 工位`

- **预期效果（主观×抽象）**：用户打开控制台，填密钥、点一次复制、发给云端 Gemini Agent，30 秒内完成 `initialize → tools/list → Info` 首次握手，零自定义连接器门槛。
- **依赖条件（客观×具象）**：云端 Gemini Agent 需具备联网 Python 沙盒（仅需标准库 `urllib`）；本机需运行上游操控引擎（默认 `http://127.0.0.1:18765`）及至少 1 条公网 HTTPS 通道。
- **当前分支策略（主观×具象 · 可推翻）**：主推「自包含 Python 标准库代码 + `BASE_URLS` 自动降级循环」提示词，同时向下兼容 RFC 9728 OAuth 发现路径透传；密钥仅在浏览器内存拼入提示词，不落盘、不跨目录偷读旧软件密钥。
- **测谎机器指标（客观×抽象）**：`GET /api/prompt` 仅在公网真绿灯且工位就绪时返回 `ready=True`；复制文本内必须含 `BASE_URLS =` 与全部已验真入口；实测 `POST /mcp` 无鉴权返 `401` + RFC 9728 头、错密钥透传上游 `401`、同连接 Keep-Alive 后续 `200`。
- **熵度下钻锚点**：
  - 低熵具象（契约）：`library/entropy/E2_FORMAL_EQUATIONS.md`（上游 `Spec 03` 独立形式化规约）
  - 高熵抽象（轨迹）：`docs/changes/2026-12-20-core-v01-gemini-connect.md`
  - 高熵具象（源码）：`station/gemini_pc_adapter.py::build_gemini_agent_sandbox_prompt`, `station/gemini_pc_adapter.py::GeminiPcStationAdapter`
