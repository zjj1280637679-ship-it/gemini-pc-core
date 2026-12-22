# E2 · 形式化公式（低熵 × 具象）

> **规则**：零废话、零臃肿证明体操——只用最简数学与逻辑式钉死 `Gemini PC Core v1.6.0` 绝不可破的 **13 条最小硬规律**。

---

### F1 · 六轴冷启动排位与升级夺主律
对任意穿透通道 $c \in \mathcal{C}$，定义冷启动三元向量 $\mathbf{x}_c = (A_c, B_c, C_c) \in \{1,2\}^3$（直连、免费、免自购域名）与升级三元向量 $\mathbf{y}_c = (D_c, E_c, F_c) \in \{1,2\}^3$（安全、速度、固定域稳定）：

$$S_{\text{cold}}(c) = A_c + B_c + C_c \in [3, 6], \qquad S_{\text{upg}}(c) = D_c + E_c + F_c \in [3, 6]$$

- **前端展示全序**：严格按 $\big(S_{\text{cold}}(c)\downarrow,\; S_{\text{upg}}(c)\downarrow\big)$ 降序排列，完整覆盖 $2^3 = 8$ 态且不剪枝。
- **主入口自动夺主与单源一致律**：在所有已验真集合 $\mathcal{C}_{\text{ready}} = \{c \mid \text{Ready}(c) = \mathbf{T}\}$ 中，`overview()` 与 `primary_verified_line()` 必须严格选出同一个 $\arg\max_{c \in \mathcal{C}_{\text{ready}}} S_{\text{upg}}(c)$ 作为主入口，其余全部编入 `ENDPOINTS`（及兼容 `BASE_URLS`）热备降级表。

---

### F2 · 公网真绿灯、多通道单调纪元与稳态退避律
设全局路由纪元 $e_{\text{route}} \in \mathbb{N}$ 单调递增，通道 $c$ 局部期望纪元为 $e_c$：

$$\text{ProbeOK}(c) \iff \big(\text{HTTP}_{\text{pub}}(c, \texttt{/health}) = 200\big) \wedge \big(\text{plane} = c\big) \wedge \big(e_{\text{resp}} \ge e_c\big)$$

- **防并发误杀**：判定为过期响应的充要条件为严格小于 $e_{\text{resp}} < e_c$（而非 $e_{\text{resp}} \neq e_c$），防止兄弟通道推高全局 $e_{\text{route}}$ 误杀先启通道；且同一 URL 的并发回调最多推进一次 $e_{\text{route}}$。
- **稳态低功耗退避**：探测间隔 $\Delta t(s) = 30\text{s}$ 若 $s \in \{\texttt{READY\_VERIFIED}, \texttt{STOPPED}\}$，否则 $\Delta t(s) = 4\text{s}$。

---

### F3 · 本地控制面回环六重合取防 DNS Rebinding 律
任意访问本地控制面（`127.0.0.1:18095`）的请求 $r$ 被放行，当且仅当同时满足六重合取：

$$R_{\text{loop}}(r) \equiv \text{Peer}_{127}(r) \wedge \text{Host}_{127}(r) \wedge \text{Origin}_{\emptyset \lor 127}(r) \wedge \neg\text{HasXFF}(r) \wedge \text{ValidHdrTok}(r) \wedge \neg\text{HasQueryTok}(r)$$

且公网监听面 $\mathcal{P}_{\text{pub}}$ 对一切管理前缀集合 $\Pi_{\text{admin}}$ 无条件硬拒：$\forall p \in \Pi_{\text{admin}},\; \text{Status}_{\text{pub}}(p) = 403$。

---

### F4 · 按路径区间划界的闭拒与单属主 HTTP/1.1 帧安全律（`v1.2.4`）
按路径精准划界请求体上限（避免跨路径一刀切误杀分片上传）：常规与 `/mcp` 路径 $M_{\max} = 4\text{ MiB}$，仅 `PUT /files/upload/*` 独立划区放宽至 $M_{\text{upload}} = 10\text{ MiB}$（左闭右开合法域 $[0, M_{\text{eff}})$）：

$$\lvert \text{body} \rvert \ge M_{\text{eff}}(\text{method}, \text{path}) \implies \big(\text{Status} = 413\big) \wedge \big(\texttt{Connection: close}\big)$$

任何在读取完成前发出的 `4xx` 拒绝响应，若复用 Keep-Alive 连接，**强制义务 $O$**：必先排空请求体再写响应，杜绝同连接后续请求帧错位。

---

### F5 · 纯透传 MCP、物理一键断连与中继每入口隔离律
公网代理只承担传输层鉴权与帧安全，**严禁在网关层植入未经授权的业务启发式拦截（无 `428` 弹窗、无 `423` 软急停、无硬编码自定义 `User-Agent`）**：

$$\text{AuthOK}(r) \wedge \lvert \text{body}(r) \rvert < M_{\max} \implies \text{Proxy}_{\text{pub}}(r) \equiv \text{Passthrough}\big(\text{Upstream}_{\text{MCP}}(r)\big)$$

- **物理一键断连主权**：人类通过本地回环控制面触发 `POST /api/ingress/disconnect-all` 时，必须在有界时间内物理终止全部公网通道子进程、关闭自愈守护并释放全部公网代理监听端口（`running_count = 0` 且 `loopback_only = True`），彻底归零公网暴露面。
- **每入口独立密钥配对（`ENDPOINTS` 律）**：对所有已验真入口（无论主入口还是热备），凡 $\text{tls\_tier}(c) = \texttt{untrusted\_relay}$（如 `ssh_backup`），强制 $\text{StrictHostKeyChecking}=\texttt{yes}$ 且 `ENDPOINTS` 配对独立短期内存令牌 $k_c = \texttt{sshtok\_*}$，外部原始主密钥绝不经中继传输。

---

### F6 · 高纯单质零互导、反提前杂糅与零密钥分发律（Chemical Purity & Anti-Premature-Alloying Law）
设全部通道单质集合为 $\mathcal{L} = \{L_1, \dots, L_5\}$，安装包白名单文件集为 $\mathcal{F}_{\text{dist}}$，秘密模式集为 $\mathcal{S}$：

$$\forall i \neq j,\; \text{ASTImports}(L_i) \cap \{L_j\} = \emptyset, \qquad \forall K \subseteq \mathcal{L},\; \text{Boot}(\mathcal{L} \setminus K) = \text{Alive}$$
$$\forall i,\; \text{Purify}(L_i) \subseteq \text{Boundary}(L_i) \quad (\text{Zero Cross-Crutching}), \qquad \forall f \in \mathcal{F}_{\text{dist}},\; \text{Matches}(f, \mathcal{S}) = \emptyset \;\;(\texttt{FORBIDDEN\_COUNT} = 0)$$

- **单质独立提纯（Zero Cross-Crutching）**：发现单质 $L_i$ 存在客观生命周期缺陷（如纯银 `ssh_backup` 免费层短命换域），必须在 $L_i$ 自身边界内完成物理实测与自闭环提纯，**严禁用相邻单质 $L_j$（如 `cloudflared`）给 $L_i$ 打补丁或掩盖缺陷**。
- **透明配比而非浑浊熔炼（Transparent Blending）**：上层装配与前端只做透明配比，必须诚实暴露每个单质及各槽位自身的纯度、就绪度与作废/轮换状态，严禁将未就绪或已作废的入口静默混入模糊绿灯。

---

### F7 · 正向串行 ⇄ 解耦并行双向线性等价律
设正向四阶段完全串行验证管线为 $\mathcal{S} = \text{Main} \to \text{Lifecycle} \to \text{Watchdog} \to \text{VirtualUser}$，解耦并发生产运行态为 $\mathcal{P}$：

$$\forall q \in \mathcal{Q},\quad \text{Effect}_{\mathcal{S}}(q) = \text{Effect}_{\mathcal{P}}(q) \;\wedge\; \text{Linearizable}(\mathcal{P}, \mathcal{S})$$

凡 $\mathcal{S} \neq \mathcal{P}$ 或出现并发专属偏差（双实例泄漏、事件序号重复/停滞、旧读线程覆写新进程令牌、Windows 原子替换竞态），必须触发反向传播修改代码与文档直至双向归零。

---

### F8 · 反早停与 $\mathcal{V}_5$ 终端预期到达律（Anti-Early-Stop Law）
测试结论禁止坍缩为二值 $\{\mathbf{T}, \mathbf{F}\}$；对每一项核心预期 $s \in \{\text{S1}, \dots, \text{S5}\}$ 定义其**要求到达阶梯** $\text{ReqTier}(s) \in \{\text{T1 沙盒}, \text{T2 本机真公网稳态}, \text{T3 零预装裸机}\}$ 与**实际到达阶梯** $\text{ReachTier}(s)$：

$$\text{ReachTier}(s) < \text{ReqTier}(s) \implies v(s) \preceq \mathbf{SUSP} \quad (\text{严禁凭低阶全绿早停宣称 } \mathbf{T})$$
$$v_{\text{terminal}} = \bigwedge\nolimits_{5\; s \in \text{S1..S5}} v(s)$$

- **反首绿早停**：并发竞态压测必跑多轮（$R \ge 3$ 且全轮零错），真公网探活必经连续多点稳态驻留（$K \ge 3$ 间隔采样 + 进程 PID/内存无退化），严禁单次 200 即收工。
- **反短路早停**：单探针内尽量收集完整子断言而非遇错短路，确保反向传播看见完整故障面。

---

### F9 · 多穿透程序共存零踩踏律（Coexistence Isolation Law）
当宿主机同时运行其他穿透程序或外部控制桥接（如旧 `:18765`、其他 `cloudflared`/`tailscale`/`ngrok` 实例）时，本程序必须满足零劫持、零端口撞死、零覆盖误杀：

1. **主权默认自足**：默认 `station_mode = "builtin"`（自有随机回环端口 + 自有 `bpc_*` 密钥），绝不被外部占用 `:18765` 的陌生服务静默劫持；挂载外部上游须由人类显式切至 `external` 并同步密钥。
2. **控制面让位与身份验真**：`ControlPlaneServer` 遇默认端口被占自动顺延至首个空闲端口写入 `runtime.json`，托盘与启动器读取 `runtime.json` 且强制校验 `role == "control_plane"` 防认错他家服务。
3. **穿透通道零互踩**：`cloudflared` 强制 `--metrics 127.0.0.1:0`；`tailscale_funnel` 启动前只读检查 `funnel status --json`，遇 `:443` 已被他家占用自动退避至 `:8443/:10000`（三口皆占则闭拒，绝不覆写）；`custom_domain` 固定端口被占硬拒报错；`installer/stop_core.ps1` 仅按 `$InstallRoot` 精准停机绝不误杀他家进程。

---

### F10 · 多重反事实依赖排序律（Counterfactual Dependency Ranking Law）
严禁以开发者本机单一环境写死静态排序。对每个通道 $c$ 严格分离**固有六轴属性** $(\mathbf{x}_c, \mathbf{y}_c)$ 与**反事实世界态** $\mathcal{W} \in \{W_0, \dots, W_6\}$ 下的实时调制输出：

$$\text{Score}(c \mid \mathcal{W}) = \Big(\text{Feasibility}_{\mathcal{V}_5}(c \mid \mathcal{W}) \in \{\mathbf{T}, \mathbf{SUSP}, \mathbf{F}\},\; S_{\text{cold}}^{\text{eff}}(c \mid \mathcal{W}),\; S_{\text{upg}}(c)\Big)$$

- **已备零摩擦跃升**：若某通道在世界 $\mathcal{W}$ 中已登录/已配置（如 `W3` 已登 Tailscale 或 `W4` 已配自有域），其有效接入摩擦 $A_c^{\text{eff}} = 2$，自动跃升至前列。
- **缺失/受阻诚实降阶**：二进制缺失或待注册记为 $\mathbf{SUSP}$；处于 `429` 冷却、端口被封、共存冲突（`ERR_NGROK_108` / Funnel 三口全满）或违背合规策略（`forbid_untrusted_relay`）记为 $\mathbf{F}$ 自动让位。
- **反单机过拟合门禁**：排序函数必须在 $W_0\text{–}W_6$ 七个异质反事实世界中产生至少 4 个不同首位通道且全量命中期望，方为通过。

---

### F11 · 载体/运动正交分离与严格三步授权律（Carrier vs. Motion · Strict 3-Step Law）
严格区分**静态载体部署（安装）**与**动态公网运动（连接）**，主路径严格恪守三步边界（$\text{Steps}_{\text{main}} = 3$）：

$$\underbrace{\text{① 点击安装（只装依赖与本地载体，零公网暴露）}}_{\text{Carrier / 载体}} \;\xrightarrow{\text{人类显式授权}}\; \underbrace{\text{② 点击连接（单键启停公网运动 + 掉线自愈）}}_{\text{Motion / 运动}} \;\longrightarrow\; \underbrace{\text{③ 复制提示词（免找密钥直发 Gemini）}}_{\text{Handoff / 交接}}$$

- **分寸感零越权暴露**：`installer/install.ps1`、`installer/open_panel.ps1`、`run_core.py` 与 `Start_GeminiPCCore.vbs` 默认 `--start-line none`——安装只部署依赖、桌面入口与本机回环控制面，**绝不在用户点击第 ② 步前擅自对外开放任何公网通道**；连接后提供「断开公网」（`POST /api/ingress/disconnect-all`）一键停止运动回归静态待命。
- **默认路径零密钥噪音**：默认 `builtin` 引擎自动填密并把密钥/原文框收纳至可展开高级条（仅显式切 `external` 且缺密时自动展开防卡死），第 ③ 步未连接时保持禁用，绝不越过第 ② 步。
- **运动态自愈守护**：仅在用户显式开启连接运动后，`ssh_backup` 与 `cloudflared` 非主动退出才立刻清旧 `public_url` 并按指数退避（`3s → 6s → 12s → 30s`）自愈重连、轮换 `sshtok_*`；用户点击断开即彻底终止自愈。

---

### F12 · 架构伪代码先行、有理版本演进与闭世界模块注册律（Pseudocode-First & Closed-World Registry Law · `v1.5.6`）
为防止长程开发或上下文压缩后在核心运行体中暗自长出未经讨论的功能模块，强制对受控文件集 $\mathcal{F}_{\text{cov}}$（`core/`, `ingress/`, `handshake/`, `station/`, `ui/`, `installer/` 与根目录代码文件）、闭世界编号模块表 $\mathcal{M} = \{M_{01}, \dots, M_{23}\}$（`library/MODULE_REGISTRY.json`，含经人类批准扩编的 `M21` 热调存储、`M22` API 聚合枢纽与 `M23` 独立按线分桶云端沙盒客户端 SDK `station/gpc_client.py`）及禁用漂移符号集 $\mathcal{B}$ 施加三重合取硬门禁：

$$\mathcal{F}_{\text{cov}} = \bigsqcup_{k=1}^{23} \text{Files}(M_k), \qquad \forall f \in \mathcal{F}_{\text{cov}},\;\big(\text{AST}(f) \cup \text{Text}(f)\big) \cap \mathcal{B} = \emptyset$$
$$\forall M_k \in \mathcal{M},\;\exists\, p \in \text{PS}(E_3):\; \text{Versioned}(p) \wedge \text{TracesTo}(p, \text{S1..S5}) \wedge \text{LoggedInLedger}(v_{\text{repo}})$$

- **数据驱动热调节不可越界与不可触碰零信任红线不变量（`M21` `core/tuning.py`）**：
  设允许热调的策略参数集为 $\mathcal{K}_{\text{tune}}$（33 项声明式 Schema，覆盖 `readiness`/`connect`/`ssh_backup`/`proxy`/`station`/`client`/`ui` 7 分组，支持严格 `bool` 校验与 `ui.agent_entry_popup_duration_s` 自动消失时长），零信任物理安全红线集合为 $\mathcal{K}_{\text{zt}}$（回环 6 重、公网管理面 403、SSH `StrictHostKeyChecking=yes`、OS 物理稳定与 `state/` 自保护防线、脱敏规则、禁止禁用词）：
  $$\mathcal{K}_{\text{tune}} \cap \mathcal{K}_{\text{zt}} = \emptyset, \qquad \forall k \in \mathcal{K}_{\text{tune}},\; v_k \in [\min_k, \max_k] \wedge \text{CrossInvariants}(\mathbf{v}) \wedge \text{Secrets}(\mathbf{v}) = \emptyset$$
  任何越界、非法类型（含 `bool` 冒充数值或 `int` 冒充 `bool`、`NaN`/`Inf`）、秘密命中或跨参数违例（`steady >= fast`、`reconnect_max >= reconnect_base`、`upload_mib >= mcp_mib`）必须原子回滚，绝不脏写 `state/runtime_tuning.json`。
- **用户主权、去 PII 自报家门协议与持久化零密钥接入日志律（`v1.4.2`）**：
  经用户明确决策，内置工位 `M13`（`station/builtin_win_control.py`）取消 `Act(launch_app)` 应用白名单与用户文件/目录业务黑名单，仅守 OS 物理稳定与自身 `state/` 控制面完整性，并在 HTTP/MCP `upload_chunk` 实现精确前序偏移 SHA-256 字节校验真幂等回放（同字节返 `idempotent_replay=True`、异字节返 `409 chunk_retry_mismatch`）；改由 `M14` 提示词强制要求云端 Agent 以去 PII 形式自报家门（`AGENT_IDENTITY` = `<代理/模型名 (当前任务简述)>` + `X-Core-Agent-Identity` + `clientInfo`，严禁填写个人邮箱、账号密码或任何密钥）、`M04` 剥离提取并公网 `403` 硬拒 `/api/agent-log`、`M15` 脱敏归档至有界持久化 `state/agent_access_log.json`（最多 200 条）并暴露环回 `GET /api/agent-log` 与 `POST /api/agent-log/clear`、`M20` 托盘动态时长自动消失弹窗（默认 `10s`，受 `ui.agent_entry_popup_duration_s` 驱动）+ 一键断开/关闭程序，以及 `M16`/`M17`/`M18` CLI `agent-log` 与控制台「接入记录」面板构成完整人类主权闭环。
- **独立 API 聚合枢纽信任格有向边律（`M22` `core/api_hub.py`）**：
  对任意注册关系边 $e = (u \to v, \text{relation})$，凡 $\text{relation} = \texttt{downward\_renew}$ 强制满足严格信任格单向向下：
  $$\text{Rank}(\text{tls\_tier}(u)) > \text{Rank}(\text{tls\_tier}(v)) \quad (\texttt{self}=3 > \texttt{provider\_edge}=2 > \texttt{untrusted\_relay}=1)$$
  任何 `untrusted_relay -> provider_edge|self` 反向边在 `register_edge()` 阶段即被硬拒；`/api/tuning` 与 `/api/topology` 在公网代理面 100% 返回 `403`。

- **SHA-256 锁定引导完整性、中立公网离线判别、按线分桶拓扑与正交 `RENEW_VERIFY_KEY` (`rhk_*`) 全线路无条件 Fail-Closed HMAC 续租验签律（`M03`/`M04`/`M14`/`M15`/`M23` · `v1.5.3`）**：
  提示词（`M14` 精简引导模板，第 1 节绝不重复打印明文主密钥）与独立客户端 SDK（`M23` `station/gpc_client.py`）彻底解耦，强制以下密码学、状态机与单源真值不变量：
  1. **已鉴权纯头引导完整性**：客户端经 `POST /mcp` 携带 `X-Core-Bootstrap: client_sdk` 与正常 `Authorization: Bearer` 拉取 `station/gpc_client.py` 原字节 $B$，写入并导入沙盒临时目录的 /tmp/gpc_client.py（`0o600`）当且仅当：
     $$\text{SHA256}(B) = \texttt{CLIENT\_SHA256}_{\text{prompt}}$$
  2. **冷启动域名 SNI 多厂商中立公网离线判别（消除误判本机隧道故障）**：当 `_load_gpc()` 或 `check_sandbox_network()` 全部候选入口均失败且未见任何远端有效响应（`not saw_remote`：排除 `401`/`404`/`405`/`429`、SHA-256 失配及含 `cf-ray`/`x-core-route-epoch`/`x-core-ingress-plane` 远端特征头；透明代理裸 `403`/`407`/`502` 不置位 `saw_remote`）时，使用相同 `User-Agent` 探测多厂商域名 SNI 基线（`one.one.one.one` / `dns.google` / `gstatic.com/generate_204`），仅当任一返回真实 `2xx`/`3xx` 时判定 `net_ok = True`：
     $$(\neg\text{saw\_remote}) \wedge (\neg\text{net\_ok}) \implies \texttt{SANDBOX\_NETWORK\_OFFLINE}, \qquad \text{otherwise} \implies \text{RaiseOriginalError}$$
  3. **按线分桶拓扑、跨波次状态隔离与退役 URL 禁回写不变量（零下标漂移 · `CF-1`–`CF-7`）**：
     - `M23` 跨波次状态缓存绑定 `(initial_urls, sha256(renew_verify_key)[:16])`（`_renew_key_fp` 不匹配直接忽略旧缓存），`_load_state()` 严用严格大于 `c_ep_num > cur_ep_num`；服务端 `M04` 严用 `compare_ep == renew_epoch`（高于真值绝不标 `synced_without_body_epoch` 假绿，而是下发权威头）；客户端 `apply_inband_renew()` 严守同波次 `epoch > cur` 防重放单调性不放宽。
     - `_endpoint_headers()` 单点实时解析最新 `ep`（确保分片上传/下载/续签无感切换最新 `sshtok_*`）；`_set_active_after_success()` 与 `file_url` 更新严禁回写已退役 URL；`mcp_call()` 会话自愈三步（`initialize` → `notifications/initialized` → 原请求重放）累积 `renew_moved` 并追随新槽。
     - 沙盒临时目录状态文件 /tmp/.gpc_state_<hash12>.json（`0o600`）严禁写入 `RENEW_VERIFY_KEY`。
  4. **线上认证凭证与独立永不上线 `RENEW_VERIFY_KEY` (`rhk_*`) 正交分离律**：彻底废除基于 `sshtok_`/`gpc_` 前缀猜测验签键的做法；`M15` 内存生成并在 `disconnect_all()` 轮换独立 `rhk_*` 验签密钥（待机空转 `/api/prompt` 传空串保持 `SECRET_HITS=0`），`M04` 从 `M03`（`core/config_redact.py`）唯一真源 `ALL_SECRET_TOKEN_PREFIXES`（含 `rhk` 与 `core` `{24,}`）派生禁泄前缀，并以 `renew_hmac_key_getter`（兼容回退 `upstream_bearer`）计算：
     $$\sigma = \text{HMAC-SHA256}\big(k_{\text{rhk}},\; \texttt{"gpc-renew-v1:"} \mathbin{\|} \text{encoded}\big)$$
     随 `X-Core-Line-Renew` 附带 `X-Core-Line-Renew-Sig: `$\sigma$；`M04` 的 `X-Core-Bootstrap` `boot_auth` 回退严格限定仅 `external` 模式启用（`builtin` 本地失配即 `401`）。客户端 `M23` 永不将 `self.renew_verify_key` 放入任何出站 HTTP 请求或磁盘状态文件，并对 `apply_inband_renew` 施加**全线路无条件 Fail-Closed 铁律**：若 `self.renew_verify_key` 为空或缺失，无论 `untrusted_relay`、`provider_edge` 还是 `self` 一律拒绝改写路由表（`return False`，零 Fail-Open 回退）；非空时全层一律强制 `hmac.compare_digest(actual_sig, expected_sig)`（缺失或伪造即拒），同时硬锁 `line == "ssh_backup"` $\implies$ `target_tier == "untrusted_relay"` 与 $\text{Rank}(\text{target\_tier}) \le \text{Rank}(\text{src\_tier})$；`504`/`408`/`524`/`Time-out` 均触发 MCP 分片减半重试。
  5. **版本单源与治理门禁**：`VERSION` 为仓库唯一版本真源（`BUILTIN_VERSION`、`ApiHub`、`server.py` 动态读取）；`library/distill_index.py` AST 强制校验 `CLIENT_SDK_VERSION == VERSION`。
  6. **外部制品下载与可执行体原子验活律（`S5` · `M06`/`M19` · `v1.5.4`）**：`Optional ≠ 免原子性`，存在性（`Test-Path`/`is_file()`/`MZ` 头）绝不等于可执行能力——`Python 3.12.8` embed 必钉死官方 SPDX SBOM SHA-256 并在 `$stageDir` 实跑校验版本 `>= 3.10.0` 后再事务替换 `$pyDir`（失败回滚 + `finally` 清理）；`cloudflared` 下载至唯一 `.tmp.exe` 并经 `Test-CloudflaredExecutable`（长度 `>64 KiB` 且实跑 `--version` 退 `0`）后再覆盖；`M06` `find_cloudflared_binary()` 按 `(path, size, mtime_ns)` 缓存 `_is_valid_cloudflared_candidate()` 防半截残片遮蔽健康二进制。
  7. **双阶段「邀请函 ⇄ 鉴权后技能文档」解耦律（`S1`/`S3` · `M04`/`M14`/`M15`/`M18` · `v1.5.5`）**：剪贴板默认仅产出零代码、零风控敏感词的极简第一人称「邀请函」（`build_gemini_agent_invitation`，仅含入口地址、单次出现令牌与带外校验锚点 `CLIENT_SHA256` / 仅连接后 `RENEW_VERIFY_KEY`）；完整操作文档与 `GpcClient` 加载模板必须经已鉴权 `POST /mcp` 纯头门禁 `X-Core-Bootstrap: skill_doc` 获取（与 `client_sdk` 共享严格 `401` 鉴权及 `external`-only 回退），且技能文档正文强制零原始密钥（`scan_text_for_secrets == []`），确保安全穿过 `untrusted_relay`。
  8. **安装/卸载/自解压外壳全链路双语同步律（`S5` · `M19`/`M20` · `v1.5.6`）**：`installer/install.ps1`、`installer/uninstall.ps1`、自解压脚本 Install_GeminiPCCore.ps1 与 `GeminiPCCore_Setup.exe` 共享三级语言解析顺序（显式 `-Lang`/`--lang` → `ingress_prefs.json` `ui.lang` → Windows `CultureInfo.CurrentUICulture`）；显式切换或安装进度窗右上角实时 `EN / 中文` 切换同步原子写入 `ui.lang`，同时严守三步极简零额外强制向导点击。

- **反压缩漂移读前铁律**：任何上下文压缩后或新代理接手前，必须先原文精读 `library/LIBRARY_PPT.md` 与 `library/entropy/E3_PSEUDOCODE_NOTES.md`，并默认采用双端载体分离（描述组守 A 端缓释供给 ⇄ 实施组守 B 端高频施工），降低单会话上下文膨胀与压缩频率。
- **闭世界零暗增**：任何新增/删除/重命名受控运行、界面或安装载体文件，必须同步更新 `library/MODULE_REGISTRY.json` 与 `library/entropy/E3_PSEUDOCODE_NOTES.md`（递进版本号并填写演进理由），否则 `library/distill_index.py` 与双坐标系审计门禁立即失败。
- **静态扫描固有边界**：禁用漂移符号检查在匹配前对源码与禁用词统一去除 `_`、`-`、空白与 `/` 后小写比对（阻断 `KillSwitch` / `kill-switch` / `rule_of_Two` 等变体）；运行时动态字符串拼接混淆属于静态扫描固有限界，由 `P09`/`P12`/`P16` 动态行为测试兜底验证。

---

### F13 · 纯银单质双槽重叠、带内同级续租与提示词作废感知律（Pure Silver Dual-Slot Overlap, In-Band Renewal & Prompt Staleness Law）
针对零依赖 OS 原生 OpenSSH 纯银单质（`M07` `ingress/line_ssh_backup.py::SshBackupLine`）在免费层繁忙期“保进程换域名（低至 ~9.1s）”的实测物理特性，强制三段闭环契约（零跨线污染）：

1. **纯银双槽异步重叠与按源寿命分级轮换（Make-Before-Break · Anti-Gresham · `v1.2.3`）**：
   `M07` 在自身边界内维护独立双槽 $\{ \texttt{slot\_0}, \texttt{slot\_1} \}$（默认冷启动错峰 `stagger_s = 2.0s`），原生解析 CloudEvents v1.0（`run.localhost.tunnel.removed` / `registered` / `notice`）；主动轮换间隔 `proactive_rotate_s` 默认 `None`（按源真实寿命分级：`a.pinggy.io` `3000s` = 50m 对冲 60m 硬上限，`localhost.run` `0.0` 纯 CloudEvents/断线事件驱动绝不人为定时自杀；显式传入 `>0` 值优先尊重覆写，`0.0` 禁用）；**半周期错峰（`/2`）严格仅限同构双槽（两槽同一 provider），异构双槽（`a.pinggy.io:443` + `localhost.run:22`）首轮享满完整 50m**，并暴露每槽诚实生命周期时钟（`uptime_s` / `expected_lifetime_s` / `remaining_s` / `hard_remaining_s` / `next_rotate_in_s` / `rotation_count`）：
   $$\text{Event}(\texttt{removed}, u) \implies u \notin \text{ActiveSlots}(M_{07}), \qquad \text{Event}(\texttt{registered}, u') \implies \text{IssueScoped}(u', \texttt{sshtok\_*})$$
   旧槽令牌在交接后仅于有界宽限窗 $[t_{\text{rot}},\, t_{\text{rot}} + \Delta_{\text{grace}})$（`overlap_grace_s`）内有效，窗满即硬撤销，彻底消除新旧域切换瞬间在途请求 `401`。

2. **纯银单质变化点火带内同级续租与 Pitfall E 脱敏（Zero Cross-Line Leakage · `v1.2.4`）**：
   `M04`（`ingress/proxy_listener.py::IsolatedProxyListener`）剥离客户端内部协商头 `X-Core-Line-Epoch`（绝不透传上游），在合法 `POST /mcp` `200` 响应中按**变化点火**原则：仅当客户端未传 `X-Core-Line-Epoch` 或 `line_epoch > client_line_epoch` 时才下发 `X-Core-Line-Renew`（稳态零凭据载荷，仅保留无秘密的 `X-Core-Route-Epoch` 并同步确认 `delivered_line_epoch`）；`M03`（`core/config_redact.py`）对 `line-renew`/`line_renew` 键名及 `X-Core-Line-Renew: <b64>` 文本头执行脱敏与秘密扫描（封死 Base64 绕过明文正则的 Pitfall E）；对 `untrusted_relay` 施加硬安全不变量：
   $$\text{PrimaryKey} \notin \texttt{X-Core-Line-Renew} \;\wedge\; \forall e \in \texttt{X-Core-Line-Renew}.\text{endpoints},\;\text{line}(e) = c_{\text{self}} \wedge \text{tls\_tier}(e) = \texttt{untrusted\_relay}$$
   `M05`（`ingress/readiness.py`）与 `M14`（`station/gemini_pc_adapter.py::build_gemini_agent_sandbox_prompt`）仅对精确匹配 Pinggy 域后缀（`.pinggy-free.link` / `.free.pinggy.net` / `.pinggy.link`）的请求附带 `X-Pinggy-No-Screen: true`（绝不改 `User-Agent`、绝不滥发给非 Pinggy 域），且沙盒 `_post_mcp()` 显式识别 `200 text/html` 插屏响应以防误把 Pinggy 60m 良币错判；收到更高 `line_epoch` 即按 `line` 原地合并 `ENDPOINTS` 并严禁回显 `X-Core-Line-Renew` 原文，使**物理消融 `cloudflared` 后的 100% 纯银单质**仍可在连续 `removed` 换域下通过两槽蛙跳实现零人工重贴续租。

3. **配比器第 ③ 步主备解连坐感知与诚实预期倒计时（Primary-Bound Staleness & Honest Countdown Law · `v1.2.3`）**：
   `M15` 将 `overview()["prompt_freshness"]` 拆分为 `primary_signature` / `primary_url` / `primary_line` / `primary_provider` / `standby_signature` / `active_urls` / `primary_rotation_count` 与结构化 `primary_countdown`（向后保留 `endpoints_signature`）；`M17/M18` 将复制计数 `currentEntryCopyCount` 与红牌 `copied_stale` / `rotated_fresh` 严格绑定**主入口存活**——末级备槽静默换域绝不将未断的主入口刷红或清零复制计数；若已复制旧入口仍在 `active_urls` 而更高稳主入口就绪，判为温和 `primary_upgraded` 而非谎称“旧入口已销毁”；`primary_countdown` 按主入口物理特性诚实分区（`bounded_countdown` / `session_unbounded` / `fixed_domain` / `dynamic_event` / `reconnecting`），绝不伪造假倒计时。

4. **纯银帕累托多源前沿与自动路由降级（Pareto Multi-Provider Frontier · `v1.2.1`）**：
   纯银单质 `M07` 内部维护互不支配的帕累托源族 $\mathcal{P}_{\text{Ag}} = \{\texttt{a.pinggy.io:443},\; \texttt{localhost.run:22}\}$，配置域为 $\text{provider} \in \{\texttt{"auto"},\; \texttt{"a.pinggy.io"},\; \texttt{"localhost.run"}\}$（默认 `"auto"`，保留单源手动指定的消极自由）：
   $$\text{provider} = \texttt{"auto"} \implies \text{Primary}(\texttt{slot\_0}) = \texttt{a.pinggy.io:443},\quad \text{Primary}(\texttt{slot\_1}) = \texttt{localhost.run:22}$$
   - **单源封口自动降级**：`pin_host_key()` 逐源独立钉选（单源被墙失败不阻断另一源）；若某槽位主选源钉钥或建连连续失败，自动路由降级至 $\mathcal{P}_{\text{Ag}}$ 内的另一存活源（仍在纯银 `M07` 单质边界内自闭环，绝不跨线借力 `cloudflared`）。
   - **严守公钥钉选零降级**：遇 Windows OpenSSH 9.5 `ssh-keyscan` 不支持 `sntrup761x25519-sha512@openssh.com` KEX 返回 0 公钥时，仅允许以**零端口转发（无 `-R/-L/-D`）**单次 `ssh -T -o StrictHostKeyChecking=accept-new` 提取公钥写入受管 `ssh_known_hosts`；**一切承载流量的反向转发隧道 100% 强制 `StrictHostKeyChecking=yes`**。

5. **防劣币驱逐良币与真实送达/复制计数四不变量（Anti-Gresham & Honest Delivery Law · `v1.2.2`）**：
   为防止短命热备（劣币，如 9s 轮换的 `localhost.run`）污染、打断或粘滞挤占长稳主通道（良币，如 60m `a.pinggy.io` 或 `cloudflared`），并杜绝 UI 凭空宣称“已续租”，强制四条硬不变量：
   - **稳定性优先排位与非打断热备**：`M07` 按 `PROVIDER_STABILITY_RANK`（`a.pinggy.io` > `localhost.run`）排序 `public_url()` 与 `active_endpoints()`；仅当主暴露地址 `public_url()` 真正发生变化（或由空转非空）时才通知 `M05` `prober` 重探——热备槽自身换域**绝不**将已验真长稳主槽打回 `STARTING_UNVERIFIED`。
   - **按源寿命分级主动轮换（零误砍）**：`proactive_rotate_s = None` 按源寿命自动分级（`a.pinggy.io` `3000s` = 50m，`localhost.run` `0.0` 事件驱动不定时自杀；仅同构双槽首轮乘 `/2` 错峰，异构双槽享满 50m），显式传入 `>0` 覆写、`0.0` 禁用，避免误杀长稳主槽。
   - **客户端反粘滞良币晋升与周期回迁**：`M14` `_apply_inband_renew()` 在同线收到更靠前的高稳新良币时主动晋升 `ACTIVE_IDX` 至该线首位；`mcp_call()` 当 `ACTIVE_IDX > 0` 且距上次尝试回迁超过 `FAILBACK_INTERVAL_S = 60.0s` 时，温和优先尝试索引 `0` 长稳主入口一次（失败瞬切回 `ACTIVE_IDX` 零中断）。
   - **真实线上送达追踪 + 主备解连坐复制计数 + 优雅扫描收集窗 + 诚实预期倒计时**：`M04` 追踪实际随 `POST /mcp 200` 下发过的 `delivered_line_epoch` 与 `deliveries_count`；`M15` `overview()["prompt_freshness"]` 据此如实暴露 `latest_inband_delivered`（$\text{latest\_inband\_delivered} \iff \text{delivered\_line\_epoch} \ge \text{line\_epoch} > 0$）、拆分 `primary_signature` / `standby_signature` / `active_urls` / `primary_rotation_count` 与 `primary_countdown`，并在点击连接触发多通道并行启动时开启有界收集窗 `settle_window_s = 12.0s`（全通道及纯银双槽提前就绪/终态即立刻结束零空等）；`M18` 按 `primary_signature` 维护 `currentEntryCopyCount`（备槽静默换域绝不清零主入口计数或刷红），区分真销毁 `copied_stale`（`copiedPrimaryUrl not in active_urls`）与温和升级 `primary_upgraded`（旧入口仍在 `active_urls`），并在第 ③ 步以服务端单调时钟锚定平滑渲染诚实 `primary_countdown`（不造假倒计时）。
