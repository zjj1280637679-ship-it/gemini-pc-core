"use strict";

(function () {
  const tokenMeta = document.querySelector('meta[name="core-session"]');
  let SESSION_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";
  const defaultLangMeta = document.querySelector('meta[name="core-default-lang"]');
  const uiLangMeta = document.querySelector('meta[name="core-ui-lang"]');
  const uiLangModeMeta = document.querySelector('meta[name="core-ui-lang-mode"]');
  const SERVER_DEFAULT_LANG = defaultLangMeta ? (defaultLangMeta.getAttribute("content") || "") : "";
  const SERVER_UI_LANG = uiLangMeta ? (uiLangMeta.getAttribute("content") || "") : "";
  const SERVER_UI_LANG_MODE = uiLangModeMeta ? (uiLangModeMeta.getAttribute("content") || "") : "";

  const I18N = {
    zh: {
      heroTitle: "三步直连云端 Gemini",
      heroSub: "安装后默认仅本机待命（不擅自开放公网）→ 由你点击连接 → 复制邀请函给 Gemini（连上后自动获取技能文档）",
      step1Title: "1. 点击安装",
      step2Title: "2. 点击连接",
      step3Title: "3. 复制邀请函",
      disconnectBtn: "断开公网",
      advShow: "密钥、地址与原文 ▾",
      advHide: "收起密钥与原文 ▴",
      ladderTitle: "公网通道选择",
      ladderSub: "免注册通道开箱即用并自动补备；已注册的免费固定域（Tailscale / Dev Tunnels / zrok / ngrok）直接单线直连，不叠加多余路由",
      coldLabel: "免注册 · 免费直连（零账号开箱即用，自动补备）",
      upgLabel: "注册且免费 · 稳定固定域 / 自有域名（单线直连，无需路由）",
      copyPrompt: "复制邀请函给 Gemini",
      copyUrl: "复制地址",
      showKey: "显示",
      hideKey: "隐藏",
      previewShow: "预览原文",
      previewHide: "收起原文",
      startCold: "⚡ 一键连接 / 刷新",
      reprobeAll: "重探",
      langBtn: "EN",
      keyPh: "在此填入访问密钥（仅在本地浏览器内存拼入邀请函，绝不上传）",
      start: "启动",
      reprobe: "重探",
      stop: "停止",
      guide: "引导与配置",
      pinStart: "⚡ 钉选公钥并启动",
      copied: "✓ 已复制到剪贴板，直接粘贴给 Gemini 即可！",
      copiedShort: "✓ 已复制",
      closeDrawer: "× 收起",
      drawerS1: "1. 环境自检与注册引导",
      drawerS2: "2. 参数与本地密钥（仅存 data/，永不入安装包）",
      drawerS3: "3. 复制给本地 Agent（如反重力）帮忙自动配置",
      copyCmd: "复制命令",
      copyAgent: "一键复制给本地 Agent",
      reregister: "重探工位",
      refresh: "刷新",
      optBuiltin: "操控引擎：内置 Windows 原生（默认 · 免冲突零外部依赖）",
      optExternal: "操控引擎：显式挂载外部上游 (:18765)",
      optAuto: "操控引擎：自动（外部优先，缺失用内置）",
      axSec: "安",
      axFast: "速",
      axStab: "稳",
      recopyLatest: "重新复制最新邀请函",
      freshAllExpiredBadge: "旧入口已销毁",
      freshAllExpiredMsg: "旧入口已被销毁，新入口尚未就绪（未传输给代理），正在自动重连换新域…",
      freshStaleBadge: "旧入口已销毁 · 须重复制",
      freshStaleDeliveredMsg: "旧入口已被销毁；新入口已传输给代理，当前入口已复制 0 次（新开对话请重新复制）。",
      freshStaleUndeliveredMsg: "旧入口已被销毁，新入口尚未传输给代理！当前入口已复制 0 次——请立即重新复制给 Gemini！",
      freshRotatedDeliveredMsg: "旧入口已被销毁并换新，新入口已传输给代理，当前入口已复制 0 次。",
      freshRotatedUndeliveredMsg: "旧入口已被销毁并换新，新入口尚未传输给代理，当前入口已复制 0 次——请复制最新入口。",
      freshUpgradedBadge: "更高稳主入口已就绪",
      freshUpgradedMsg: "更高稳主入口已就绪，旧入口仍有效；建议重新复制以切换至更长稳入口。",
      freshStandbyUpdatedMsg: "主入口持续有效，后台备槽已静默更新，无需重复制。",
      hubToggleBtn: "⚙ 运行参数与拓扑",
      hubTitle: "运行参数与模块拓扑",
      hubClose: "× 收起",
      tabTuning: "热调节参数",
      tabTopology: "模块 API 拓扑",
      tabAgentLog: "📋 接入记录",
      agentLogBtn: "📋 接入记录",
      agentLogRefresh: "刷新",
      agentLogClear: "清空记录",
      agentLogEmpty: "暂无云端代理操作记录。连接后，每次接入、工具调用与文件传输都会在此留下脱敏摘要。",
      thAlogTime: "时间",
      thAlogIdentity: "代理身份",
      thAlogPlane: "入口通道",
      thAlogAction: "操作与摘要",
      rotateKeyBtn: "更换密钥",
      unlockTitle: "需要本机会话授权",
      unlockDesc: "为保护多用户本机安全，请通过桌面图标、系统托盘或 python run_core.py open 打开；也可粘贴 state/cli_session.token 中的会话码解锁。",
      unlockPh: "粘贴本地会话码（state/cli_session.token）",
      unlockBtn: "解锁控制台",
      evEntry: "接入",
      evTool: "工具",
      evFile: "文件",
      evUnparsed: "未解析",
      evMcp: "MCP",
      selfReportedYes: "已自报",
      selfReportedNo: "未自报",
      unnamedAgent: "匿名 Agent",
      tuningApply: "应用修改",
      tuningReload: "从 JSON 重载",
      tuningReset: "恢复默认",
      topoRefresh: "刷新拓扑",
      topoNodesTitle: "已注册模块节点",
      topoEdgesTitle: "显式有向关系边",
      thEdgeDir: "流向 (source → target)",
      thEdgeContract: "契约 (contract)",
      thEdgeRel: "关系",
      thEdgeTrust: "信任方向",
      thEdgeDesc: "说明",
      grpReadiness: "探测与迟滞",
      grpColdStart: "冷启动收敛",
      grpSshBackup: "OpenSSH 备选",
      grpProxy: "透明代理",
      grpStation: "内置工位",
      grpClient: "云端客户端",
      grpUi: "通知与交互",
      grpBrowser: "网页控制",
      boolEnabled: "已启用",
      boolDisabled: "已关闭",
      modeImmediate: "立即生效",
      modeNextCycle: "下轮生效",
      modeNextPrompt: "下次提示词生效",
      overriddenBadge: "已改写",
      resetOne: "重置",
    },
    en: {
      heroTitle: "3 Steps to Connect Cloud Gemini",
      heroSub: "Local-only standby after install (never exposes PC unsolicited) -> You click Connect -> Copy Invitation for Gemini (fetches skill doc after auth).",
      step1Title: "1. Install",
      step2Title: "2. Connect",
      step3Title: "3. Copy Invitation",
      disconnectBtn: "Disconnect",
      advShow: "Key, URL & Prompt ▾",
      advHide: "Hide Key & Prompt ▴",
      ladderTitle: "Public Connection Routes",
      ladderSub: "Use No-Signup Free routes for instant start (with automatic fallback), or launch a registered free fixed domain (Tailscale / Dev Tunnels / zrok / ngrok) directly as a single line—no extra routing.",
      coldLabel: "No Signup · Free Direct (Zero account, automatic fallback)",
      upgLabel: "Free Signup · Stable Fixed / Custom Domain (Single line, no extra routing)",
      copyPrompt: "Copy Invitation for Gemini",
      copyUrl: "Copy URL",
      showKey: "Show",
      hideKey: "Hide",
      previewShow: "Preview",
      previewHide: "Hide Preview",
      startCold: "⚡ Connect / Refresh",
      reprobeAll: "Re-Probe",
      langBtn: "中文",
      keyPh: "Enter local access key (stays in browser memory only)",
      start: "Start",
      reprobe: "Re-Probe",
      stop: "Stop",
      guide: "Guide & Setup",
      pinStart: "⚡ Pin Host Key & Start",
      copied: "✓ Copied! Paste directly to Gemini.",
      copiedShort: "✓ Copied",
      closeDrawer: "× Close",
      drawerS1: "1. Diagnostics & Setup Guide",
      drawerS2: "2. Parameters & Local Secrets (data/ only, never packaged)",
      drawerS3: "3. Copy Instructions for Local Agent (e.g. Antigravity)",
      copyCmd: "Copy Command",
      copyAgent: "Copy for Local Agent",
      reregister: "Re-Probe Station",
      refresh: "Refresh",
      optBuiltin: "Engine: Built-in Native Windows (Default · Zero Conflicts)",
      optExternal: "Engine: External Upstream (:18765)",
      optAuto: "Engine: Auto (External First, Built-in Fallback)",
      axSec: "Sec",
      axFast: "Fast",
      axStab: "Fixed",
      recopyLatest: "Re-copy Latest Invitation",
      freshAllExpiredBadge: "Old Entry Destroyed",
      freshAllExpiredMsg: "Old entry has been destroyed; new entry is not ready yet (not transmitted to agent), reconnecting automatically…",
      freshStaleBadge: "Old Entry Destroyed · Re-copy",
      freshStaleDeliveredMsg: "Old entry has been destroyed; new entry transmitted to agent. Current entry copied 0 times (re-copy for new chats).",
      freshStaleUndeliveredMsg: "Old entry has been destroyed; new entry NOT YET transmitted to any agent! Current entry copied 0 times — re-copy now!",
      freshRotatedDeliveredMsg: "Old entry has been destroyed and replaced; new entry transmitted to agent. Current entry copied 0 times.",
      freshRotatedUndeliveredMsg: "Old entry has been destroyed and replaced; new entry NOT YET transmitted to any agent. Current entry copied 0 times — copy latest now.",
      freshUpgradedBadge: "Better Primary Ready",
      freshUpgradedMsg: "A higher-stability primary is now ready (your previously copied entry still works). Re-copy recommended.",
      freshStandbyUpdatedMsg: "Primary stays active; standby slot updated silently in background (no re-copy needed).",
      hubToggleBtn: "⚙ Tuning & Topology",
      hubTitle: "Runtime Tuning & Module Topology",
      hubClose: "× Close",
      tabTuning: "Hot Tuning",
      tabTopology: "Module API Topology",
      tabAgentLog: "📋 Access Log",
      agentLogBtn: "📋 Access Log",
      agentLogRefresh: "Refresh",
      agentLogClear: "Clear Log",
      agentLogEmpty: "No remote agent activity yet. Connections, tool calls, and file transfers will be logged here with redacted summaries.",
      thAlogTime: "Time",
      thAlogIdentity: "Agent Identity",
      thAlogPlane: "Channel",
      thAlogAction: "Action & Summary",
      rotateKeyBtn: "Rotate Key",
      unlockTitle: "Local Session Authorization Required",
      unlockDesc: "For multi-user local protection, open this panel via the Desktop icon, Tray, or `python run_core.py open`, or paste your session code from state/cli_session.token.",
      unlockPh: "Paste local session code (state/cli_session.token)",
      unlockBtn: "Unlock Console",
      evEntry: "Entry",
      evTool: "Tool",
      evFile: "File",
      evUnparsed: "Unparsed",
      evMcp: "MCP",
      selfReportedYes: "Self-Reported",
      selfReportedNo: "Unnamed",
      unnamedAgent: "Unnamed Agent",
      tuningApply: "Apply Changes",
      tuningReload: "Reload JSON",
      tuningReset: "Reset Defaults",
      topoRefresh: "Refresh Topology",
      topoNodesTitle: "Registered Module Nodes",
      topoEdgesTitle: "Explicit Directed Edges",
      thEdgeDir: "Flow (source -> target)",
      thEdgeContract: "Contract",
      thEdgeRel: "Relation",
      thEdgeTrust: "Trust Direction",
      thEdgeDesc: "Description",
      grpReadiness: "Readiness & Hysteresis",
      grpColdStart: "Cold-Start Convergence",
      grpSshBackup: "OpenSSH Fallback",
      grpProxy: "Transparent Proxy",
      grpStation: "Built-in Station",
      grpClient: "Cloud Client",
      grpUi: "Notifications & UI",
      grpBrowser: "Browser Control",
      boolEnabled: "Enabled",
      boolDisabled: "Disabled",
      modeImmediate: "immediate",
      modeNextCycle: "next_cycle",
      modeNextPrompt: "next_prompt",
      overriddenBadge: "Overridden",
      resetOne: "Reset",
    },
  };

  let lang = (function () {
    if (SERVER_UI_LANG_MODE === "manual" && (SERVER_UI_LANG === "zh" || SERVER_UI_LANG === "en")) {
      try { localStorage.setItem("gpc_lang", SERVER_UI_LANG); } catch (e) {}
      return SERVER_UI_LANG;
    }
    try {
      const saved = localStorage.getItem("gpc_lang");
      if (saved === "zh" || saved === "en") return saved;
    } catch (e) {}
    if (SERVER_DEFAULT_LANG === "zh" || SERVER_DEFAULT_LANG === "en") {
      return SERVER_DEFAULT_LANG;
    }
    const nav = ((navigator && navigator.language) || "").toLowerCase();
    return nav.startsWith("zh") ? "zh" : "en";
  })();
  function t(k) { return (I18N[lang] && I18N[lang][k]) || I18N.zh[k] || k; }

  const elBanner = document.getElementById("stage-banner");
  const elAgentPresenceBadge = document.getElementById("agent-presence-badge");
  const elPromptState = document.getElementById("prompt-state");
  const elPrimaryText = document.getElementById("primary-endpoint-text");
  const elStandbyPill = document.getElementById("standby-pill");
  const elBtnCopyPrimary = document.getElementById("btn-copy-primary");
  const elKeyInput = document.getElementById("key-input");
  const elPromptBox = document.getElementById("prompt-box");
  const elCopyToast = document.getElementById("copy-toast");
  const elColdGrid = document.getElementById("cold-grid");
  const elUpgradeGrid = document.getElementById("upgrade-grid");
  const elNotice = document.getElementById("ingress-notice");
  const elSecretOnce = document.getElementById("secret-once-box");
  const elDrawer = document.getElementById("drawer-box");
  const elDrawerHeading = document.getElementById("drawer-heading");
  const elDrawerSummary = document.getElementById("drawer-summary");
  const elDrawerDiag = document.getElementById("drawer-diag");
  const elDrawerSteps = document.getElementById("drawer-steps");
  const elDrawerActionLink = document.getElementById("drawer-action-link");
  const elDrawerLink = document.getElementById("drawer-signup-link");
  const elDrawerCmd = document.getElementById("drawer-cmd-preview");
  const elDrawerForm = document.getElementById("drawer-form");
  const elDrawerAgent = document.getElementById("drawer-agent-prompt");
  const elFooter = document.getElementById("footer-status");
  const elBtnTogglePreview = document.getElementById("btn-toggle-preview");
  const elBtnFillBuiltin = document.getElementById("btn-fill-builtin");
  const elBtnRotateBuiltin = document.getElementById("btn-rotate-builtin-key");
  const elUnlockCard = document.getElementById("panel-unlock-card");
  const elUnlockInput = document.getElementById("panel-unlock-input");
  const elBtnUnlock = document.getElementById("btn-panel-unlock");
  const elUnlockErr = document.getElementById("panel-unlock-err");
  const elKeyHint = document.getElementById("key-hint");
  const elSelEngineMode = document.getElementById("sel-engine-mode");
  const elStepCard1 = document.getElementById("step-card-1");
  const elStepCard2 = document.getElementById("step-card-2");
  const elStepCard3 = document.getElementById("step-card-3");
  const elStepNum1 = document.getElementById("step-num-1");
  const elStepNum2 = document.getElementById("step-num-2");
  const elStepNum3 = document.getElementById("step-num-3");
  const elStep1Badge = document.getElementById("step1-badge");
  const elStep2Badge = document.getElementById("step2-badge");
  const elStep3Badge = document.getElementById("step3-badge");
  const elStep1Desc = document.getElementById("step1-desc");
  const elStep2Desc = document.getElementById("step2-desc");
  const elStep3Desc = document.getElementById("step3-desc");
  const elStep3Countdown = document.getElementById("step3-countdown");
  const elStep3FreshnessNote = document.getElementById("step3-freshness-note");
  const elBtnStep1Recover = document.getElementById("btn-step1-recover");
  const elBtnStepConnect = document.getElementById("btn-step-connect");
  const elBtnStepDisconnect = document.getElementById("btn-step-disconnect");
  const elBtnCopyPrompt = document.getElementById("btn-copy-prompt");
  const elAdvPanel = document.getElementById("adv-panel");
  const elBtnToggleAdv = document.getElementById("btn-toggle-adv");
  const elBtnToggleHub = document.getElementById("btn-toggle-tuning-hub");
  const elBtnToggleAgentLog = document.getElementById("btn-toggle-agent-log");
  const elHubPanel = document.getElementById("tuning-hub-panel");
  const elBtnCloseHub = document.getElementById("btn-close-tuning-hub");
  const elBtnTabTuning = document.getElementById("btn-tab-tuning");
  const elBtnTabTopology = document.getElementById("btn-tab-topology");
  const elBtnTabAgentLog = document.getElementById("tab-btn-agent-log");
  const elTabTuning = document.getElementById("tab-tuning");
  const elTabTopology = document.getElementById("tab-topology");
  const elTabAgentLog = document.getElementById("tab-agent-log");
  const elBtnAgentLogRefresh = document.getElementById("btn-agent-log-refresh");
  const elBtnAgentLogClear = document.getElementById("btn-agent-log-clear");
  const elAgentLogMeta = document.getElementById("agent-log-meta");
  const elAgentLogNotice = document.getElementById("agent-log-notice");
  const elAgentLogEmpty = document.getElementById("agent-log-empty");
  const elAgentLogTableWrap = document.getElementById("agent-log-table-wrap");
  const elAgentLogBody = document.getElementById("agent-log-body");
  const elBtnTuningApply = document.getElementById("btn-tuning-apply");
  const elBtnTuningReload = document.getElementById("btn-tuning-reload");
  const elBtnTuningReset = document.getElementById("btn-tuning-reset");
  const elTuningMeta = document.getElementById("tuning-meta");
  const elTuningNotice = document.getElementById("tuning-notice");
  const elTuningGroupsBox = document.getElementById("tuning-groups-box");
  const elBtnTopoRefresh = document.getElementById("btn-topo-refresh");
  const elTopoMeta = document.getElementById("topo-meta");
  const elTopoNotice = document.getElementById("topo-notice");
  const elTopoNodesBox = document.getElementById("topo-nodes-box");
  const elTopoEdgesBody = document.getElementById("topo-edges-body");

  let latestTemplate = "";
  let latestPromptReady = false;
  let latestOverview = null;
  let activeDrawerLine = null;
  let lastDrawerFormKey = "";
  let lastOverviewSig = "";
  let pollTimer = null;
  let primaryUrlCurrent = "";
  let builtinAutoFilled = false;
  let connectBusy = false;
  let step3Copied = false;
  let hasCopiedOnce = false;
  let hasEverBeenReady = false;
  let connectBaselineExpiredCount = 0;
  let copiedSignature = "";
  let currentEntrySig = "";
  let currentEntryCopyCount = 0;
  let prevCopiedSignature = "";
  let copiedPrimaryUrl = "";
  let copiedStandbySig = "";
  let copiedAtEpoch = 0;
  let lastSeenRotatedEpoch = 0;
  let countdownAnchor = null;
  let userOpenedAdv = false;
  let hubOpen = false;
  let hubActiveTab = "tuning";
  let tuningSnapshot = null;
  let tuningDraft = {};
  let topologySnapshot = null;
  let agentLogSnapshot = null;
  let tuningBusy = false;

  async function api(path, method, body) {
    const opts = {
      method: method || "GET",
      headers: { "X-Core-Token": SESSION_TOKEN, "Accept": "application/json" },
    };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    let data = {};
    try { data = await resp.json(); } catch (e) { data = { ok: false, error: "http_" + resp.status }; }
    data._httpStatus = resp.status;
    return data;
  }

  function clearChildren(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function setBadge(el, kind, text) {
    el.textContent = text;
    el.className = "badge " + kind;
  }

  function showNotice(kind, text) {
    elNotice.className = "notice show " + kind;
    elNotice.textContent = text;
  }

  function clearNotice() {
    elNotice.className = "notice";
    elNotice.textContent = "";
  }

  function flashButtonCopied(btn, restoreFn) {
    if (!btn) return;
    const origText = btn.textContent;
    btn.textContent = t("copiedShort");
    setTimeout(function () {
      if (btn.textContent === t("copiedShort")) {
        btn.textContent = restoreFn ? restoreFn() : origText;
      }
    }, 2200);
  }

  async function copyText(str, msgEl) {
    try {
      await navigator.clipboard.writeText(str);
    } catch (e) {
      const ta = document.createElement("textarea");
      ta.value = str;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    if (msgEl) {
      msgEl.textContent = t("copied");
      setTimeout(function () { if (msgEl.textContent === t("copied")) msgEl.textContent = ""; }, 3000);
    }
  }

  function showOneTimeSecret(label, value) {
    clearChildren(elSecretOnce);
    elSecretOnce.className = "notice show info";
    const strong = document.createElement("strong");
    strong.textContent = label + ": ";
    const code = document.createElement("span");
    code.className = "mono";
    code.textContent = value;
    const btn = document.createElement("button");
    btn.className = "sm";
    btn.style.marginLeft = "8px";
    btn.textContent = lang === "en" ? "Copy Secret" : "复制一次性密钥";
    btn.addEventListener("click", function () { copyText(value, elCopyToast); });
    const hide = document.createElement("button");
    hide.className = "ghost sm";
    hide.textContent = lang === "en" ? "Hide" : "隐藏";
    hide.addEventListener("click", function () { elSecretOnce.className = "notice info"; clearChildren(elSecretOnce); });
    elSecretOnce.appendChild(strong);
    elSecretOnce.appendChild(code);
    elSecretOnce.appendChild(btn);
    elSecretOnce.appendChild(hide);
  }

  function applyStaticLang() {
    document.documentElement.lang = lang === "en" ? "en" : "zh-CN";
    document.getElementById("t-hero-title").textContent = t("heroTitle");
    document.getElementById("t-hero-sub").textContent = t("heroSub");
    document.getElementById("t-step1-title").textContent = t("step1Title");
    document.getElementById("t-step2-title").textContent = t("step2Title");
    document.getElementById("t-step3-title").textContent = t("step3Title");
    document.getElementById("t-ladder-title").textContent = t("ladderTitle");
    document.getElementById("t-ladder-sub").textContent = t("ladderSub");
    document.getElementById("t-cold-label").textContent = t("coldLabel");
    document.getElementById("t-upgrade-label").textContent = t("upgLabel");
    elBtnCopyPrimary.textContent = t("copyUrl");
    document.getElementById("btn-toggle-key").textContent = elKeyInput.type === "password" ? t("showKey") : t("hideKey");
    document.getElementById("btn-fallback-start").textContent = t("startCold");
    document.getElementById("btn-probe-all").textContent = t("reprobeAll");
    document.getElementById("btn-lang").textContent = t("langBtn");
    document.getElementById("btn-close-drawer").textContent = t("closeDrawer");
    document.getElementById("t-drawer-s1").textContent = t("drawerS1");
    document.getElementById("t-drawer-s2").textContent = t("drawerS2");
    document.getElementById("t-drawer-s3").textContent = t("drawerS3");
    document.getElementById("btn-copy-install-cmd").textContent = t("copyCmd");
    document.getElementById("btn-copy-agent-cmd").textContent = t("copyAgent");
    document.getElementById("btn-reregister").textContent = t("reregister");
    document.getElementById("btn-refresh").textContent = t("refresh");
    elBtnToggleAdv.textContent = elAdvPanel.classList.contains("hidden") ? t("advShow") : t("advHide");
    Array.prototype.forEach.call(elSelEngineMode.options, function (op) {
      if (op.value === "builtin") op.textContent = t("optBuiltin");
      else if (op.value === "external") op.textContent = t("optExternal");
      else if (op.value === "auto") op.textContent = t("optAuto");
    });
    elKeyInput.placeholder = t("keyPh");
    elBtnTogglePreview.textContent = elPromptBox.classList.contains("hidden") ? t("previewShow") : t("previewHide");
    if (elBtnToggleHub) elBtnToggleHub.textContent = t("hubToggleBtn");
    const elHubTitle = document.getElementById("t-hub-title");
    if (elHubTitle) elHubTitle.textContent = t("hubTitle");
    if (elBtnCloseHub) elBtnCloseHub.textContent = t("hubClose");
    if (elBtnTabTuning) elBtnTabTuning.textContent = t("tabTuning");
    if (elBtnTabTopology) elBtnTabTopology.textContent = t("tabTopology");
    if (elBtnTabAgentLog) elBtnTabAgentLog.textContent = t("tabAgentLog");
    if (elBtnToggleAgentLog) updateAgentLogFooterBtn();
    if (elBtnAgentLogRefresh) elBtnAgentLogRefresh.textContent = t("agentLogRefresh");
    if (elBtnAgentLogClear) elBtnAgentLogClear.textContent = t("agentLogClear");
    if (elBtnRotateBuiltin) elBtnRotateBuiltin.textContent = t("rotateKeyBtn");
    const elUnlockTitle = document.getElementById("t-unlock-title");
    if (elUnlockTitle) elUnlockTitle.textContent = t("unlockTitle");
    const elUnlockDesc = document.getElementById("t-unlock-desc");
    if (elUnlockDesc) elUnlockDesc.textContent = t("unlockDesc");
    if (elUnlockInput) elUnlockInput.placeholder = t("unlockPh");
    if (elBtnUnlock) elBtnUnlock.textContent = t("unlockBtn");
    if (elBtnTuningApply) elBtnTuningApply.textContent = t("tuningApply");
    if (elBtnTuningReload) elBtnTuningReload.textContent = t("tuningReload");
    if (elBtnTuningReset) elBtnTuningReset.textContent = t("tuningReset");
    if (elBtnTopoRefresh) elBtnTopoRefresh.textContent = t("topoRefresh");
    const elNodesTitle = document.getElementById("t-topo-nodes-title");
    if (elNodesTitle) elNodesTitle.textContent = t("topoNodesTitle");
    const elEdgesTitle = document.getElementById("t-topo-edges-title");
    if (elEdgesTitle) elEdgesTitle.textContent = t("topoEdgesTitle");
    const thMap = [
      ["th-edge-dir", "thEdgeDir"],
      ["th-edge-contract", "thEdgeContract"],
      ["th-edge-rel", "thEdgeRel"],
      ["th-edge-trust", "thEdgeTrust"],
      ["th-edge-desc", "thEdgeDesc"],
      ["th-alog-time", "thAlogTime"],
      ["th-alog-identity", "thAlogIdentity"],
      ["th-alog-plane", "thAlogPlane"],
      ["th-alog-action", "thAlogAction"],
    ];
    thMap.forEach(function (pair) {
      const th = document.getElementById(pair[0]);
      if (th) th.textContent = t(pair[1]);
    });
  }

  function renderPrompt() {
    const fallbackPh = lang === "en" ? "<ENTER_YOUR_ACCESS_KEY>" : "<在此填入你的访问密钥>";
    const k = (elKeyInput.value || "").trim() || fallbackPh;
    elPromptBox.value = latestTemplate
      .split("<在此填入你的访问密钥>").join(k)
      .split("<ENTER_YOUR_ACCESS_KEY>").join(k);
  }

  function makePill(text, cls) {
    const s = document.createElement("span");
    s.className = "dot-pill" + (cls ? " " + cls : "");
    s.textContent = text;
    return s;
  }

  function buildChannelCard(ln) {
    const sc = ln.scores || { cold: { total: 0 }, upgrade: { secure: 1, fast: 1, stable: 1, total: 3 }, total: 0 };
    const d = ln.diagnostics || {};
    const card = document.createElement("div");
    card.className =
      "ch-card" +
      (ln.ready_verified ? " ready" : sc.recommended_upgrade ? " featured" : "") +
      (activeDrawerLine === ln.name ? " selected" : "");

    const top = document.createElement("div");
    const head = document.createElement("div");
    head.className = "between";

    const title = document.createElement("strong");
    title.style.fontSize = "14px";
    const niceName = {
      cloudflared: d.mode === "named"
        ? (lang === "en" ? "Cloudflare Named Tunnel" : "Cloudflare 固定域")
        : "Cloudflare Quick",
      ssh_backup: lang === "en" ? "Windows Built-in OpenSSH" : "Windows 内置 OpenSSH",
      tailscale_funnel: "Tailscale Funnel",
      devtunnel: "Microsoft Dev Tunnels",
      zrok: "zrok (OpenZiti)",
      ngrok: "ngrok",
      custom_domain: lang === "en" ? "Custom Domain / Reverse Proxy" : "自定义域名 / 反代",
    }[ln.name] || ln.name;
    title.textContent = niceName;

    const statusBadge = document.createElement("span");
    if (ln.fallback_role === "primary") {
      setBadge(statusBadge, "ok", lang === "en" ? "Primary" : "主入口");
    } else if (ln.fallback_role === "hot_standby") {
      setBadge(statusBadge, "ok", lang === "en" ? "Hot Standby" : "热备就绪");
    } else if (ln.running) {
      setBadge(statusBadge, "warn", lang === "en" ? "Probing" : "探活中");
    } else {
      setBadge(statusBadge, "soft", lang === "en" ? "Idle" : "未启用");
    }
    head.appendChild(title);
    head.appendChild(statusBadge);
    top.appendChild(head);

    // Clear, jargon-free route characteristics
    const axes = document.createElement("div");
    axes.className = "axes";
    axes.style.marginTop = "6px";
    const eff = sc.effective || { feasibility_v5: "SUSP", effective_cold: sc.cold.total };
    const isEnCard = lang === "en";
    if (ln.name === "cloudflared") {
      if (d.mode === "named") {
        axes.appendChild(makePill(isEnCard ? "Account · Fixed Domain" : "需账号 · 固定域名", "hi"));
        axes.appendChild(makePill(isEnCard ? "Single Line" : "单线直连", "hi"));
      } else {
        axes.appendChild(makePill(isEnCard ? "No Signup" : "免注册", "hi"));
        axes.appendChild(makePill(isEnCard ? "Free" : "免费", "hi"));
        axes.appendChild(makePill(isEnCard ? "Temporary URL" : "临时域名", ""));
      }
    } else if (ln.name === "ssh_backup") {
      axes.appendChild(makePill(isEnCard ? "No Signup" : "免注册", "hi"));
      axes.appendChild(makePill(isEnCard ? "Free" : "免费", "hi"));
      axes.appendChild(makePill(isEnCard ? "Relay Fallback" : "中继备选", "lo"));
    } else if (ln.name === "tailscale_funnel") {
      axes.appendChild(makePill(isEnCard ? "Free Signup (Google)" : "免费注册 (Google)", "hi"));
      axes.appendChild(makePill(isEnCard ? "Permanent *.ts.net" : "永久 *.ts.net", "hi"));
      axes.appendChild(makePill(isEnCard ? "Single Line · No Routing" : "单线直连 · 无路由", ""));
      if (d.binary_installed && d.logged_in && !d.all_funnel_ports_occupied) {
        axes.appendChild(makePill(isEnCard ? "Signed In · Ready" : "已登录可直启", "hi"));
      }
    } else if (ln.name === "devtunnel") {
      axes.appendChild(makePill(isEnCard ? "Free Signup (MS/GitHub)" : "免费注册 (微软/GitHub)", "hi"));
      axes.appendChild(makePill(isEnCard ? "5 GB/mo · Persistent" : "5 GB/月 · 持久域", "hi"));
      axes.appendChild(makePill(isEnCard ? "Single Line · No Routing" : "单线直连 · 无路由", ""));
      if (d.binary_installed && d.logged_in) {
        axes.appendChild(makePill(isEnCard ? "Signed In · Ready" : "已登录可直启", "hi"));
      }
    } else if (ln.name === "zrok") {
      axes.appendChild(makePill(isEnCard ? "Free Signup · OSS" : "免费注册 · 开源", "hi"));
      axes.appendChild(makePill(isEnCard ? "5 GB/day · Large Files" : "5 GB/天 · 适合大文件", "hi"));
      axes.appendChild(makePill(isEnCard ? "Single Line · No Routing" : "单线直连 · 无路由", ""));
      if (d.binary_installed && d.enabled) {
        axes.appendChild(makePill(isEnCard ? "Enabled · Ready" : "环境已激活", "hi"));
      }
    } else if (ln.name === "ngrok") {
      axes.appendChild(makePill(isEnCard ? "Free Signup" : "免费注册", "hi"));
      axes.appendChild(makePill(isEnCard ? "Free Static Domain" : "免费静态域", "hi"));
      axes.appendChild(makePill(isEnCard ? "Single Line · No Routing" : "单线直连 · 无路由", ""));
      if (d.explicitly_configured || d.has_system_authtoken) {
        axes.appendChild(makePill(isEnCard ? "Token Ready" : "凭据已就绪", "hi"));
      }
    } else if (ln.name === "custom_domain") {
      axes.appendChild(makePill(isEnCard ? "Own Domain" : "自有域名", ""));
      axes.appendChild(makePill(isEnCard ? "Self-Hosted TLS" : "反代自控", "hi"));
      axes.appendChild(makePill(isEnCard ? "Single Line" : "单线直连", ""));
    }
    if (eff.feasibility_v5 === "F") {
      axes.appendChild(makePill(isEnCard ? "Blocked on Host" : "本机受阻", "lo"));
    }
    top.appendChild(axes);

    const addr = document.createElement("div");
    addr.className = "mono";
    addr.style.marginTop = "7px";
    addr.style.color = ln.public_url ? "var(--ink)" : "var(--muted)";
    if (ln.public_url) {
      let slotHint = "";
      if (ln.name === "ssh_backup" && ln.extra_status && Array.isArray(ln.extra_status.slots)) {
        const activeProvs = ln.extra_status.slots
          .filter(function (s) { return s && s.running && s.public_url && s.provider; })
          .map(function (s) { return s.slot_id + ":" + s.provider; });
        if (activeProvs.length > 0) {
          slotHint = " [" + activeProvs.join(" + ") + "]";
        }
      }
      addr.textContent = ln.public_url + (ln.latency_ms != null ? " · " + ln.latency_ms + "ms" : "") + slotHint;
    } else if (ln.configured_url) {
      addr.textContent = ln.configured_url + " (" + (ln.last_reason || "idle") + ")";
    } else if (ln.name === "tailscale_funnel" && d.dns_name) {
      addr.textContent = "https://" + d.dns_name + " (" + (d.logged_in ? "已登录待启" : "待登录") + ")";
    } else {
      addr.textContent = (lang === "en" ? "Status: " : "状态: ") + (ln.last_reason || "idle");
    }
    top.appendChild(addr);
    card.appendChild(top);

    const actions = document.createElement("div");
    actions.className = "row";
    actions.style.marginTop = "2px";

    if (ln.name === "ssh_backup" && !ln.running && !d.known_hosts_pinned) {
      const bPin = document.createElement("button");
      bPin.className = "ok-btn sm";
      bPin.textContent = t("pinStart");
      bPin.addEventListener("click", async function () {
        showNotice("info", "正在调用 ssh-keyscan 钉选主机公钥并启动...");
        const res = await api("/api/lines/ssh_backup/pin-and-start", "POST", { provider: d.provider || "auto" });
        if (!res.ok) {
          openDrawer(ln.name);
          showNotice("err", "SSH 启动失败: " + (res.error || "unknown"));
        } else {
          showNotice("ok", "SSH 主机公钥已钉选并启动！");
          if (res.line && res.line.ephemeral_ssh_token) {
            showOneTimeSecret("SSH 临时隔离令牌 (仅显示一次)", res.line.ephemeral_ssh_token);
          }
        }
        await refresh();
      });
      actions.appendChild(bPin);
    } else {
      const bStart = document.createElement("button");
      bStart.className = (ln.ready_verified ? "" : "primary ") + "sm";
      bStart.textContent = ln.running ? t("reprobe") : t("start");
      bStart.addEventListener("click", async function () {
        const act = ln.running ? "probe" : "start";
        const res = await api("/api/lines/" + encodeURIComponent(ln.name) + "/" + act, "POST", {});
        if (!res.ok) {
          openDrawer(ln.name);
          showNotice("err", niceName + " 需要先完成配置: " + (res.error || "unknown"));
        } else {
          showNotice("ok", niceName + (act === "probe" ? " 已重探。" : " 已启动，正在公网验真..."));
          if (res.line && res.line.ephemeral_ssh_token) {
            showOneTimeSecret("SSH 临时隔离令牌 (仅显示一次)", res.line.ephemeral_ssh_token);
          }
        }
        await refresh();
      });
      actions.appendChild(bStart);
    }

    if (ln.running) {
      const bStop = document.createElement("button");
      bStop.className = "sm";
      bStop.textContent = t("stop");
      bStop.addEventListener("click", async function () {
        const res = await api("/api/lines/" + encodeURIComponent(ln.name) + "/stop", "POST", {});
        showNotice(res.ok ? "info" : "err", res.ok ? niceName + " 已停止。" : "停止失败: " + res.error);
        await refresh();
      });
      actions.appendChild(bStop);
    }

    const bGuide = document.createElement("button");
    bGuide.className = "ghost sm";
    bGuide.textContent = t("guide");
    bGuide.addEventListener("click", function () {
      if (activeDrawerLine === ln.name) {
        activeDrawerLine = null;
        lastDrawerFormKey = "";
        elDrawer.classList.add("hidden");
        renderCards((latestOverview && latestOverview.lines) || []);
      } else {
        openDrawer(ln.name);
      }
    });
    actions.appendChild(bGuide);

    card.appendChild(actions);
    return card;
  }

  function renderCards(lines) {
    clearChildren(elColdGrid);
    clearChildren(elUpgradeGrid);
    (lines || []).forEach(function (ln) {
      const sc = ln.scores || {};
      const stage = sc.stage || "free_upgrade";
      const card = buildChannelCard(ln);
      if (stage === "cold_start") {
        elColdGrid.appendChild(card);
      } else {
        elUpgradeGrid.appendChild(card);
      }
    });
  }

  function openDrawer(lineName) {
    activeDrawerLine = lineName;
    lastDrawerFormKey = "";
    elDrawer.classList.remove("hidden");
    if (latestOverview) {
      renderCards(latestOverview.lines || []);
      renderDrawer(latestOverview.lines || []);
    }
    elDrawer.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function addField(parent, labelText, el) {
    const wrap = document.createElement("div");
    wrap.className = "field";
    const l = document.createElement("label");
    l.textContent = labelText;
    wrap.appendChild(l);
    wrap.appendChild(el);
    parent.appendChild(wrap);
  }

  function renderDrawer(lines) {
    if (!activeDrawerLine) {
      elDrawer.classList.add("hidden");
      return;
    }
    const ln = (lines || []).find(function (x) { return x.name === activeDrawerLine; });
    if (!ln) { elDrawer.classList.add("hidden"); return; }
    elDrawer.classList.remove("hidden");
    const g = ln.guidance || {};
    const d = ln.diagnostics || {};

    elDrawerHeading.textContent = lang === "en" ? (g.title_en || ln.name) : (g.title_zh || ln.name);
    elDrawerSummary.textContent = lang === "en" ? (g.summary_en || "") : (g.summary_zh || "");

    clearChildren(elDrawerDiag);
    Object.keys(d).forEach(function (k) {
      if (k === "auth_url" || k === "funnel_enable_url") return;
      const v = d[k];
      if (v === null || v === undefined || v === "" || Array.isArray(v)) return;
      elDrawerDiag.appendChild(makePill(k + ": " + String(v), v === true ? "hi" : v === false ? "lo" : ""));
    });

    clearChildren(elDrawerSteps);
    ((lang === "en" ? g.steps_en : g.steps_zh) || []).forEach(function (s) {
      const li = document.createElement("li");
      li.textContent = s;
      elDrawerSteps.appendChild(li);
    });

    if (elDrawerActionLink) {
      if (ln.name === "tailscale_funnel" && d.funnel_enable_url) {
        elDrawerActionLink.href = String(d.funnel_enable_url);
        elDrawerActionLink.textContent = lang === "en" ? "⚡ Enable Funnel in Browser" : "⚡ 一键前往 Tailscale 开启 Funnel";
        elDrawerActionLink.classList.remove("hidden");
      } else if (ln.name === "tailscale_funnel" && !d.logged_in && d.auth_url) {
        elDrawerActionLink.href = String(d.auth_url);
        elDrawerActionLink.textContent = lang === "en" ? "⚡ Sign In to Tailscale" : "⚡ 打开 Tailscale 登录页";
        elDrawerActionLink.classList.remove("hidden");
      } else {
        elDrawerActionLink.href = "#";
        elDrawerActionLink.textContent = "";
        elDrawerActionLink.classList.add("hidden");
      }
    }

    elDrawerLink.href = g.signup_url || "#";
    elDrawerLink.textContent = lang === "en" ? (g.signup_label_en || "Open Website") : (g.signup_label_zh || "打开官网");
    const cmdText = (g.install_cmd || "").trim();
    elDrawerCmd.textContent = cmdText;
    elDrawerCmd.classList.toggle("hidden", !cmdText);
    elDrawerAgent.value = lang === "en" ? (g.agent_assist_prompt_en || "") : (g.agent_assist_prompt_zh || "");

    const fk = ln.name + ":" + lang + ":" + (ln.name === "ngrok" ? (d.has_system_authtoken ? "sys" : "nosys") + ":" + (d.explicitly_configured ? "cfg" : "nocfg") : "");
    if (lastDrawerFormKey === fk) return;
    lastDrawerFormKey = fk;
    clearChildren(elDrawerForm);

    const grid = document.createElement("div");
    grid.className = "form-grid";

    const isEn = lang === "en";
    if (ln.name === "cloudflared") {
      const selMode = document.createElement("select");
      [
        ["quick", isEn ? "Quick (No Signup · Temporary URL)" : "Quick（免注册 · 临时地址）"],
        ["named", isEn ? "Named (Own Account · Fixed Domain)" : "Named（需账号 · 自有固定域）"],
      ].forEach(function (o) {
        const op = document.createElement("option"); op.value = o[0]; op.textContent = o[1];
        if ((d.mode || "quick") === o[0]) op.selected = true;
        selMode.appendChild(op);
      });
      addField(grid, isEn ? "Mode" : "模式", selMode);
      const inpUrl = document.createElement("input"); inpUrl.type = "text"; inpUrl.value = d.named_public_url || ""; inpUrl.placeholder = "https://pc.yourdomain.com";
      addField(grid, isEn ? "Fixed Domain (Named only)" : "固定域名（仅 Named）", inpUrl);
      const inpTok = document.createElement("input"); inpTok.type = "password"; inpTok.placeholder = d.has_named_token ? (isEn ? "Saved (leave blank to keep)" : "已保存（留空不变）") : "TUNNEL_TOKEN";
      addField(grid, "TUNNEL_TOKEN", inpTok);
      elDrawerForm.appendChild(grid);

      const act = document.createElement("div"); act.className = "row"; act.style.marginTop = "10px";
      const bSave = document.createElement("button"); bSave.className = "primary sm"; bSave.textContent = isEn ? "Save & Restart" : "保存并重启";
      bSave.addEventListener("click", async function () {
        const res = await api("/api/lines/cloudflared/configure", "POST", {
          mode: selMode.value, named_public_url: inpUrl.value, named_tunnel_token: inpTok.value || undefined, restart: true,
        });
        showNotice(res.ok ? "ok" : "err", res.ok ? (isEn ? "Cloudflare config applied." : "Cloudflare 配置已应用。") : ((isEn ? "Failed: " : "失败: ") + res.error));
        lastDrawerFormKey = ""; lastOverviewSig = ""; await refresh();
      });
      act.appendChild(bSave);
      elDrawerForm.appendChild(act);
    } else if (ln.name === "ssh_backup") {
      const selProv = document.createElement("select");
      const provLabels = {
        auto: isEn
          ? "Auto Fallback (Default · 443 Pinggy 60m <-> 22 localhost.run)"
          : "自动双源备选（默认 · 443 Pinggy 60m ⇄ 22 localhost.run）",
        "a.pinggy.io": isEn
          ? "a.pinggy.io (Port 443 Only · 60m Lifetime)"
          : "a.pinggy.io（仅 443 端口 · 60 分钟长效）",
        "localhost.run": isEn
          ? "localhost.run (Port 22 Only · Dual-Slot)"
          : "localhost.run（仅 22 端口 · 同 IP 双并发）",
      };
      (d.supported_providers || ["auto", "a.pinggy.io", "localhost.run"]).forEach(function (p) {
        const op = document.createElement("option");
        op.value = p;
        op.textContent = provLabels[p] || p;
        if ((d.provider || "auto") === p) op.selected = true;
        selProv.appendChild(op);
      });
      addField(grid, isEn ? "Zero-Signup Relay Routing" : "免注册中继路由模式", selProv);
      elDrawerForm.appendChild(grid);
      const act = document.createElement("div"); act.className = "row"; act.style.marginTop = "10px";
      const bPin = document.createElement("button"); bPin.className = "ok-btn sm"; bPin.textContent = t("pinStart");
      bPin.addEventListener("click", async function () {
        showNotice("info", isEn ? "Pinning SSH host key via ssh-keyscan and starting..." : "正在调用 ssh-keyscan 钉选公钥并启动...");
        const res = await api("/api/lines/ssh_backup/pin-and-start", "POST", { provider: selProv.value });
        showNotice(res.ok ? "ok" : "err", res.ok ? (isEn ? "SSH host key pinned and started!" : "已完成主机公钥钉选并启动！") : ((isEn ? "Failed: " : "失败: ") + res.error));
        if (res.ok && res.line && res.line.ephemeral_ssh_token) {
          showOneTimeSecret(isEn ? "SSH Ephemeral Token" : "SSH 临时隔离令牌", res.line.ephemeral_ssh_token);
        }
        lastDrawerFormKey = ""; lastOverviewSig = ""; await refresh();
      });
      act.appendChild(bPin);
      elDrawerForm.appendChild(act);
    } else if (ln.name === "tailscale_funnel") {
      const selPort = document.createElement("select");
      [443, 8443, 10000].forEach(function (hp) {
        const op = document.createElement("option"); op.value = String(hp); op.textContent = "HTTPS :" + hp + (hp === 443 ? (isEn ? " (Recommended)" : " (默认推荐)") : "");
        if (Number(d.https_port || 443) === hp) op.selected = true;
        selPort.appendChild(op);
      });
      addField(grid, isEn ? "Funnel Public Port (443 / 8443 / 10000)" : "Funnel 对外端口（官方允许 443/8443/10000）", selPort);
      elDrawerForm.appendChild(grid);
      const act = document.createElement("div"); act.className = "row"; act.style.marginTop = "10px";
      const bSave = document.createElement("button"); bSave.className = "primary sm"; bSave.textContent = isEn ? "Save & Start Tailscale Funnel" : "保存并启动 Tailscale Funnel";
      bSave.addEventListener("click", async function () {
        const res = await api("/api/lines/tailscale_funnel/configure", "POST", { https_port: Number(selPort.value), restart: true });
        showNotice(res.ok ? "ok" : "err", res.ok ? (isEn ? "Tailscale Funnel started!" : "Tailscale Funnel 已启动！") : ((isEn ? "Start failed (complete setup on left first): " : "启动失败（请先按左侧步骤装好并 Google 登录 Tailscale）: ") + res.error));
        lastDrawerFormKey = ""; lastOverviewSig = ""; await refresh();
      });
      act.appendChild(bSave);
      elDrawerForm.appendChild(act);
    } else if (ln.name === "devtunnel") {
      const inpTid = document.createElement("input"); inpTid.type = "text"; inpTid.value = d.tunnel_id || ""; inpTid.placeholder = isEn ? "gemini-pc (optional persistent ID)" : "gemini-pc（可选，填了即固定持久域）";
      addField(grid, isEn ? "Persistent Tunnel ID (Optional)" : "持久 Tunnel ID（可选）", inpTid);
      const inpPort = document.createElement("input"); inpPort.type = "number"; inpPort.value = String(d.bind_port || 18097);
      addField(grid, isEn ? "Fixed Local Port (when ID set)" : "固定本地端口（设 ID 时使用）", inpPort);
      elDrawerForm.appendChild(grid);
      const act = document.createElement("div"); act.className = "row"; act.style.marginTop = "10px";
      const bSave = document.createElement("button"); bSave.className = "primary sm"; bSave.textContent = isEn ? "Save & Start Dev Tunnels" : "保存并启动 Dev Tunnels";
      bSave.addEventListener("click", async function () {
        const res = await api("/api/lines/devtunnel/configure", "POST", { tunnel_id: inpTid.value, bind_port: Number(inpPort.value || 18097), restart: true });
        showNotice(res.ok ? "ok" : "err", res.ok ? (isEn ? "Microsoft Dev Tunnels started!" : "Microsoft Dev Tunnels 已启动！") : ((isEn ? "Start failed (install & run `devtunnel user login` first): " : "启动失败（请先安装并执行 `devtunnel user login`）: ") + res.error));
        lastDrawerFormKey = ""; lastOverviewSig = ""; await refresh();
      });
      act.appendChild(bSave);
      elDrawerForm.appendChild(act);
    } else if (ln.name === "zrok") {
      const inpSn = document.createElement("input"); inpSn.type = "text"; inpSn.value = d.share_name || ""; inpSn.placeholder = isEn ? "Optional reserved share name (v1 token or v2 name)" : "可选固定共享名（留空自动分配 *.zrok.io）";
      addField(grid, isEn ? "Reserved Share Name (Optional)" : "固定共享名（可选）", inpSn);
      elDrawerForm.appendChild(grid);
      const act = document.createElement("div"); act.className = "row"; act.style.marginTop = "10px";
      const bSave = document.createElement("button"); bSave.className = "primary sm"; bSave.textContent = isEn ? "Save & Start zrok" : "保存并启动 zrok";
      bSave.addEventListener("click", async function () {
        const res = await api("/api/lines/zrok/configure", "POST", { share_name: inpSn.value, restart: true });
        showNotice(res.ok ? "ok" : "err", res.ok ? (isEn ? "zrok started!" : "zrok 已启动！") : ((isEn ? "Start failed (install & run `zrok enable <token>` first): " : "启动失败（请先安装并执行 `zrok enable <token>`）: ") + res.error));
        lastDrawerFormKey = ""; lastOverviewSig = ""; await refresh();
      });
      act.appendChild(bSave);
      elDrawerForm.appendChild(act);
    } else if (ln.name === "ngrok") {
      if (d.has_system_authtoken && !d.explicitly_configured) {
        const sysHint = document.createElement("div");
        sysHint.className = "sub";
        sysHint.style.marginBottom = "8px";
        sysHint.textContent = isEn
          ? "Detected existing system ngrok.yml credentials. You can click Start directly for a single-line connection, or save a dedicated Authtoken & free static domain below."
          : "检测到本机 ngrok.yml 已有登录凭据，可直接点卡片「启动」单线直连，或在下方填入专属 Authtoken 与免费静态域名。";
        elDrawerForm.appendChild(sysHint);
      }
      const inpTok = document.createElement("input"); inpTok.type = "password"; inpTok.placeholder = d.has_authtoken ? (isEn ? "Saved (leave blank to keep)" : "已保存（留空不变）") : "ngrok Authtoken";
      addField(grid, "Authtoken", inpTok);
      const inpDom = document.createElement("input"); inpDom.type = "text"; inpDom.value = d.static_domain || ""; inpDom.placeholder = isEn ? "xxx.ngrok-free.dev (optional)" : "xxx.ngrok-free.dev (可选)";
      addField(grid, isEn ? "Free Static Domain" : "免费静态域", inpDom);
      elDrawerForm.appendChild(grid);
      const act = document.createElement("div"); act.className = "row"; act.style.marginTop = "10px";
      const bSave = document.createElement("button"); bSave.className = "primary sm"; bSave.textContent = isEn ? "Save & Start" : "保存并启动";
      bSave.addEventListener("click", async function () {
        const res = await api("/api/lines/ngrok/configure", "POST", { authtoken: inpTok.value || undefined, static_domain: inpDom.value, restart: true });
        showNotice(res.ok ? "ok" : "err", res.ok ? (isEn ? "ngrok saved & started." : "ngrok 已保存并启动。") : ((isEn ? "Failed: " : "失败: ") + res.error));
        lastDrawerFormKey = ""; lastOverviewSig = ""; await refresh();
      });
      act.appendChild(bSave);
      elDrawerForm.appendChild(act);
    } else if (ln.name === "custom_domain") {
      const inpUrl = document.createElement("input"); inpUrl.type = "text"; inpUrl.value = d.public_url || ""; inpUrl.placeholder = "https://pc.yourdomain.com";
      addField(grid, isEn ? "Custom HTTPS Domain" : "自有 HTTPS 域名", inpUrl);
      const inpPort = document.createElement("input"); inpPort.type = "number"; inpPort.value = String(d.bind_port || 18096);
      addField(grid, isEn ? "Fixed Local Forward Port" : "本机固定转发端口", inpPort);
      const selAuth = document.createElement("select");
      [
        ["none", isEn ? "Upstream Bearer Only" : "仅上游 Bearer"],
        ["header_token", isEn ? "Custom Header Token" : "附加网关 Header 密钥"],
      ].forEach(function (o) {
        const op = document.createElement("option"); op.value = o[0]; op.textContent = o[1];
        if ((d.auth_mode || "none") === o[0]) op.selected = true;
        selAuth.appendChild(op);
      });
      addField(grid, isEn ? "Gateway Auth Mode" : "网关密钥模式", selAuth);
      const inpHdr = document.createElement("input"); inpHdr.type = "text"; inpHdr.value = d.header_name || "X-Gateway-Token";
      addField(grid, isEn ? "Header Name" : "Header 名称", inpHdr);
      const inpTok = document.createElement("input"); inpTok.type = "password"; inpTok.placeholder = d.has_token ? (isEn ? "Configured (leave blank to keep)" : "已配置（留空不变）") : (isEn ? "Custom token or Generate" : "自定义密钥或点生成");
      addField(grid, isEn ? "Gateway Access Token" : "网关访问密钥", inpTok);
      elDrawerForm.appendChild(grid);

      const act = document.createElement("div"); act.className = "row"; act.style.marginTop = "10px";
      const bSave = document.createElement("button"); bSave.className = "primary sm"; bSave.textContent = isEn ? "Save & Enable" : "保存并启用";
      bSave.addEventListener("click", async function () {
        const res = await api("/api/lines/custom_domain/configure", "POST", {
          public_url: inpUrl.value, bind_port: Number(inpPort.value || 18096), auth_mode: selAuth.value, header_name: inpHdr.value, gateway_token: inpTok.value || undefined, restart: true,
        });
        showNotice(res.ok ? "ok" : "err", res.ok ? (isEn ? "Custom domain saved & enabled." : "自定义域名已保存并启用。") : ((isEn ? "Failed: " : "失败: ") + res.error));
        lastDrawerFormKey = ""; lastOverviewSig = ""; await refresh();
      });
      const bGen = document.createElement("button"); bGen.className = "ok-btn sm"; bGen.textContent = isEn ? "Generate Strong Token" : "一键生成强密钥";
      bGen.addEventListener("click", async function () {
        const res = await api("/api/lines/custom_domain/generate-token", "POST", {});
        if (res.ok && res.gateway_token) {
          showOneTimeSecret((isEn ? "Custom Domain Gateway Token (" : "自定义域名网关密钥 (") + res.header_name + ")", res.gateway_token);
          lastDrawerFormKey = ""; lastOverviewSig = ""; await refresh();
        } else { showNotice("err", (isEn ? "Generate failed: " : "生成失败: ") + res.error); }
      });
      act.appendChild(bSave); act.appendChild(bGen);
      elDrawerForm.appendChild(act);
    }
  }

  function renderAll(ov) {
    if (!ov) return;
    const fb = ov.fallback_summary || {};
    applyStaticLang();

    const allOk = ov.stages.ingress === "OK" && ov.stages.handshake === "OK" && ov.stages.station === "OK";
    const runningCountTop = Number(fb.running_count || 0);
    const readyCountTop = Number(fb.ready_count || 0);
    if (allOk) {
      setBadge(elBanner, "ok", (lang === "en" ? "Connected · " : "已连接 · ") + (readyCountTop || 1) + (lang === "en" ? " online" : " 通道在线"));
    } else if (ov.loopback_only && runningCountTop === 0 && ov.stages.station === "OK") {
      setBadge(elBanner, "soft", lang === "en" ? "Local Standby · Offline" : "仅本机待命 · 未开公网");
    } else if (ov.loopback_only) {
      setBadge(elBanner, "warn", lang === "en" ? "Connecting Ingress..." : "正在连接公网...");
    } else {
      setBadge(elBanner, "warn", lang === "en" ? "Station Degraded" : "工位待就绪");
    }
    if (elAgentPresenceBadge) {
      const ap = ov.agent_presence || null;
      if (ap && ap.active === true) {
        const plane = String(ap.last_plane || "").trim();
        const rawId = String(ap.last_agent_identity || ap.last_client_name || "").trim();
        const selfReported = Boolean(ap.last_self_reported);
        const displayId = (selfReported && rawId)
          ? (rawId.length > 32 ? rawId.slice(0, 31) + "…" : rawId)
          : t("unnamedAgent");
        elAgentPresenceBadge.textContent = "🤖 " + displayId + (plane ? " · " + plane : "");
        elAgentPresenceBadge.className = "badge info";
        const tipParts = [];
        if (rawId) tipParts.push(rawId);
        tipParts.push(selfReported ? t("selfReportedYes") : t("selfReportedNo"));
        if (ap.last_rpc_method) tipParts.push(ap.last_rpc_method);
        if (ap.total_requests != null) tipParts.push(String(ap.total_requests) + (lang === "en" ? " reqs" : " 次请求"));
        tipParts.push(lang === "en" ? "Click to open Access Log" : "点击查看接入记录");
        elAgentPresenceBadge.title = tipParts.join(" · ");
      } else {
        elAgentPresenceBadge.textContent = "";
        elAgentPresenceBadge.title = "";
        elAgentPresenceBadge.className = "badge info hidden";
      }
    }
    updateAgentLogFooterBtn(ov.agent_presence);
    if (latestPromptReady) {
      setBadge(elPromptState, "ok", lang === "en" ? "Ready to Copy" : "可复制直连");
    } else if (runningCountTop === 0) {
      setBadge(elPromptState, "soft", lang === "en" ? "Awaiting Your Connect" : "待你点击连接");
    } else {
      setBadge(elPromptState, "warn", lang === "en" ? "Connecting..." : "公网连接中...");
    }

    primaryUrlCurrent = fb.primary_url || "";
    if (primaryUrlCurrent) {
      elPrimaryText.textContent = primaryUrlCurrent + "  [" + fb.primary_line + "]";
      elBtnCopyPrimary.classList.remove("hidden");
    } else {
      elPrimaryText.textContent = lang === "en" ? "No verified public URL yet — click Start Free Cold-Start Lines below." : "尚无公网真绿灯入口 — 点击下方「启动免费冷启动通道」";
      elBtnCopyPrimary.classList.add("hidden");
    }
    const sc = (fb.standby_urls || []).length;
    if (sc > 0) {
      elStandbyPill.textContent = "+" + sc + (lang === "en" ? " hot standby" : " 条热备兜底");
      elStandbyPill.classList.remove("hidden");
    } else {
      elStandbyPill.classList.add("hidden");
    }

    renderCards(ov.lines || []);
    renderDrawer(ov.lines || []);

    const ep = ov.epochs || {};
    const st = ov.station || {};
    const engName = st.active_engine === "builtin"
      ? (lang === "en" ? "Built-in Native Windows" : "内置 Windows 原生引擎")
      : st.active_engine === "external"
        ? (lang === "en" ? "External (" + st.upstream_url + ")" : "外部引擎 (" + st.upstream_url + ")")
        : (lang === "en" ? "Not Connected" : "未连接");
    elFooter.textContent =
      "v" + (ov.version || "1.0.0") +
      (lang === "en" ? " · P2 Epoch(" : " · P2 纪元(") + ep.e_route + "/" + ep.e_hs + ")" +
      (lang === "en" ? " · Engine: " : " · 操控: ") + engName;
    if (st.station_mode && elSelEngineMode.value !== st.station_mode) {
      elSelEngineMode.value = st.station_mode;
    }
    updateKeyActionUI(st);
    renderThreeStepFlow(ov);
  }

  function renderThreeStepFlow(ov) {
    if (!ov) return;
    const isEn = lang === "en";
    const st = ov.station || {};
    const fb = ov.fallback_summary || {};
    const readyCount = Number(fb.ready_count || 0);
    const runningCount = Number(fb.running_count || 0);
    const eng = st.active_engine || "none";
    const hasKey = Boolean((elKeyInput.value || "").trim());
    const step1Ok = (eng === "builtin" && Boolean(st.registered_ready)) || (eng === "external" && Boolean(st.registered_ready) && hasKey);
    const step2Ok = readyCount > 0;
    const step2Probing = !step2Ok && (connectBusy || runningCount > 0);

    // Step 1: Install & Local Engine
    elStepCard1.className = "step-box " + (step1Ok ? "done" : "active");
    elStepNum1.textContent = step1Ok ? "✓" : "1";
    if (eng === "builtin" && st.registered_ready) {
      setBadge(elStep1Badge, "ok", isEn ? "Done" : "已完成");
      elStep1Desc.textContent = step2Ok
        ? (isEn ? "Built-in native Windows engine ready; local key auto-filled." : "内置 Windows 原生引擎已就绪，本机密钥已自动填入。")
        : (isEn ? "Local engine ready — zero public exposure until you click Step 2." : "仅本机就绪（尚未暴露公网，完全由你掌控），密钥已自动填入。");
      elBtnStep1Recover.classList.add("hidden");
      if (!userOpenedAdv) {
        elAdvPanel.classList.add("hidden");
        elBtnToggleAdv.textContent = t("advShow");
      }
    } else if (eng === "external") {
      if (hasKey) {
        setBadge(elStep1Badge, "ok", isEn ? "External Ready" : "外部已就绪");
        elStep1Desc.textContent = isEn
          ? "External engine (" + (st.upstream_url || ":18765") + ") key filled."
          : "已挂载外部引擎 (" + (st.upstream_url || ":18765") + ") 并填入密钥。";
      } else {
        setBadge(elStep1Badge, "warn", isEn ? "Needs Key" : "缺外部密钥");
        elStep1Desc.textContent = isEn
          ? "External engine (:18765) needs its pcb_* key, or switch to built-in in 1 click."
          : "当前为外部引擎 (:18765)，需填 pcb_* 密钥，或点下方一键免密切回内置引擎。";
        // Auto-expand key bar ONLY when external mode lacks key so user is never stuck!
        elAdvPanel.classList.remove("hidden");
        elBtnToggleAdv.textContent = t("advHide");
      }
      elBtnStep1Recover.classList.remove("hidden");
      elBtnStep1Recover.textContent = isEn ? "⚡ Switch to Built-in (Auto Key)" : "⚡ 改用内置引擎（免找密钥）";
    } else {
      setBadge(elStep1Badge, "warn", isEn ? "Offline" : "待启用");
      elStep1Desc.textContent = isEn ? "Local control engine not connected yet." : "本机操控引擎尚未启用，点下方一键恢复。";
      elBtnStep1Recover.classList.remove("hidden");
      elBtnStep1Recover.textContent = isEn ? "⚡ Enable Built-in Engine" : "⚡ 一键启用内置引擎";
    }

    // Step 2: Explicit 1-Click Connect / Disconnect (single line for registered routes; fallback ONLY for no-signup)
    const ovLines = Array.isArray(ov.lines) ? ov.lines : [];
    const findLineObj = function (n) { return ovLines.find(function (x) { return x && x.name === n; }) || null; };
    const cfObj = findLineObj("cloudflared");
    const cfMode = (cfObj && cfObj.diagnostics && cfObj.diagnostics.mode) ? String(cfObj.diagnostics.mode).toLowerCase() : "quick";
    const isStableRegistered =
      fb.primary_line === "tailscale_funnel" ||
      fb.primary_line === "devtunnel" ||
      fb.primary_line === "zrok" ||
      fb.primary_line === "ngrok" ||
      fb.primary_line === "custom_domain" ||
      (fb.primary_line === "cloudflared" && cfMode === "named");
    const detectReadyRegisteredLabel = function () {
      const cd = findLineObj("custom_domain");
      if (cd && cd.diagnostics && (cd.diagnostics.configured || cd.diagnostics.public_url)) return isEn ? "Custom Domain" : "自有域名";
      if (cfObj && cfMode === "named" && cfObj.diagnostics && cfObj.diagnostics.has_named_token && cfObj.diagnostics.named_public_url) return "Cloudflare Named";
      const ts = findLineObj("tailscale_funnel");
      if (ts && ts.diagnostics && ts.diagnostics.binary_installed && ts.diagnostics.logged_in && !ts.diagnostics.all_funnel_ports_occupied) return "Tailscale Funnel";
      const dt = findLineObj("devtunnel");
      if (dt && dt.diagnostics && dt.diagnostics.binary_installed && dt.diagnostics.logged_in) return "Microsoft Dev Tunnels";
      const zr = findLineObj("zrok");
      if (zr && zr.diagnostics && zr.diagnostics.binary_installed && zr.diagnostics.enabled) return "zrok";
      const ng = findLineObj("ngrok");
      if (ng && ng.diagnostics && ng.diagnostics.explicitly_configured) return "ngrok";
      return "";
    };
    const readyRegLabel = detectReadyRegisteredLabel();

    if (step2Ok) {
      elStepCard2.className = "step-box done";
      elStepNum2.textContent = "✓";
      const shortHost = (fb.primary_url || "").replace(/^https?:\/\//i, "");
      if (isStableRegistered && readyCount === 1) {
        setBadge(elStep2Badge, "ok", isEn ? "Connected · Direct" : "已连接 · 单线稳定");
        elStep2Desc.textContent = shortHost + (isEn ? " (registered fixed route · single line, no extra routing)" : "（已注册稳定通道 · 单线直连，无需叠加路由）");
        elBtnStepConnect.disabled = connectBusy;
        elBtnStepConnect.className = "sm";
        elBtnStepConnect.textContent = connectBusy
          ? (isEn ? "Checking..." : "检测中...")
          : (isEn ? "Re-check" : "重探连接");
      } else {
        setBadge(elStep2Badge, "ok", (isEn ? "Connected · " : "已连接 · ") + readyCount);
        const standbyTxt = readyCount >= 2
          ? (isEn ? " (+" + (readyCount - 1) + " standby · auto-heal)" : "（+" + (readyCount - 1) + " 热备 · 掉线自愈）")
          : (isEn ? " (1 line · add standby)" : "（单通道，可补齐热备）");
        elStep2Desc.textContent = shortHost + standbyTxt;
        elBtnStepConnect.disabled = connectBusy;
        if (readyCount < 2) {
          elBtnStepConnect.className = "ok-btn sm";
          elBtnStepConnect.textContent = connectBusy
            ? (isEn ? "Connecting..." : "连接中...")
            : (isEn ? "⚡ Add Standby" : "⚡ 补齐热备");
        } else {
          elBtnStepConnect.className = "sm";
          elBtnStepConnect.textContent = connectBusy
            ? (isEn ? "Refreshing..." : "刷新中...")
            : (isEn ? "Reconnect" : "重连刷新");
        }
      }
      elBtnStepDisconnect.classList.remove("hidden");
      elBtnStepDisconnect.disabled = connectBusy;
      elBtnStepDisconnect.textContent = t("disconnectBtn");
    } else if (step2Probing) {
      elStepCard2.className = "step-box active";
      elStepNum2.textContent = "2";
      setBadge(elStep2Badge, "warn", isEn ? "Connecting..." : "连接中...");
      elStep2Desc.textContent = readyRegLabel
        ? (isEn ? "Connecting your registered direct route (" + readyRegLabel + ") & verifying HTTPS..." : "正在单线直连你已配置的 " + readyRegLabel + " 并实测 HTTPS 绿灯...")
        : (isEn ? "Opening free no-signup tunnels & verifying HTTPS..." : "正在开放免注册免费通道并实测 HTTPS 绿灯（约 3–8 秒）...");
      elBtnStepConnect.className = "primary sm";
      elBtnStepConnect.disabled = true;
      elBtnStepConnect.textContent = isEn ? "Connecting..." : "正在连接公网...";
      elBtnStepDisconnect.classList.remove("hidden");
      elBtnStepDisconnect.disabled = false;
      elBtnStepDisconnect.textContent = isEn ? "Cancel" : "取消连接";
    } else {
      elStepCard2.className = "step-box active";
      elStepNum2.textContent = "2";
      setBadge(elStep2Badge, "soft", isEn ? "Not Connected" : "未连接");
      elStep2Desc.textContent = readyRegLabel
        ? (isEn ? "Detected your registered route (" + readyRegLabel + "). Click to connect directly—no extra routing." : "已检测到你配置好的 " + readyRegLabel + "，点击即单线直连（无需叠加路由）。")
        : (isEn ? "Opens a public connection only after you click below (defaults to free no-signup direct)." : "仅在你点击下方按钮后才开放公网通道（默认免注册免费直连）。");
      elBtnStepConnect.className = "primary step-cta";
      elBtnStepConnect.disabled = false;
      elBtnStepConnect.textContent = isEn ? "⚡ Connect Now" : "⚡ 一键连接公网";
      elBtnStepDisconnect.classList.add("hidden");
    }

    // Step 3: 1-Click Copy Prompt + Honest 4-State Freshness Indicator
    function friendlyLineLabel(name) {
      const m = {
        cloudflared: "Cloudflare",
        ssh_backup: "OpenSSH",
        tailscale_funnel: "Tailscale Funnel",
        devtunnel: "Microsoft Dev Tunnels",
        zrok: "zrok",
        ngrok: "ngrok",
        custom_domain: isEn ? "Custom Domain" : "自定义域名",
      };
      return m[name] || name;
    }

    function setFreshnessNote(kind, text) {
      if (!elStep3FreshnessNote) return;
      if (!text) {
        elStep3FreshnessNote.className = "step-freshness hidden";
        elStep3FreshnessNote.textContent = "";
      } else {
        elStep3FreshnessNote.className = "step-freshness " + kind;
        elStep3FreshnessNote.textContent = text;
      }
    }

    function lifetimeKindLabel(kind, remS, en) {
      if (kind === "fixed_domain") return en ? "permanent fixed domain" : "永久固定域";
      if (kind === "session_unbounded") return en ? "no fixed time limit" : "无硬时限";
      if (kind === "bounded_countdown") {
        if (remS != null) return en ? "60m max · ~" + fmtMmSs(remS) + " left" : "60分钟上限·剩约 " + fmtMmSs(remS);
        return en ? "60m long-lived" : "60分钟长效";
      }
      return en ? "dynamic · may rotate anytime" : "动态·随时换域";
    }

    function rankNameLabel(rank, en) {
      if (rank >= 4) return en ? "permanent fixed domain" : "永久固定域";
      if (rank === 3) return en ? "no fixed time limit" : "无硬时限";
      if (rank === 2) return en ? "60m long-lived" : "60分钟长效";
      return en ? "dynamic anytime-rotate" : "动态随时换域";
    }

    function formatSettleComparison(sc, en) {
      if (!sc) return "";
      const conn = Array.isArray(sc.connected) ? sc.connected : [];
      const trying = Array.isArray(sc.trying) ? sc.trying : [];
      if (conn.length === 0 && trying.length === 0) return "";
      const lines = [];
      if (conn.length > 0) {
        const cTxt = conn.map(function (c) {
          return (c.host || c.label || c.provider) + " (" + lifetimeKindLabel(c.lifetime_kind, c.remaining_s, en) + ")";
        }).join(" · ");
        lines.push((en ? "Connected: " : "已通：") + cTxt);
      }
      if (trying.length > 0) {
        const tTxt = trying.map(function (item) {
          return (item.label || item.provider || item.line) + " (" + lifetimeKindLabel(item.lifetime_kind, null, en) + ")";
        }).join(" · ");
        lines.push((en ? "Trying: " : "正在尝试：") + tTxt);
      }
      if (conn.length > 0 && trying.length > 0) {
        if (sc.wait_upgrades_lifetime) {
          const fromLbl = rankNameLabel(Number(sc.best_connected_rank || 1), en);
          const toLbl = rankNameLabel(Number(sc.best_trying_rank || 3), en);
          lines.push(
            en
              ? "Why wait: a few seconds can upgrade from \"" + fromLbl + "\" to \"" + toLbl + "\"."
              : "等待价值：再等几秒有望从「" + fromLbl + "」升级至「" + toLbl + "」。"
          );
        } else {
          lines.push(
            en
              ? "Why wait: primary is already at top lifetime tier; waiting only adds failover standby (safe to copy now)."
              : "等待价值：主入口已达最高寿命档，再等仅补齐断线热备，现在也可直接复制。"
          );
        }
      }
      return lines.join("\n");
    }

    const pf = ov.prompt_freshness || {};
    const curPrimarySig = String(pf.primary_signature != null ? pf.primary_signature : (pf.endpoints_signature || ""));
    const curStandbySig = String(pf.standby_signature || "");
    const activeUrls = Array.isArray(pf.active_urls) ? pf.active_urls : [];
    const pfReadyCount = Number(pf.ready_count != null ? pf.ready_count : readyCount);
    const pfRunningCount = Number(pf.running_count != null ? pf.running_count : runningCount);
    const pendingPeerOrSlot = Boolean(pf.pending_peer_or_slot);
    const settling = Boolean(pf.settling);
    const settleRemainingS = Number(pf.settle_remaining_s || 0);
    const latestInbandDelivered = Boolean(pf.latest_inband_delivered);
    const lastRotatedEpoch = Number(pf.last_rotated_epoch || 0);
    const primaryRotationCount = Number(pf.primary_rotation_count || 0);
    const silverExpiredCount = Number(pf.silver_expired_count || 0);
    const silverActiveSlots = Number(pf.silver_active_slots || 0);

    // Re-render countdown using existing server-anchored baseline (never overwrite anchoredAtMs here!)
    renderStep3Countdown();

    // Per-primary-signature copy counter: strictly bound to PRIMARY entry (standby churn NEVER resets it!)
    if (curPrimarySig !== currentEntrySig) {
      if (currentEntryCopyCount > 0 && currentEntrySig) {
        prevCopiedSignature = currentEntrySig;
      }
      currentEntrySig = curPrimarySig;
      currentEntryCopyCount = 0;
      step3Copied = false;
    }

    if (pfReadyCount > 0) {
      hasEverBeenReady = true;
    }
    if (lastRotatedEpoch > lastSeenRotatedEpoch) {
      lastSeenRotatedEpoch = lastRotatedEpoch;
    }

    const copyCountLabel = isEn
      ? "Current entry copied " + currentEntryCopyCount + " time" + (currentEntryCopyCount === 1 ? "" : "s")
      : "当前入口已复制 " + currentEntryCopyCount + " 次";

    const primaryChangedSinceCopy = Boolean(
      currentEntryCopyCount === 0 &&
      curPrimarySig &&
      ((hasCopiedOnce && copiedSignature && copiedSignature !== curPrimarySig) ||
        (prevCopiedSignature && prevCopiedSignature !== curPrimarySig))
    );
    const copiedPrimaryStillAlive = Boolean(copiedPrimaryUrl && activeUrls.indexOf(copiedPrimaryUrl) !== -1);
    const standbyUpdatedSilently = Boolean(
      currentEntryCopyCount > 0 &&
      copiedSignature &&
      copiedSignature === curPrimarySig &&
      copiedStandbySig &&
      curStandbySig &&
      copiedStandbySig !== curStandbySig
    );

    const primaryLineNow = String(pf.primary_line || "");
    const probingLinesNow = Array.isArray(pf.probing_lines) ? pf.probing_lines : [];
    const higherLineProbing = probingLinesNow.some(function (n) { return n !== "ssh_backup"; });
    const shouldShowPartialReady = Boolean(
      pfReadyCount > 0 &&
      (settling ||
        (currentEntryCopyCount === 0 &&
          pendingPeerOrSlot &&
          (primaryLineNow === "ssh_backup" || higherLineProbing)))
    );

    const hasExpiryEvidence = silverExpiredCount > connectBaselineExpiredCount || hasEverBeenReady || hasCopiedOnce;
    let freshnessState = "normal";
    if (pfReadyCount === 0 && pfRunningCount > 0 && hasExpiryEvidence) {
      freshnessState = "all_expired_reconnecting";
    } else if (primaryChangedSinceCopy && !copiedPrimaryStillAlive) {
      freshnessState = "copied_stale";
    } else if (primaryChangedSinceCopy && copiedPrimaryStillAlive) {
      freshnessState = "primary_upgraded";
    } else if (shouldShowPartialReady) {
      freshnessState = "partial_ready";
    } else if (pfReadyCount > 0 && currentEntryCopyCount === 0 && primaryRotationCount > 0) {
      freshnessState = "rotated_fresh";
    }

    if (step1Ok && freshnessState === "all_expired_reconnecting") {
      elStepCard3.className = "step-box locked";
      elStepNum3.textContent = "!";
      setBadge(elStep3Badge, "danger", t("freshAllExpiredBadge"));
      elStep3Desc.textContent = isEn
        ? "Old public domain was destroyed; waiting for auto-reconnection to issue a fresh entry."
        : "旧公网入口已被销毁，正在后台自动重连换取新入口。";
      setFreshnessNote("danger", t("freshAllExpiredMsg"));
      elBtnCopyPrompt.className = "sm step-cta";
      elBtnCopyPrompt.disabled = true;
      elBtnCopyPrompt.textContent = isEn ? "Reconnecting..." : "正在重连换新域...";
    } else if (step1Ok && step2Ok && latestPromptReady) {
      if (freshnessState === "copied_stale") {
        step3Copied = false;
        elStepCard3.className = "step-box " + (latestInbandDelivered ? "stale" : "locked");
        elStepNum3.textContent = "!";
        setBadge(elStep3Badge, latestInbandDelivered ? "warn" : "danger", t("freshStaleBadge"));
        elStep3Desc.textContent = isEn
          ? "Primary entry rotated after your last copy (" + copyCountLabel + ")."
          : "自上次复制后主入口已发生销毁与轮换（" + copyCountLabel + "）。";
        setFreshnessNote(
          latestInbandDelivered ? "warn" : "danger",
          latestInbandDelivered ? t("freshStaleDeliveredMsg") : t("freshStaleUndeliveredMsg")
        );
        elBtnCopyPrompt.className = "primary step-cta";
        elBtnCopyPrompt.disabled = false;
        elBtnCopyPrompt.textContent = t("recopyLatest");
      } else if (freshnessState === "primary_upgraded") {
        step3Copied = false;
        elStepCard3.className = "step-box stale";
        elStepNum3.textContent = "↑";
        setBadge(elStep3Badge, "warn", t("freshUpgradedBadge"));
        elStep3Desc.textContent = isEn
          ? "Higher-stability primary arrived (" + copyCountLabel + ")."
          : "更高稳主入口已就绪（" + copyCountLabel + "）。";
        setFreshnessNote("warn", t("freshUpgradedMsg"));
        elBtnCopyPrompt.className = "primary step-cta";
        elBtnCopyPrompt.disabled = false;
        elBtnCopyPrompt.textContent = t("recopyLatest");
      } else if (freshnessState === "partial_ready") {
        // Graceful settling / partial ready: amber badge + outline secondary button (never rushes user with full green!)
        elStepCard3.className = "step-box stale";
        elStepNum3.textContent = "3";
        if (settling) {
          const remTxt = Math.max(1, Math.ceil(settleRemainingS));
          setBadge(
            elStep3Badge,
            "warn",
            isEn ? "Scanning Best (" + remTxt + "s)" : "扫描择优中（剩 " + remTxt + "s）"
          );
        } else {
          setBadge(elStep3Badge, "warn", isEn ? "Warming Primary" : "单质先通 · 主通道预热中");
        }
        elStep3Desc.textContent = isEn
          ? "Longer-lived primary lines are still warming up. " + copyCountLabel + "."
          : "正在等待更长稳的主通道与双槽到齐（避免漏掉良币）。" + copyCountLabel + "。";
        const cmpText = formatSettleComparison(pf.settle_comparison, isEn);
        if (cmpText) {
          setFreshnessNote("warn", cmpText);
        } else {
          const readyNames = (pf.ready_lines || []).map(friendlyLineLabel).join(" / ") || (isEn ? "Standby" : "当前单质");
          const probingList = (pf.probing_lines || []).map(friendlyLineLabel);
          if (probingList.length === 0 && silverActiveSlots < 2) {
            probingList.push(isEn ? "OpenSSH Slot #2" : "OpenSSH 备槽 #2");
          }
          const warmingPart = probingList.join(" / ") || (isEn ? "Primary/standby" : "主/备槽位");
          const partialMsg = isEn
            ? "Ready now: " + readyNames + "; " + warmingPart + " still warming up — wait a few seconds for full Pareto mix, or copy early."
            : "当前已就绪：" + readyNames + "，" + warmingPart + " 仍在预热——建议等几秒拿完整配比，或先复制当前已通入口。";
          setFreshnessNote("warn", partialMsg);
        }
        elBtnCopyPrompt.className = "btn-outline-amber step-cta";
        elBtnCopyPrompt.disabled = false;
        elBtnCopyPrompt.textContent = isEn
          ? "Copy Current Early (" + currentEntryCopyCount + ")"
          : "不等了，先复制当前已通入口（已复制 " + currentEntryCopyCount + " 次）";
      } else {
        const copiedCur = currentEntryCopyCount > 0;
        elStepCard3.className = "step-box " + (copiedCur ? "done" : "active");
        elStepNum3.textContent = copiedCur ? "✓" : "3";
        setBadge(
          elStep3Badge,
          "ok",
          copiedCur
            ? (isEn ? "Copied · " + currentEntryCopyCount : "已复制 · " + currentEntryCopyCount + " 次")
            : (isEn ? "Best Ready" : "已择优就绪")
        );
        elStep3Desc.textContent = isEn
          ? "Best verified URLs & auto-filled key ready. " + copyCountLabel + "."
          : "已按稳定性择优定主并内嵌密钥，直接粘贴给 Gemini 即通。" + copyCountLabel + "。";
        if (freshnessState === "rotated_fresh") {
          setFreshnessNote(
            latestInbandDelivered ? "ok" : "warn",
            latestInbandDelivered ? t("freshRotatedDeliveredMsg") : t("freshRotatedUndeliveredMsg")
          );
        } else if (standbyUpdatedSilently) {
          setFreshnessNote("ok", t("freshStandbyUpdatedMsg"));
        } else {
          setFreshnessNote("", "");
        }
        elBtnCopyPrompt.className = (copiedCur ? "ok-btn" : "primary") + " step-cta";
        elBtnCopyPrompt.disabled = false;
        elBtnCopyPrompt.textContent = copiedCur
          ? (isEn ? "✓ Copied (" + currentEntryCopyCount + ") — Copy Again" : "✓ 当前入口已复制 " + currentEntryCopyCount + " 次（可再复制）")
          : t("copyPrompt");
      }
    } else {
      if (!step1Ok) {
        setBadge(elPromptState, "warn", isEn ? "Needs Key (Step 1)" : "待完成第 1 步");
      }
      elStepCard3.className = "step-box";
      elStepNum3.textContent = "3";
      setBadge(
        elStep3Badge,
        "soft",
        !step1Ok
          ? (isEn ? "After Step 1" : "待完成第 1 步")
          : (step2Probing ? (isEn ? "Waiting..." : "等待绿灯") : (isEn ? "After Step 2" : "待完成第 2 步"))
      );
      elStep3Desc.textContent = !step1Ok
        ? (isEn ? "Complete Step 1 (engine / key) first." : "请先完成第 1 步（点切回内置引擎或填入外部密钥）。")
        : (isEn ? "Lights up automatically once you click Step 2 Connect." : "点击第 2 步「一键连接公网」绿灯后自动点亮。");
      const probingCmp = (step1Ok && step2Probing) ? formatSettleComparison(pf.settle_comparison, isEn) : "";
      setFreshnessNote(probingCmp ? "warn" : "", probingCmp);
      elBtnCopyPrompt.className = "sm step-cta";
      elBtnCopyPrompt.disabled = true;
      elBtnCopyPrompt.textContent = step2Probing
        ? (isEn ? "Waiting for Step 2..." : "等待第 2 步连接...")
        : (!step1Ok ? (isEn ? "Complete Step 1 First" : "请先完成第 1 步") : (isEn ? "Click Step 2 to Connect First" : "请先完成第 2 步连接"));
    }
  }

  function fmtMmSs(totalSeconds) {
    const s = Math.max(0, Math.floor(Number(totalSeconds) || 0));
    const hrs = Math.floor(s / 3600);
    const mins = Math.floor((s % 3600) / 60);
    const secs = s % 60;
    const mm = String(mins).padStart(2, "0");
    const ss = String(secs).padStart(2, "0");
    return hrs > 0 ? String(hrs) + ":" + mm + ":" + ss : mm + ":" + ss;
  }

  function renderStep3Countdown() {
    if (!elStep3Countdown) return;
    if (!countdownAnchor || !countdownAnchor.data) {
      elStep3Countdown.className = "step-countdown hidden";
      elStep3Countdown.textContent = "";
      return;
    }
    const cd = countdownAnchor.data;
    const kind = String(cd.kind || "idle");
    if (kind === "idle") {
      elStep3Countdown.className = "step-countdown hidden";
      elStep3Countdown.textContent = "";
      return;
    }
    const elapsedS = Math.max(0, (Date.now() - countdownAnchor.anchoredAtMs) / 1000);
    const isEn = lang === "en";
    const lbl = cd.label || cd.provider || cd.line || "";
    let text = "";
    let cls = "";

    if (kind === "bounded_countdown") {
      const rem = cd.remaining_s != null ? Math.max(0, Number(cd.remaining_s) - elapsedS) : null;
      const hard = cd.hard_remaining_s != null ? Math.max(0, Number(cd.hard_remaining_s) - elapsedS) : null;
      const remStr = rem != null ? fmtMmSs(rem) : "--:--";
      const hardStr = hard != null ? fmtMmSs(hard) : "--:--";
      if (rem != null && rem <= 300) cls = "warn";
      if (cd.next_event === "proactive_rotate" && hard != null && rem != null && hard > rem + 30) {
        text = isEn
          ? "⏱ " + lbl + " · Gentle rotate in " + remStr + " (60m limit: " + hardStr + ")"
          : "⏱ 主入口 " + lbl + " · 距温和换新 " + remStr + "（60m 上限剩 " + hardStr + "）";
      } else {
        text = isEn
          ? "⏱ " + lbl + " · Est. remaining " + remStr
          : "⏱ 主入口 " + lbl + " · 预计剩余 " + remStr;
      }
    } else if (kind === "session_unbounded") {
      const up = cd.uptime_s != null ? fmtMmSs(Number(cd.uptime_s) + elapsedS) : "00:00";
      cls = "ok";
      text = isEn
        ? "⏱ " + lbl + " · No fixed time limit (up " + up + ")"
        : "⏱ 主入口 " + lbl + " · 无硬时限（已稳连 " + up + "）";
      if (cd.standby_countdown && cd.standby_countdown.remaining_s != null) {
        const sbRem = fmtMmSs(Math.max(0, Number(cd.standby_countdown.remaining_s) - elapsedS));
        text += isEn
          ? " · Standby " + (cd.standby_countdown.provider || "Pinggy") + " " + sbRem
          : " · 热备 " + (cd.standby_countdown.provider || "Pinggy") + " 剩 " + sbRem;
      }
    } else if (kind === "fixed_domain") {
      const up = cd.uptime_s != null ? fmtMmSs(Number(cd.uptime_s) + elapsedS) : "00:00";
      cls = "ok";
      text = isEn
        ? "⏱ " + lbl + " · Permanent fixed domain (up " + up + ")"
        : "⏱ 主入口 " + lbl + " · 永久固定域，无到期倒计时（已稳连 " + up + "）";
    } else if (kind === "dynamic_event") {
      const up = cd.uptime_s != null ? fmtMmSs(Number(cd.uptime_s) + elapsedS) : "00:00";
      text = isEn
        ? "⏱ " + lbl + " · Dynamic relay lifetime (up " + up + ", auto-renews on event)"
        : "⏱ 主入口 " + lbl + " · 动态时长（已存活 " + up + "，由远端事件驱动续租）";
    } else if (kind === "reconnecting") {
      cls = "warn";
      text = isEn
        ? "⏱ Reconnecting tunnel to obtain a fresh entry…"
        : "⏱ 正在重连换取新入口…";
    }

    if (!text) {
      elStep3Countdown.className = "step-countdown hidden";
      elStep3Countdown.textContent = "";
    } else {
      elStep3Countdown.className = "step-countdown" + (cls ? " " + cls : "");
      elStep3Countdown.textContent = text;
    }
  }

  function updateKeyActionUI(st) {
    const eng = (st && st.active_engine) || "none";
    const hasVal = Boolean((elKeyInput.value || "").trim());
    if (eng === "builtin") {
      elBtnFillBuiltin.classList.remove("hidden");
      elBtnFillBuiltin.className = "sm";
      elBtnFillBuiltin.textContent = lang === "en" ? "Auto-Fill Local Key" : "重填内置密钥";
      if (!hasVal && !builtinAutoFilled) {
        builtinAutoFilled = true;
        fillBuiltinKeySilent();
      }
      elKeyHint.textContent = lang === "en"
        ? "Built-in Windows engine active — local key auto-filled. Click Step 3 'Copy Invitation for Gemini'."
        : "当前已启用内置 Windows 原生引擎，本机密钥已自动填入，直接点第 3 步「复制邀请函给 Gemini」即可。";
      elKeyHint.style.color = "var(--ok)";
    } else if (eng === "external") {
      elBtnFillBuiltin.classList.remove("hidden");
      elBtnFillBuiltin.className = "ok-btn sm";
      elBtnFillBuiltin.textContent = lang === "en" ? "⚡ Switch to Built-in (Auto Key)" : "⚡ 改用内置引擎（免找密钥）";
      if (hasVal) {
        elKeyHint.textContent = lang === "en"
          ? "External engine (" + (st.upstream_url || ":18765") + ") key entered — ready to copy."
          : "已填入外部引擎 (" + (st.upstream_url || ":18765") + ") 密钥（仅驻留内存），直接点右侧按钮复制给 Gemini 即可。";
        elKeyHint.style.color = "var(--ok)";
      } else {
        elKeyHint.textContent = lang === "en"
          ? "Attached to existing external engine (" + (st.upstream_url || ":18765") + "). Paste its pcb_* key, OR click 'Switch to Built-in (Auto Key)' for zero-setup copy."
          : "当前自动挂载了旧外部引擎 (" + (st.upstream_url || ":18765") + ")，需填入它的 pcb_* 密钥；不想找旧密钥？直接点「⚡ 改用内置引擎（免找密钥）」即可免密一键复制！";
        elKeyHint.style.color = "var(--warn)";
      }
    } else {
      elBtnFillBuiltin.classList.remove("hidden");
      elBtnFillBuiltin.className = "ok-btn sm";
      elBtnFillBuiltin.textContent = lang === "en" ? "⚡ Enable Built-in Engine" : "⚡ 启用内置引擎并填密钥";
      elKeyHint.textContent = lang === "en"
        ? "No control engine connected yet — click Enable Built-in Engine."
        : "尚未连接操控引擎 — 点「⚡ 启用内置引擎并填密钥」立刻就绪。";
      elKeyHint.style.color = "var(--warn)";
    }
  }

  async function fillBuiltinKeySilent() {
    const res = await api("/api/station/reveal-builtin-key", "POST", {});
    if (res && res.ok && res.key) {
      elKeyInput.value = res.key;
      renderPrompt();
      if (latestOverview && latestOverview.station) {
        updateKeyActionUI(latestOverview.station);
        renderThreeStepFlow(latestOverview);
      }
      return true;
    }
    return false;
  }

  async function rotateBuiltinKeyManual() {
    const res = await api("/api/station/rotate-builtin-key", "POST", {});
    if (res && res.ok && res.key) {
      elKeyInput.value = res.key;
      lastSyncedUpstreamBearer = res.key;
      step3Copied = false;
      currentEntryCopyCount = 0;
      renderPrompt();
      if (latestOverview && latestOverview.station) {
        updateKeyActionUI(latestOverview.station);
        renderThreeStepFlow(latestOverview);
      }
      if (elCopyToast) {
        elCopyToast.style.color = "var(--ok)";
        elCopyToast.textContent = lang === "en"
          ? "Local access key rotated — previous invitations are now invalid."
          : "已更换新的本地访问密钥，旧邀请函已失效。";
      }
      showNotice("ok", lang === "en"
        ? "Access key rotated cleanly. Re-copy the invitation if you are connected."
        : "已更换新的本地访问密钥；如当前处于连接状态，请重新复制最新邀请函。");
      return true;
    }
    showNotice("err", (lang === "en" ? "Key rotation failed: " : "更换密钥失败: ") + ((res && res.error) || "unknown"));
    return false;
  }

  async function claimPanelSession(ticket, manualToken) {
    const hdrs = { "Content-Type": "application/json", "Accept": "application/json" };
    if (manualToken) hdrs["X-Core-Token"] = manualToken;
    const resp = await fetch("/api/panel/claim-ticket", {
      method: "POST",
      headers: hdrs,
      credentials: "same-origin",
      body: JSON.stringify(ticket ? { ticket: ticket } : {}),
    });
    let data = {};
    try { data = await resp.json(); } catch (e) { data = { ok: false }; }
    if (resp.ok && data && data.ok && data.session_token) {
      SESSION_TOKEN = String(data.session_token);
      if (elUnlockCard) elUnlockCard.classList.add("hidden");
      if (elUnlockErr) elUnlockErr.textContent = "";
      return true;
    }
    return false;
  }

  async function bootstrapPanelAuth() {
    if (SESSION_TOKEN) {
      if (elUnlockCard) elUnlockCard.classList.add("hidden");
      return true;
    }
    let ticket = "";
    try {
      const h = String(window.location.hash || "");
      const m = h.match(/[#&]ticket=([^&]+)/);
      if (m && m[1]) {
        ticket = decodeURIComponent(m[1]);
        if (window.history && window.history.replaceState) {
          window.history.replaceState(null, "", window.location.pathname + window.location.search);
        }
      }
    } catch (e) {}
    try {
      if (ticket && await claimPanelSession(ticket, "")) return true;
      if (await claimPanelSession("", "")) return true;
    } catch (e) {}
    if (elUnlockCard) elUnlockCard.classList.remove("hidden");
    setBadge(elBanner, "warn", lang === "en" ? "Auth Required" : "等待本机解锁");
    return false;
  }

  async function refresh() {
    try {
      const ov = await api("/api/overview", "GET");
      const pr = await api("/api/prompt?lang=" + encodeURIComponent(lang), "GET");
      latestOverview = ov;
      latestPromptReady = Boolean(pr.ready);
      // Anchor countdown strictly on fresh /api/overview responses so copy/lang/input re-renders never jump backwards!
      if (ov && ov.prompt_freshness && ov.prompt_freshness.primary_countdown) {
        countdownAnchor = { data: ov.prompt_freshness.primary_countdown, anchoredAtMs: Date.now() };
      } else {
        countdownAnchor = null;
      }
      renderStep3Countdown();
      const newTpl = pr.prompt || "";
      if (newTpl !== latestTemplate) {
        latestTemplate = newTpl;
        renderPrompt();
      }
      if (latestPromptReady) {
        setBadge(elPromptState, "ok", lang === "en" ? "Ready to Copy" : "可复制直连");
      } else if (Number((ov.fallback_summary || {}).running_count || 0) === 0) {
        setBadge(elPromptState, "soft", lang === "en" ? "Awaiting Your Connect" : "待你点击连接");
      } else {
        setBadge(elPromptState, "warn", lang === "en" ? "Connecting..." : "公网连接中...");
      }

      const sig = JSON.stringify({
        lang: lang,
        drawer: activeDrawerLine,
        promptReady: latestPromptReady,
        stages: ov.stages,
        fb: ov.fallback_summary,
        pf: ov.prompt_freshness,
        copiedSig: copiedSignature,
        curCopyCnt: currentEntryCopyCount,
        ep: ov.epochs,
        ap: ov.agent_presence ? [ov.agent_presence.active, ov.agent_presence.entry_seq, ov.agent_presence.last_plane, ov.agent_presence.last_agent_identity, ov.agent_presence.last_self_reported, ov.agent_presence.last_client_name, ov.agent_presence.last_rpc_method, ov.agent_presence.total_requests, ov.agent_presence.log_count] : [],
        eng: ov.station ? [ov.station.station_mode, ov.station.active_engine, ov.station.registered_ready] : [],
        lines: (ov.lines || []).map(function (l) {
          const latBucket = l.latency_ms != null ? Math.round(Number(l.latency_ms) / 100) * 100 : null;
          return [l.name, l.fallback_role, l.running, l.health_state, l.public_url, latBucket, l.last_reason, l.scores && l.scores.effective && l.scores.effective.feasibility_v5, l.scores && l.scores.effective && l.scores.effective.effective_cold];
        }),
      });
      if (sig !== lastOverviewSig) {
        lastOverviewSig = sig;
        renderAll(ov);
      }
    } catch (e) {
      setBadge(elBanner, "danger", lang === "en" ? "Disconnected" : "连接中断");
    } finally {
      scheduleNextPoll();
    }
  }

  function scheduleNextPoll() {
    if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
    if (document.hidden) return;
    const isSettling = Boolean(latestOverview && latestOverview.prompt_freshness && latestOverview.prompt_freshness.settling);
    const isProbing = Boolean(latestOverview && (latestOverview.lines || []).some(function (l) { return l.running && !l.ready_verified; }));
    pollTimer = setTimeout(function () { if (!document.hidden) refresh(); }, isSettling ? 2000 : (isProbing ? 4000 : 10000));
  }

  document.getElementById("btn-lang").addEventListener("click", function () {
    lang = lang === "zh" ? "en" : "zh";
    try { localStorage.setItem("gpc_lang", lang); } catch (e) {}
    clearNotice();
    elCopyToast.textContent = "";
    lastDrawerFormKey = ""; lastOverviewSig = "";
    applyStaticLang();
    renderAll(latestOverview);
    if (hubOpen) {
      if (tuningSnapshot) renderTuningPanel();
      if (topologySnapshot) renderTopologyPanel();
      if (agentLogSnapshot) renderAgentLogPanel();
    }
    api("/api/ui/prefs", "POST", { lang: lang }).catch(function () {});
    api("/api/prompt?lang=" + encodeURIComponent(lang), "GET").then(function (pr) {
      if (pr && typeof pr.prompt === "string") {
        latestTemplate = pr.prompt;
        latestPromptReady = Boolean(pr.ready);
        renderPrompt();
      }
    }).catch(function () {});
  });
  document.getElementById("btn-refresh").addEventListener("click", function () { lastOverviewSig = ""; refresh(); });
  document.getElementById("btn-reregister").addEventListener("click", async function () { await api("/api/station/register", "POST", {}); lastOverviewSig = ""; await refresh(); });
  async function switchToBuiltinAndFill() {
    const st = (latestOverview && latestOverview.station) || {};
    if (st.active_engine !== "builtin") {
      clearNotice();
      elCopyToast.style.color = "var(--ink)";
      elCopyToast.textContent = lang === "en" ? "Switching to built-in Windows engine..." : "正在切换至内置 Windows 原生引擎并自动填入密钥...";
      const sw = await api("/api/station/mode", "POST", { mode: "builtin" });
      if (!sw.ok) {
        elCopyToast.style.color = "var(--danger)";
        elCopyToast.textContent = (lang === "en" ? "Switch failed: " : "切换失败: ") + (sw.reason || sw.error || "unknown");
        return;
      }
      elSelEngineMode.value = "builtin";
      lastOverviewSig = "";
      await refresh();
    }
    const okFill = await fillBuiltinKeySilent();
    if (okFill) {
      clearNotice();
      userOpenedAdv = false;
      elAdvPanel.classList.add("hidden");
      elBtnToggleAdv.textContent = t("advShow");
      elCopyToast.style.color = "var(--ok)";
      elCopyToast.textContent = lang === "en"
        ? "Built-in engine ready & key auto-filled! Click Step 3 'Copy Invitation for Gemini'."
        : "已启用内置原生引擎并自动填入密钥！直接点第 3 步「复制邀请函给 Gemini」即可。";
      if (latestOverview) renderThreeStepFlow(latestOverview);
    }
  }

  async function triggerOneClickConnect() {
    if (connectBusy) return;
    connectBusy = true;
    step3Copied = false;
    hasEverBeenReady = false;
    connectBaselineExpiredCount = Number(((latestOverview && latestOverview.prompt_freshness) || {}).silver_expired_count || 0);
    if (latestOverview) renderThreeStepFlow(latestOverview);
    showNotice("info", lang === "en"
      ? "Connecting public route..."
      : "正在连接公网通道...");
    try {
      const res = await api("/api/ingress/fallback-start", "POST", { include_ssh_auto_pin: true });
      if (res.ok) {
        const rr = res.results || {};
        if (rr.mode === "direct_registered" && rr.selected_line) {
          const sel = String(rr.selected_line);
          const selSt = (rr[sel] && typeof rr[sel] === "object" && rr[sel].status) ? rr[sel].status : "ok";
          showNotice(
            selSt === "error" ? "err" : "ok",
            lang === "en"
              ? "Direct registered route: " + sel + " (" + selSt + (rr[sel] && rr[sel].error ? ": " + rr[sel].error : "") + ")"
              : "已按你的已注册通道单线直连：" + sel + "（" + selSt + (rr[sel] && rr[sel].error ? "：" + rr[sel].error : "") + "）"
          );
        } else {
          const s = Object.keys(rr)
            .filter(function (k) { return rr[k] && typeof rr[k] === "object" && rr[k].status; })
            .map(function (k) { return k + "=" + rr[k].status; })
            .join(" · ");
          showNotice("ok", (lang === "en" ? "Connect triggered: " : "已触发一键连接：") + s);
        }
      } else {
        showNotice("err", (lang === "en" ? "Connect failed: " : "连接失败: ") + res.error);
      }
    } finally {
      connectBusy = false;
      lastOverviewSig = "";
      await refresh();
    }
  }

  async function triggerOneClickDisconnect() {
    if (connectBusy) return;
    connectBusy = true;
    step3Copied = false;
    hasCopiedOnce = false;
    hasEverBeenReady = false;
    connectBaselineExpiredCount = 0;
    copiedSignature = "";
    currentEntrySig = "";
    currentEntryCopyCount = 0;
    prevCopiedSignature = "";
    copiedPrimaryUrl = "";
    copiedStandbySig = "";
    copiedAtEpoch = 0;
    countdownAnchor = null;
    renderStep3Countdown();
    elCopyToast.textContent = "";
    try {
      const res = await api("/api/ingress/disconnect-all", "POST", {});
      if (res.ok) {
        if (res.builtin_key_rotated) {
          await fillBuiltinKeySilent();
        }
        showNotice("info", lang === "en"
          ? (res.builtin_key_rotated
            ? "Disconnected — all public tunnels closed and local access key automatically rotated."
            : "Disconnected — all public tunnels closed. Back to local-only standby.")
          : (res.builtin_key_rotated
            ? "已断开全部公网通道，并已自动更换新的本地访问密钥（旧邀请函已失效）。"
            : "已断开全部公网通道，恢复为仅本机待命（未开放公网）。"));
      } else {
        showNotice("err", (lang === "en" ? "Disconnect failed: " : "断开失败: ") + res.error);
      }
    } finally {
      connectBusy = false;
      lastOverviewSig = "";
      await refresh();
    }
  }

  elBtnFillBuiltin.addEventListener("click", switchToBuiltinAndFill);
  if (elBtnRotateBuiltin) elBtnRotateBuiltin.addEventListener("click", rotateBuiltinKeyManual);
  if (elBtnUnlock) {
    elBtnUnlock.addEventListener("click", async function () {
      const tok = elUnlockInput ? String(elUnlockInput.value || "").trim() : "";
      if (!tok) return;
      const ok = await claimPanelSession("", tok);
      if (ok) {
        if (elUnlockInput) elUnlockInput.value = "";
        lastOverviewSig = "";
        await refresh();
      } else if (elUnlockErr) {
        elUnlockErr.textContent = lang === "en" ? "Invalid session code. Please check state/cli_session.token." : "会话码无效，请核对 state/cli_session.token。";
      }
    });
  }
  elBtnStep1Recover.addEventListener("click", switchToBuiltinAndFill);
  elBtnStepConnect.addEventListener("click", triggerOneClickConnect);
  elBtnStepDisconnect.addEventListener("click", triggerOneClickDisconnect);
  elBtnToggleAdv.addEventListener("click", function () {
    const willOpen = elAdvPanel.classList.contains("hidden");
    elAdvPanel.classList.toggle("hidden", !willOpen);
    userOpenedAdv = willOpen;
    elBtnToggleAdv.textContent = willOpen ? t("advHide") : t("advShow");
  });
  elSelEngineMode.addEventListener("change", async function () {
    builtinAutoFilled = false;
    step3Copied = false;
    hasCopiedOnce = false;
    hasEverBeenReady = false;
    connectBaselineExpiredCount = 0;
    copiedSignature = "";
    currentEntrySig = "";
    currentEntryCopyCount = 0;
    prevCopiedSignature = "";
    copiedPrimaryUrl = "";
    copiedStandbySig = "";
    copiedAtEpoch = 0;
    countdownAnchor = null;
    renderStep3Countdown();
    elCopyToast.textContent = "";
    const res = await api("/api/station/mode", "POST", { mode: elSelEngineMode.value });
    showNotice(
      res.ok ? "ok" : "err",
      res.ok
        ? (lang === "en" ? "Control engine switched to: " + res.active_engine : "操控引擎已切换至：" + res.active_engine)
        : (lang === "en" ? "Switch failed: " + (res.reason || res.error) : "切换失败: " + (res.reason || res.error))
    );
    if (res.ok && res.active_engine === "builtin") {
      await fillBuiltinKeySilent();
    } else if (res.ok && res.active_engine === "external" && (elKeyInput.value || "").startsWith("bpc_")) {
      elKeyInput.value = "";
      renderPrompt();
    }
    lastOverviewSig = "";
    await refresh();
  });
  let lastSyncedUpstreamBearer = "";
  async function syncUpstreamBearerIfNeeded() {
    const k = (elKeyInput.value || "").trim();
    if (!k || k === "<在此填入你的访问密钥>" || k === "<ENTER_YOUR_ACCESS_KEY>" || k === lastSyncedUpstreamBearer) return;
    const res = await api("/api/station/set-upstream-bearer", "POST", { bearer: k });
    if (res && res.ok) {
      lastSyncedUpstreamBearer = k;
    }
  }

  elKeyInput.addEventListener("input", function () {
    renderPrompt();
    if (latestOverview && latestOverview.station) {
      updateKeyActionUI(latestOverview.station);
      renderThreeStepFlow(latestOverview);
    }
  });
  elKeyInput.addEventListener("change", function () { syncUpstreamBearerIfNeeded(); });
  document.getElementById("btn-toggle-key").addEventListener("click", function () {
    elKeyInput.type = elKeyInput.type === "password" ? "text" : "password";
    applyStaticLang();
  });
  elBtnTogglePreview.addEventListener("click", function () {
    elPromptBox.classList.toggle("hidden");
    applyStaticLang();
  });
  elBtnCopyPrompt.addEventListener("click", async function () {
    const st = (latestOverview && latestOverview.station) || {};
    const fb = (latestOverview && latestOverview.fallback_summary) || {};
    if (Number(fb.ready_count || 0) === 0 || !latestPromptReady) {
      elBtnStepConnect.focus();
      return;
    }
    let curKey = (elKeyInput.value || "").trim();
    if (!curKey && st.active_engine === "builtin") {
      await fillBuiltinKeySilent();
      curKey = (elKeyInput.value || "").trim();
    }
    if (!curKey) {
      elAdvPanel.classList.remove("hidden");
      elBtnToggleAdv.textContent = t("advHide");
      elCopyToast.style.color = "var(--danger)";
      elCopyToast.textContent = lang === "en"
        ? "Key is empty! Paste your external pcb_* key below, OR click Step 1 '⚡ Switch to Built-in (Auto Key)'."
        : "⚠️ 尚未填入访问密钥！请在下方粘贴外部 :18765 密钥，或点第 1 步「⚡ 改用内置引擎（免找密钥）」。";
      elKeyInput.focus();
      return;
    }
    renderPrompt();
    const pfNow = (latestOverview && latestOverview.prompt_freshness) || {};
    const sigNow = String(pfNow.primary_signature != null ? pfNow.primary_signature : (pfNow.endpoints_signature || ""));
    if (sigNow !== currentEntrySig) {
      currentEntrySig = sigNow;
      currentEntryCopyCount = 0;
    }
    currentEntryCopyCount += 1;
    step3Copied = true;
    hasCopiedOnce = true;
    copiedSignature = sigNow;
    copiedPrimaryUrl = String(pfNow.primary_url || primaryUrlCurrent || "");
    copiedStandbySig = String(pfNow.standby_signature || "");
    prevCopiedSignature = "";
    copiedAtEpoch = Number(pfNow.last_rotated_epoch || 0);
    elCopyToast.style.color = "var(--ok)";
    await copyText(elPromptBox.value, elCopyToast);
    if (latestOverview) renderThreeStepFlow(latestOverview);
    syncUpstreamBearerIfNeeded();
  });
  elBtnCopyPrimary.addEventListener("click", function () {
    if (primaryUrlCurrent) {
      copyText(primaryUrlCurrent, elCopyToast);
      flashButtonCopied(elBtnCopyPrimary, function () { return t("copyUrl"); });
    }
  });
  document.getElementById("btn-fallback-start").addEventListener("click", triggerOneClickConnect);
  document.getElementById("btn-probe-all").addEventListener("click", async function () {
    const res = await api("/api/ingress/probe-all", "POST", {});
    showNotice(res.ok ? "ok" : "err", res.ok ? (lang === "en" ? "Triggered active re-probe for all online channels." : "已触发所有在线通道的主动重探。") : ((lang === "en" ? "Re-probe failed: " : "重探失败: ") + res.error));
    lastOverviewSig = ""; await refresh();
  });
  document.getElementById("btn-close-drawer").addEventListener("click", function () {
    activeDrawerLine = null; lastDrawerFormKey = ""; elDrawer.classList.add("hidden");
    renderCards((latestOverview && latestOverview.lines) || []);
  });
  document.getElementById("btn-copy-install-cmd").addEventListener("click", function () {
    const btn = document.getElementById("btn-copy-install-cmd");
    if (elDrawerCmd.textContent) {
      copyText(elDrawerCmd.textContent, elCopyToast);
      flashButtonCopied(btn, function () { return t("copyCmd"); });
    }
  });
  document.getElementById("btn-copy-agent-cmd").addEventListener("click", function () {
    const btn = document.getElementById("btn-copy-agent-cmd");
    if (elDrawerAgent.value) {
      copyText(elDrawerAgent.value, elCopyToast);
      flashButtonCopied(btn, function () { return t("copyAgent"); });
    }
  });
  // ---- v1.3.0 Collapsed-by-default Tuning & Module API Topology Panel ----
  function setHubNotice(el, kind, text) {
    if (!el) return;
    if (!text) {
      el.className = "notice";
      el.textContent = "";
    } else {
      el.className = "notice show " + kind;
      el.textContent = text;
    }
  }

  function tuningGroupLabel(groupKey) {
    const map = {
      readiness: "grpReadiness",
      connect: "grpColdStart",
      cold_start: "grpColdStart",
      ssh_backup: "grpSshBackup",
      proxy: "grpProxy",
      station: "grpStation",
      client: "grpClient",
      ui: "grpUi",
      browser: "grpBrowser",
    };
    return map[groupKey] ? t(map[groupKey]) : String(groupKey || "other");
  }

  function hotApplyModeLabel(mode) {
    if (mode === "immediate") return t("modeImmediate");
    if (mode === "next_cycle") return t("modeNextCycle");
    if (mode === "next_prompt") return t("modeNextPrompt");
    return String(mode || "");
  }

  function updateAgentLogFooterBtn(apArg) {
    if (!elBtnToggleAgentLog) return;
    const ap = apArg || (latestOverview && latestOverview.agent_presence) || null;
    const cnt = ap && ap.log_count != null ? Number(ap.log_count) : (agentLogSnapshot && agentLogSnapshot.count != null ? Number(agentLogSnapshot.count) : 0);
    elBtnToggleAgentLog.textContent = cnt > 0 ? t("agentLogBtn") + " (" + cnt + ")" : t("agentLogBtn");
  }

  function switchHubTab(tabName) {
    if (tabName === "topology") hubActiveTab = "topology";
    else if (tabName === "agent-log") hubActiveTab = "agent-log";
    else hubActiveTab = "tuning";

    const isTuning = hubActiveTab === "tuning";
    const isTopo = hubActiveTab === "topology";
    const isLog = hubActiveTab === "agent-log";

    if (elTabTuning) elTabTuning.classList.toggle("hidden", !isTuning);
    if (elTabTopology) elTabTopology.classList.toggle("hidden", !isTopo);
    if (elTabAgentLog) elTabAgentLog.classList.toggle("hidden", !isLog);

    if (elBtnTabTuning) {
      elBtnTabTuning.classList.toggle("active", isTuning);
      elBtnTabTuning.setAttribute("aria-selected", isTuning ? "true" : "false");
    }
    if (elBtnTabTopology) {
      elBtnTabTopology.classList.toggle("active", isTopo);
      elBtnTabTopology.setAttribute("aria-selected", isTopo ? "true" : "false");
    }
    if (elBtnTabAgentLog) {
      elBtnTabAgentLog.classList.toggle("active", isLog);
      elBtnTabAgentLog.setAttribute("aria-selected", isLog ? "true" : "false");
    }
    if (hubOpen) {
      if (isTuning) {
        if (!tuningSnapshot) loadTuning();
        else renderTuningPanel();
      } else if (isTopo) {
        loadTopology();
      } else if (isLog) {
        loadAgentLog();
      }
    }
  }

  function renderTuningPanel() {
    if (!elTuningGroupsBox) return;
    clearChildren(elTuningGroupsBox);
    if (!tuningSnapshot || !Array.isArray(tuningSnapshot.schema)) {
      const empty = document.createElement("div");
      empty.className = "sub";
      empty.style.marginTop = "10px";
      empty.textContent = lang === "en" ? "No tuning schema loaded." : "尚未加载运行参数定义。";
      elTuningGroupsBox.appendChild(empty);
      return;
    }
    const isEn = lang === "en";
    const values = tuningSnapshot.values || {};
    const overrides = tuningSnapshot.overrides || {};
    const overrideCount = Object.keys(overrides).length;
    if (elTuningMeta) {
      const rev = tuningSnapshot.revision != null ? tuningSnapshot.revision : 0;
      const pth = tuningSnapshot.path || "";
      elTuningMeta.textContent =
        "rev #" + rev +
        (isEn ? " · " + overrideCount + " overridden" : " · 已改写 " + overrideCount + " 项") +
        (pth ? " · " + pth : "");
    }

    const groupOrder = [];
    const grouped = {};
    tuningSnapshot.schema.forEach(function (item) {
      const g = item.group || "other";
      if (!grouped[g]) {
        grouped[g] = [];
        groupOrder.push(g);
      }
      grouped[g].push(item);
    });

    groupOrder.forEach(function (gKey) {
      const items = grouped[gKey];
      const sec = document.createElement("div");
      sec.className = "tuning-group";

      const head = document.createElement("div");
      head.className = "tuning-group-head";
      const gTitle = document.createElement("span");
      gTitle.textContent = tuningGroupLabel(gKey) + " (" + gKey + ")";
      const gCount = document.createElement("span");
      gCount.className = "dot-pill";
      gCount.textContent = String(items.length);
      head.appendChild(gTitle);
      head.appendChild(gCount);
      sec.appendChild(head);

      const grid = document.createElement("div");
      grid.className = "tuning-grid";

      items.forEach(function (item) {
        const key = item.key;
        const isOverridden = Object.prototype.hasOwnProperty.call(overrides, key);
        const isDirty = Object.prototype.hasOwnProperty.call(tuningDraft, key);
        const curVal = isDirty ? tuningDraft[key] : (Object.prototype.hasOwnProperty.call(values, key) ? values[key] : item.default);

        const box = document.createElement("div");
        box.className = "tuning-item" + (isOverridden ? " overridden" : "") + (isDirty ? " dirty" : "");

        const top = document.createElement("div");
        top.className = "tuning-item-head";
        const titleEl = document.createElement("div");
        titleEl.className = "tuning-item-title";
        titleEl.textContent = (isEn ? (item.label_en || item.label_zh) : (item.label_zh || item.label_en)) || key;

        const pills = document.createElement("div");
        pills.className = "axes";
        if (item.module) pills.appendChild(makePill(item.module, ""));
        if (item.hot_apply_mode) {
          pills.appendChild(makePill(hotApplyModeLabel(item.hot_apply_mode), item.hot_apply_mode === "immediate" ? "hi" : ""));
        }
        if (isOverridden) {
          const ovBadge = document.createElement("span");
          setBadge(ovBadge, "warn", t("overriddenBadge"));
          pills.appendChild(ovBadge);
        }
        top.appendChild(titleEl);
        top.appendChild(pills);
        box.appendChild(top);

        const keyLine = document.createElement("div");
        keyLine.className = "mono";
        keyLine.style.color = "var(--muted)";
        keyLine.textContent = key;
        box.appendChild(keyLine);

        const descText = isEn ? (item.desc_en || item.desc_zh || "") : (item.desc_zh || item.desc_en || "");
        if (descText) {
          const desc = document.createElement("div");
          desc.className = "tuning-item-desc";
          desc.textContent = descText;
          box.appendChild(desc);
        }

        const inpRow = document.createElement("div");
        inpRow.className = "tuning-input-row";
        const inp = document.createElement("input");
        if (item.type === "int" || item.type === "float") {
          inp.type = "number";
          if (item.min != null) inp.min = String(item.min);
          if (item.max != null) inp.max = String(item.max);
          inp.step = item.type === "int" ? "1" : "any";
          inp.value = curVal != null ? String(curVal) : "";
          inp.addEventListener("input", function () {
            tuningDraft[key] = inp.value;
            box.classList.add("dirty");
          });
        } else if (item.type === "bool") {
          inp.type = "checkbox";
          inp.checked = Boolean(curVal);
          const boolLbl = document.createElement("label");
          boolLbl.className = "tuning-bool-label";
          boolLbl.style.display = "inline-flex";
          boolLbl.style.alignItems = "center";
          boolLbl.style.gap = "6px";
          const boolTxt = document.createElement("span");
          boolTxt.textContent = inp.checked ? t("boolEnabled") : t("boolDisabled");
          inp.addEventListener("change", function () {
            const val = Boolean(inp.checked);
            tuningDraft[key] = val;
            boolTxt.textContent = val ? t("boolEnabled") : t("boolDisabled");
            box.classList.add("dirty");
          });
          boolLbl.appendChild(inp);
          boolLbl.appendChild(boolTxt);
          inpRow.appendChild(boolLbl);
        } else {
          inp.type = "text";
          inp.value = curVal != null ? String(curVal) : "";
          inp.addEventListener("input", function () {
            tuningDraft[key] = inp.value;
            box.classList.add("dirty");
          });
        }
        if (item.type !== "bool") {
          inpRow.appendChild(inp);
        }

        if (item.unit) {
          const u = document.createElement("span");
          u.className = "tuning-unit";
          u.textContent = item.unit;
          inpRow.appendChild(u);
        }

        if (isOverridden) {
          const bResetOne = document.createElement("button");
          bResetOne.className = "ghost sm";
          bResetOne.textContent = t("resetOne");
          bResetOne.addEventListener("click", function () { resetTuning([key]); });
          inpRow.appendChild(bResetOne);
        }
        box.appendChild(inpRow);

        const rangeParts = [];
        if (item.min != null || item.max != null) {
          rangeParts.push("[" + (item.min != null ? item.min : "-∞") + " .. " + (item.max != null ? item.max : "+∞") + "]");
        }
        if (item.default !== undefined) {
          rangeParts.push((isEn ? "default: " : "默认: ") + String(item.default) + (item.unit ? " " + item.unit : ""));
        }
        if (rangeParts.length > 0) {
          const rng = document.createElement("div");
          rng.className = "tuning-range";
          rng.textContent = rangeParts.join(" · ");
          box.appendChild(rng);
        }

        grid.appendChild(box);
      });

      sec.appendChild(grid);
      elTuningGroupsBox.appendChild(sec);
    });
  }

  async function loadTuning() {
    if (tuningBusy) return;
    tuningBusy = true;
    try {
      const res = await api("/api/tuning", "GET");
      if (!res || !res.ok) {
        setHubNotice(elTuningNotice, "err", (lang === "en" ? "Failed to load tuning: " : "读取运行参数失败: ") + ((res && res.error) || "unknown"));
        return;
      }
      tuningSnapshot = res;
      tuningDraft = {};
      if (res.last_reload_error) {
        setHubNotice(elTuningNotice, "err", (lang === "en" ? "Last JSON reload error: " : "上次 JSON 热重载告警: ") + res.last_reload_error);
      } else {
        setHubNotice(elTuningNotice, "", "");
      }
      renderTuningPanel();
    } catch (e) {
      setHubNotice(elTuningNotice, "err", (lang === "en" ? "Request failed: " : "请求失败: ") + String(e));
    } finally {
      tuningBusy = false;
    }
  }

  async function applyTuning() {
    if (tuningBusy || !tuningSnapshot) return;
    const isEn = lang === "en";
    const schemaByKey = {};
    (tuningSnapshot.schema || []).forEach(function (it) { schemaByKey[it.key] = it; });
    const origValues = tuningSnapshot.values || {};
    const payload = {};
    const draftKeys = Object.keys(tuningDraft);
    for (let i = 0; i < draftKeys.length; i++) {
      const k = draftKeys[i];
      const spec = schemaByKey[k];
      if (!spec) continue;
      let parsed = tuningDraft[k];
      if (spec.type === "int" || spec.type === "float") {
        const rawStr = String(parsed).trim();
        if (rawStr === "") {
          setHubNotice(elTuningNotice, "err", (isEn ? "Invalid number for " : "数值不能为空: ") + k);
          return;
        }
        const num = Number(rawStr);
        if (!Number.isFinite(num) || (spec.type === "int" && !Number.isInteger(num))) {
          setHubNotice(elTuningNotice, "err", (isEn ? "Invalid " + spec.type + " for " : "格式无效 (" + spec.type + "): ") + k);
          return;
        }
        parsed = num;
      } else if (spec.type === "bool") {
        parsed = Boolean(parsed);
      } else {
        parsed = String(parsed);
      }
      if (parsed !== origValues[k]) {
        payload[k] = parsed;
      }
    }
    if (Object.keys(payload).length === 0) {
      setHubNotice(elTuningNotice, "info", isEn ? "No modified parameters to apply." : "没有检测到待应用的修改。");
      return;
    }
    tuningBusy = true;
    try {
      const res = await api("/api/tuning", "PATCH", { values: payload });
      if (!res || !res.ok) {
        setHubNotice(elTuningNotice, "err", (isEn ? "Validation / Apply failed: " : "校验或应用失败: ") + ((res && res.error) || "unknown"));
        return;
      }
      if (res.snapshot) tuningSnapshot = res.snapshot;
      tuningDraft = {};
      const cnt = Array.isArray(res.changed) ? res.changed.length : Object.keys(payload).length;
      setHubNotice(elTuningNotice, "ok", isEn ? "Applied " + cnt + " parameter change(s) cleanly." : "已原子应用 " + cnt + " 项参数修改。");
      renderTuningPanel();
    } catch (e) {
      setHubNotice(elTuningNotice, "err", (isEn ? "Apply request failed: " : "应用请求失败: ") + String(e));
    } finally {
      tuningBusy = false;
    }
  }

  async function reloadTuning() {
    if (tuningBusy) return;
    const isEn = lang === "en";
    tuningBusy = true;
    try {
      const res = await api("/api/tuning/reload", "POST", {});
      if (!res || !res.ok) {
        setHubNotice(elTuningNotice, "err", (isEn ? "Reload failed: " : "重载失败: ") + ((res && res.error) || "unknown"));
        return;
      }
      if (res.snapshot) tuningSnapshot = res.snapshot;
      tuningDraft = {};
      if (tuningSnapshot && tuningSnapshot.last_reload_error) {
        setHubNotice(elTuningNotice, "err", (isEn ? "Reload fallback (error in JSON): " : "JSON 校验未通过（已保留旧值）: ") + tuningSnapshot.last_reload_error);
      } else if (res.reloaded) {
        const cnt = Array.isArray(res.changed) ? res.changed.length : 0;
        setHubNotice(elTuningNotice, "ok", isEn ? "Reloaded from JSON (" + cnt + " changed)." : "已从 JSON 热重载（变更 " + cnt + " 项）。");
      } else {
        setHubNotice(elTuningNotice, "info", isEn ? "JSON file unchanged; state is up to date." : "JSON 文件无变化，当前已是最新状态。");
      }
      renderTuningPanel();
    } catch (e) {
      setHubNotice(elTuningNotice, "err", (isEn ? "Reload request failed: " : "重载请求失败: ") + String(e));
    } finally {
      tuningBusy = false;
    }
  }

  async function resetTuning(keys) {
    if (tuningBusy) return;
    const isEn = lang === "en";
    tuningBusy = true;
    try {
      const body = Array.isArray(keys) && keys.length > 0 ? { keys: keys } : {};
      const res = await api("/api/tuning/reset", "POST", body);
      if (!res || !res.ok) {
        setHubNotice(elTuningNotice, "err", (isEn ? "Reset failed: " : "重置失败: ") + ((res && res.error) || "unknown"));
        return;
      }
      if (res.snapshot) tuningSnapshot = res.snapshot;
      if (Array.isArray(keys) && keys.length > 0) {
        keys.forEach(function (k) { delete tuningDraft[k]; });
      } else {
        tuningDraft = {};
      }
      const cnt = Array.isArray(res.changed) ? res.changed.length : 0;
      setHubNotice(elTuningNotice, "ok", isEn ? "Reset " + cnt + " parameter(s) to default." : "已将 " + cnt + " 项参数恢复默认值。");
      renderTuningPanel();
    } catch (e) {
      setHubNotice(elTuningNotice, "err", (isEn ? "Reset request failed: " : "重置请求失败: ") + String(e));
    } finally {
      tuningBusy = false;
    }
  }

  function renderTopologyPanel() {
    if (!elTopoNodesBox || !elTopoEdgesBody) return;
    clearChildren(elTopoNodesBox);
    clearChildren(elTopoEdgesBody);
    if (!topologySnapshot) return;
    const isEn = lang === "en";
    const nodes = Array.isArray(topologySnapshot.nodes) ? topologySnapshot.nodes : [];
    const edges = Array.isArray(topologySnapshot.edges) ? topologySnapshot.edges : [];
    const stats = topologySnapshot.stats || {};
    if (elTopoMeta) {
      elTopoMeta.textContent =
        "hub v" + (topologySnapshot.hub_version || "1.3.0") +
        " · " + (stats.node_count != null ? stats.node_count : nodes.length) + (isEn ? " nodes" : " 节点") +
        " · " + (stats.edge_count != null ? stats.edge_count : edges.length) + (isEn ? " edges" : " 关系边") +
        " · " + (stats.total_calls != null ? stats.total_calls : 0) + (isEn ? " calls" : " 次调用");
    }

    nodes.forEach(function (n) {
      const card = document.createElement("div");
      card.className = "topo-node-card";

      const head = document.createElement("div");
      head.className = "topo-node-head";
      const left = document.createElement("div");
      left.className = "topo-node-id-wrap";
      if (n.module_id) {
        const mb = document.createElement("span");
        setBadge(mb, "ok", n.module_id);
        left.appendChild(mb);
      }
      const idEl = document.createElement("strong");
      idEl.className = "mono topo-node-id-text";
      idEl.textContent = n.node_id || "";
      idEl.title = n.node_id || "";
      left.appendChild(idEl);

      const kindEl = document.createElement("span");
      setBadge(kindEl, "soft", n.kind || "module");
      kindEl.classList.add("topo-node-kind");
      head.appendChild(left);
      head.appendChild(kindEl);
      card.appendChild(head);

      const title = document.createElement("div");
      title.className = "sub";
      title.style.color = "var(--ink)";
      title.style.fontWeight = "600";
      title.textContent = (isEn ? (n.title_en || n.title_zh) : (n.title_zh || n.title_en)) || n.node_id || "";
      card.appendChild(title);

      const acts = Array.isArray(n.actions) ? n.actions : [];
      if (acts.length > 0) {
        const actWrap = document.createElement("div");
        actWrap.className = "axes";
        acts.forEach(function (a) {
          const cnt = n.call_counts && n.call_counts[a] != null ? Number(n.call_counts[a]) : 0;
          actWrap.appendChild(makePill(cnt > 0 ? a + " (" + cnt + ")" : a, cnt > 0 ? "hi" : ""));
        });
        card.appendChild(actWrap);
      }

      const subGroups = Array.isArray(n.subscribed_tuning_groups) ? n.subscribed_tuning_groups : [];
      if (subGroups.length > 0) {
        const sg = document.createElement("div");
        sg.className = "tuning-range";
        sg.textContent = (isEn ? "tuning: " : "订阅参数组: ") + subGroups.join(", ");
        card.appendChild(sg);
      }

      elTopoNodesBox.appendChild(card);
    });

    edges.forEach(function (e) {
      const tr = document.createElement("tr");

      const tdDir = document.createElement("td");
      tdDir.className = "mono topo-col-dir";
      tdDir.textContent = (e.source || "?") + " → " + (e.target || "?");
      tr.appendChild(tdDir);

      const tdContract = document.createElement("td");
      tdContract.className = "mono topo-col-contract";
      tdContract.textContent = e.contract || "";
      tr.appendChild(tdContract);

      const tdRel = document.createElement("td");
      tdRel.className = "topo-col-rel";
      const relPill = makePill(e.relation || "", "");
      tdRel.appendChild(relPill);
      tr.appendChild(tdRel);

      const tdTrust = document.createElement("td");
      tdTrust.className = "topo-col-trust";
      const trustBadge = document.createElement("span");
      const td = String(e.trust_direction || "");
      const tKind = td === "downward" ? "ok" : (td === "upward" ? "warn" : "soft");
      setBadge(trustBadge, tKind, td || "-");
      tdTrust.appendChild(trustBadge);
      tr.appendChild(tdTrust);

      const tdDesc = document.createElement("td");
      tdDesc.className = "topo-col-desc";
      tdDesc.textContent = e.description || "";
      tr.appendChild(tdDesc);

      elTopoEdgesBody.appendChild(tr);
    });
  }

  async function loadTopology() {
    try {
      const res = await api("/api/topology", "GET");
      if (!res || !res.ok) {
        setHubNotice(elTopoNotice, "err", (lang === "en" ? "Failed to load topology: " : "读取模块拓扑失败: ") + ((res && res.error) || "unknown"));
        return;
      }
      topologySnapshot = res;
      setHubNotice(elTopoNotice, "", "");
      renderTopologyPanel();
    } catch (e) {
      setHubNotice(elTopoNotice, "err", (lang === "en" ? "Topology request failed: " : "拓扑请求失败: ") + String(e));
    }
  }

  function renderAgentLogPanel() {
    if (!elAgentLogBody) return;
    clearChildren(elAgentLogBody);
    const isEn = lang === "en";
    const entries = (agentLogSnapshot && Array.isArray(agentLogSnapshot.entries)) ? agentLogSnapshot.entries : [];
    const cnt = (agentLogSnapshot && agentLogSnapshot.count != null) ? Number(agentLogSnapshot.count) : entries.length;
    const lastId = (agentLogSnapshot && agentLogSnapshot.last_agent_identity) ? String(agentLogSnapshot.last_agent_identity) : "";

    if (elAgentLogMeta) {
      const parts = [cnt + (isEn ? (cnt === 1 ? " entry" : " entries") : " 条记录")];
      if (lastId) parts.push((isEn ? "latest: " : "最近: ") + lastId);
      elAgentLogMeta.textContent = parts.join(" · ");
    }
    updateAgentLogFooterBtn();

    if (entries.length === 0) {
      if (elAgentLogEmpty) {
        elAgentLogEmpty.textContent = t("agentLogEmpty");
        elAgentLogEmpty.classList.remove("hidden");
      }
      if (elAgentLogTableWrap) elAgentLogTableWrap.classList.add("hidden");
      return;
    }

    if (elAgentLogEmpty) elAgentLogEmpty.classList.add("hidden");
    if (elAgentLogTableWrap) elAgentLogTableWrap.classList.remove("hidden");

    entries.forEach(function (ent) {
      const tr = document.createElement("tr");

      const tdTime = document.createElement("td");
      tdTime.className = "mono";
      tdTime.style.whiteSpace = "nowrap";
      let timeText = ent.iso_time || "";
      if (!timeText && ent.timestamp) {
        try { timeText = new Date(Number(ent.timestamp) * 1000).toLocaleString(); } catch (e) { timeText = String(ent.timestamp); }
      }
      tdTime.textContent = timeText || "-";
      tr.appendChild(tdTime);

      const tdId = document.createElement("td");
      const idWrap = document.createElement("div");
      idWrap.className = "row";
      idWrap.style.gap = "6px";
      const selfRep = Boolean(ent.self_reported);
      const repBadge = document.createElement("span");
      setBadge(repBadge, selfRep ? "ok" : "soft", selfRep ? t("selfReportedYes") : t("selfReportedNo"));
      idWrap.appendChild(repBadge);
      const idTxt = document.createElement("span");
      idTxt.className = "mono";
      idTxt.textContent = String(ent.agent_identity || "").trim() || t("unnamedAgent");
      idWrap.appendChild(idTxt);
      tdId.appendChild(idWrap);
      tr.appendChild(tdId);

      const tdPlane = document.createElement("td");
      tdPlane.style.whiteSpace = "nowrap";
      const planeWrap = document.createElement("div");
      planeWrap.className = "row";
      planeWrap.style.gap = "5px";
      planeWrap.appendChild(makePill(ent.plane || "-", "hi"));
      if (ent.tls_tier) {
        planeWrap.appendChild(makePill(ent.tls_tier, ""));
      }
      tdPlane.appendChild(planeWrap);
      tr.appendChild(tdPlane);

      const tdAct = document.createElement("td");
      tdAct.className = "mono";
      const actHead = document.createElement("div");
      actHead.className = "row";
      actHead.style.gap = "5px";
      const evType = String(ent.event_type || "entry");
      const evLabel = evType === "tool_call"
        ? t("evTool")
        : (evType === "file_transfer"
          ? t("evFile")
          : (evType === "mcp_unparsed"
            ? t("evUnparsed")
            : (evType === "mcp_call" ? t("evMcp") : t("evEntry"))));
      actHead.appendChild(makePill(evLabel, (evType === "tool_call" || evType === "mcp_unparsed") ? "hi" : ""));
      const actParts = [];
      if (ent.rpc_method) actParts.push(ent.rpc_method);
      if (ent.tool_name) actParts.push("[" + ent.tool_name + "]");
      if (!ent.tool_name && ent.path) actParts.push(ent.path);
      const actSpan = document.createElement("span");
      actSpan.textContent = actParts.join(" ") || "-";
      actHead.appendChild(actSpan);
      tdAct.appendChild(actHead);
      if (ent.action_summary) {
        const sumDiv = document.createElement("div");
        sumDiv.className = "sub mono";
        sumDiv.style.marginTop = "3px";
        sumDiv.textContent = String(ent.action_summary);
        tdAct.appendChild(sumDiv);
      }
      tr.appendChild(tdAct);

      elAgentLogBody.appendChild(tr);
    });
  }

  async function loadAgentLog() {
    try {
      const res = await api("/api/agent-log", "GET");
      if (!res || !res.ok) {
        setHubNotice(elAgentLogNotice, "err", (lang === "en" ? "Failed to load access log: " : "读取接入记录失败: ") + ((res && res.error) || "unknown"));
        return;
      }
      agentLogSnapshot = res;
      setHubNotice(elAgentLogNotice, "", "");
      renderAgentLogPanel();
    } catch (e) {
      setHubNotice(elAgentLogNotice, "err", (lang === "en" ? "Access log request failed: " : "接入记录请求失败: ") + String(e));
    }
  }

  async function clearAgentLog() {
    const isEn = lang === "en";
    try {
      const res = await api("/api/agent-log/clear", "POST", {});
      if (!res || !res.ok) {
        setHubNotice(elAgentLogNotice, "err", (isEn ? "Failed to clear access log: " : "清空接入记录失败: ") + ((res && res.error) || "unknown"));
        return;
      }
      const cleared = Number(res.cleared || 0);
      agentLogSnapshot = { ok: true, count: 0, active: false, last_agent_identity: "", entries: [] };
      if (latestOverview && latestOverview.agent_presence) {
        latestOverview.agent_presence.log_count = 0;
      }
      setHubNotice(elAgentLogNotice, "ok", isEn ? "Cleared " + cleared + " access log entry(s)." : "已清空 " + cleared + " 条接入记录。");
      renderAgentLogPanel();
    } catch (e) {
      setHubNotice(elAgentLogNotice, "err", (isEn ? "Clear request failed: " : "清空请求失败: ") + String(e));
    }
  }

  function openHubToTab(tabName) {
    hubOpen = true;
    if (elHubPanel) elHubPanel.classList.remove("hidden");
    switchHubTab(tabName);
    if (elHubPanel) elHubPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  if (elAgentPresenceBadge) {
    elAgentPresenceBadge.addEventListener("click", function () {
      openHubToTab("agent-log");
    });
  }
  if (elBtnToggleAgentLog) {
    elBtnToggleAgentLog.addEventListener("click", function () {
      if (hubOpen && hubActiveTab === "agent-log") {
        hubOpen = false;
        if (elHubPanel) elHubPanel.classList.add("hidden");
      } else {
        openHubToTab("agent-log");
      }
    });
  }
  if (elBtnToggleHub) {
    elBtnToggleHub.addEventListener("click", function () {
      hubOpen = !hubOpen;
      if (elHubPanel) elHubPanel.classList.toggle("hidden", !hubOpen);
      if (hubOpen) {
        if (hubActiveTab === "tuning") loadTuning();
        else if (hubActiveTab === "topology") loadTopology();
        else loadAgentLog();
        if (elHubPanel) elHubPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    });
  }
  if (elBtnCloseHub) {
    elBtnCloseHub.addEventListener("click", function () {
      hubOpen = false;
      if (elHubPanel) elHubPanel.classList.add("hidden");
    });
  }
  if (elBtnTabTuning) elBtnTabTuning.addEventListener("click", function () { switchHubTab("tuning"); });
  if (elBtnTabTopology) elBtnTabTopology.addEventListener("click", function () { switchHubTab("topology"); });
  if (elBtnTabAgentLog) elBtnTabAgentLog.addEventListener("click", function () { switchHubTab("agent-log"); });
  if (elBtnTuningApply) elBtnTuningApply.addEventListener("click", applyTuning);
  if (elBtnTuningReload) elBtnTuningReload.addEventListener("click", reloadTuning);
  if (elBtnTuningReset) elBtnTuningReset.addEventListener("click", function () { resetTuning(null); });
  if (elBtnTopoRefresh) elBtnTopoRefresh.addEventListener("click", loadTopology);
  if (elBtnAgentLogRefresh) elBtnAgentLogRefresh.addEventListener("click", loadAgentLog);
  if (elBtnAgentLogClear) elBtnAgentLogClear.addEventListener("click", clearAgentLog);

  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && SESSION_TOKEN) { refresh(); } else if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
  });

  applyStaticLang();
  setInterval(function () { if (!document.hidden) renderStep3Countdown(); }, 1000);
  bootstrapPanelAuth().then(function (ok) {
    if (ok) refresh();
  });
})();
