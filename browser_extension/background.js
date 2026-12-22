/* Gemini PC Core Browser Bridge — MV3 Service Worker (Gold Route, M33)
 * Zero hardcoded secrets; connects strictly to local 127.0.0.1:<wsPort> with user pairing token.
 * Default Silent Mode uses chrome.tabs + chrome.scripting (no chrome.debugger banner).
 * Opt-in CDP Mode attaches chrome.debugger on demand and detaches cleanly on request.
 */

const DEFAULT_WS_PORT = 18098;
const GROUP_TITLE = "Gemini Core";
const KEEP_ALIVE_ALARM = "gpc_ws_keepalive";

let ws = null;
let connected = false;
let lastError = "";
let reconnectDelayMs = 1500;
let reconnectTimer = null;
const attachedDebuggerTabs = new Set();

const cfg = {
  wsPort: DEFAULT_WS_PORT,
  token: "",
  unrestrictedMode: false,
  cdpMode: false,
  paused: false,
  authorizedTabIds: [],
};

async function loadConfig() {
  const stored = await chrome.storage.local.get([
    "wsPort",
    "token",
    "unrestrictedMode",
    "cdpMode",
    "paused",
    "authorizedTabIds",
  ]);
  if (Number.isInteger(stored.wsPort) && stored.wsPort >= 1024 && stored.wsPort <= 65000) {
    cfg.wsPort = stored.wsPort;
  }
  if (typeof stored.token === "string") cfg.token = stored.token.trim();
  cfg.unrestrictedMode = Boolean(stored.unrestrictedMode);
  cfg.cdpMode = Boolean(stored.cdpMode);
  cfg.paused = Boolean(stored.paused);
  cfg.authorizedTabIds = Array.isArray(stored.authorizedTabIds)
    ? stored.authorizedTabIds.filter((x) => Number.isInteger(x))
    : [];
}

async function saveConfig() {
  await chrome.storage.local.set({
    wsPort: cfg.wsPort,
    token: cfg.token,
    unrestrictedMode: cfg.unrestrictedMode,
    cdpMode: cfg.cdpMode,
    paused: cfg.paused,
    authorizedTabIds: cfg.authorizedTabIds,
  });
}

function isControllableUrl(url) {
  const u = String(url || "").trim().toLowerCase();
  return u.startsWith("http://") || u.startsWith("https://");
}

async function listAuthorizedTabs() {
  const allTabs = await chrome.tabs.query({});
  const validIds = new Set(allTabs.map((t) => t.id));
  cfg.authorizedTabIds = cfg.authorizedTabIds.filter((id) => validIds.has(id));
  const authSet = new Set(cfg.authorizedTabIds);
  return allTabs
    .filter((t) => {
      if (!t.id || !isControllableUrl(t.url)) return false;
      if (cfg.unrestrictedMode) return true;
      return authSet.has(t.id);
    })
    .map((t) => ({
      tab_id: t.id,
      window_id: t.windowId,
      title: String(t.title || "").slice(0, 160),
      url: String(t.url || "").slice(0, 300),
      active: Boolean(t.active),
      authorized: cfg.unrestrictedMode || authSet.has(t.id),
    }));
}

async function addTabToBlueGroup(tabId) {
  if (!cfg.authorizedTabIds.includes(tabId)) {
    cfg.authorizedTabIds.push(tabId);
    await saveConfig();
  }
  try {
    const tab = await chrome.tabs.get(tabId);
    const groups = await chrome.tabGroups.query({ windowId: tab.windowId, title: GROUP_TITLE });
    let groupId;
    if (groups && groups.length > 0) {
      groupId = await chrome.tabs.group({ tabIds: [tabId], groupId: groups[0].id });
    } else {
      groupId = await chrome.tabs.group({ tabIds: [tabId] });
      await chrome.tabGroups.update(groupId, { title: GROUP_TITLE, color: "blue" });
    }
  } catch (_) {
    // Some windows (e.g. popups/apps) do not support tabGroups; authorization set still applies.
  }
  await sendStateSync();
}

async function removeTabFromBlueGroup(tabId) {
  cfg.authorizedTabIds = cfg.authorizedTabIds.filter((id) => id !== tabId);
  await saveConfig();
  try {
    await chrome.tabs.ungroup([tabId]);
  } catch (_) {}
  await detachDebuggerIfAttached(tabId);
  await sendStateSync();
}

async function revokeAllAuthorized() {
  const prev = [...cfg.authorizedTabIds];
  cfg.authorizedTabIds = [];
  await saveConfig();
  for (const tid of prev) {
    try {
      await chrome.tabs.ungroup([tid]);
    } catch (_) {}
    await detachDebuggerIfAttached(tid);
  }
  await sendStateSync();
}

async function detachDebuggerIfAttached(tabId) {
  if (!attachedDebuggerTabs.has(tabId)) return;
  attachedDebuggerTabs.delete(tabId);
  try {
    await chrome.debugger.detach({ tabId });
  } catch (_) {}
}

async function detachAllDebuggers() {
  for (const tid of Array.from(attachedDebuggerTabs)) {
    await detachDebuggerIfAttached(tid);
  }
}

function sendJson(obj) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    try {
      ws.send(JSON.stringify(obj));
    } catch (_) {}
  }
}

async function sendStateSync() {
  if (!connected) return;
  const tabs = await listAuthorizedTabs();
  sendJson({
    type: "state_sync",
    unrestricted_mode: cfg.unrestrictedMode,
    cdp_mode: cfg.cdpMode,
    paused: cfg.paused,
    authorized_tabs: tabs,
  });
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  if (!cfg.token) return;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectWs();
  }, reconnectDelayMs);
  reconnectDelayMs = Math.min(15000, Math.round(reconnectDelayMs * 1.5));
}

async function connectWs() {
  await loadConfig();
  if (!cfg.token) {
    lastError = "pairing_token_missing";
    connected = false;
    return;
  }
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
    return;
  }
  try {
    const socket = new WebSocket(`ws://127.0.0.1:${cfg.wsPort}/ws`);
    ws = socket;
    socket.onopen = async () => {
      reconnectDelayMs = 1500;
      lastError = "";
      const tabs = await listAuthorizedTabs();
      sendJson({
        type: "auth",
        token: cfg.token,
        extension_id: chrome.runtime.id,
        version: chrome.runtime.getManifest().version,
        unrestricted_mode: cfg.unrestrictedMode,
        cdp_mode: cfg.cdpMode,
        paused: cfg.paused,
        authorized_tabs: tabs,
      });
    };
    socket.onmessage = async (ev) => {
      let msg;
      try {
        msg = JSON.parse(String(ev.data || "{}"));
      } catch (_) {
        return;
      }
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "auth_ok") {
        connected = true;
        lastError = "";
        updateBadge();
        return;
      }
      if (msg.type === "auth_error") {
        connected = false;
        lastError = String(msg.error || "auth_error");
        updateBadge();
        return;
      }
      if (msg.type === "cmd" && msg.id) {
        const result = await handleCommand(String(msg.op || ""), msg.params || {});
        sendJson({ type: "cmd_result", id: msg.id, result });
      }
    };
    socket.onclose = (ev) => {
      if (ws === socket) ws = null;
      connected = false;
      if (ev.code === 4003) lastError = "invalid_pairing_token";
      else if (ev.code === 4002) lastError = "token_rotated";
      updateBadge();
      if (ev.code !== 4003 && ev.code !== 4002) scheduleReconnect();
    };
    socket.onerror = () => {
      lastError = "ws_connect_failed";
    };
  } catch (err) {
    lastError = String(err);
    scheduleReconnect();
  }
}

function updateBadge() {
  if (cfg.paused) {
    chrome.action.setBadgeText({ text: "II" });
    chrome.action.setBadgeBackgroundColor({ color: "#D96B27" });
  } else if (connected) {
    chrome.action.setBadgeText({ text: "ON" });
    chrome.action.setBadgeBackgroundColor({ color: "#1F7A52" });
  } else {
    chrome.action.setBadgeText({ text: "" });
  }
}

async function resolveTargetTab(params) {
  const tabs = await listAuthorizedTabs();
  if (params && params.tab_id != null) {
    const want = Number(params.tab_id);
    const hit = tabs.find((t) => t.tab_id === want);
    if (!hit) return { error: "tab_not_authorized_or_not_found" };
    return { tab: hit };
  }
  const activeHit = tabs.find((t) => t.active) || tabs[0];
  if (!activeHit) return { error: "no_authorized_tabs" };
  return { tab: activeHit };
}

function pageSnapshotScript(maxEl) {
  const vw = window.innerWidth || 1280;
  const vh = window.innerHeight || 800;
  const sel =
    'a[href],button,input,textarea,select,[role="button"],[role="link"],[role="textbox"],[role="menuitem"],[role="tab"],[contenteditable="true"],[onclick]';
  const nodes = Array.from(document.querySelectorAll(sel));
  const out = [];
  for (const el of nodes) {
    if (out.length >= maxEl) break;
    const style = window.getComputedStyle(el);
    if (!style || style.visibility === "hidden" || style.display === "none" || parseFloat(style.opacity || "1") === 0) {
      continue;
    }
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) continue;
    if (r.bottom < 0 || r.right < 0 || r.top > vh || r.left > vw) continue;
    const ref = "e" + (out.length + 1);
    el.setAttribute("data-gpc-ref", ref);
    const label = (
      el.getAttribute("aria-label") ||
      el.innerText ||
      el.value ||
      el.getAttribute("placeholder") ||
      el.getAttribute("title") ||
      ""
    )
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 120);
    out.push({
      ref,
      tag: (el.tagName || "").toLowerCase(),
      role: el.getAttribute("role") || "",
      type: el.getAttribute("type") || "",
      text: label,
      href: el.tagName === "A" && el.href ? String(el.href).slice(0, 240) : "",
      box: {
        x: Math.round(r.left),
        y: Math.round(r.top),
        w: Math.round(r.width),
        h: Math.round(r.height),
        cx: Math.round(r.left + r.width / 2),
        cy: Math.round(r.top + r.height / 2),
      },
    });
  }
  return {
    url: location.href,
    title: (document.title || "").slice(0, 200),
    viewport: { w: vw, h: vh },
    scroll: {
      x: Math.round(window.scrollX || 0),
      y: Math.round(window.scrollY || 0),
      h: document.documentElement ? document.documentElement.scrollHeight : 0,
    },
    elements: out,
  };
}

function pageExtractTextScript(mode) {
  if (mode === "links") {
    return Array.from(document.querySelectorAll("a[href]"))
      .slice(0, 120)
      .map((a) => {
        const t = (a.innerText || a.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim().slice(0, 100);
        return `${t || "(no-text)"} -> ${String(a.href).slice(0, 240)}`;
      })
      .join("\n");
  }
  if (mode === "tables") {
    return Array.from(document.querySelectorAll("table"))
      .slice(0, 10)
      .map((tbl, i) => {
        const rows = Array.from(tbl.querySelectorAll("tr"))
          .slice(0, 40)
          .map((tr) =>
            Array.from(tr.querySelectorAll("th,td"))
              .slice(0, 16)
              .map((c) => (c.innerText || "").replace(/\s+/g, " ").trim().slice(0, 80))
              .join(" | ")
          );
        return `[Table ${i + 1}]\n` + rows.join("\n");
      })
      .join("\n\n");
  }
  const root = document.querySelector('main, article, [role="main"]') || document.body;
  return root ? (root.innerText || "").replace(/\n{3,}/g, "\n\n").trim() : "";
}

function pageDomActScript(actionCfg) {
  const findEl = () => {
    if (actionCfg.ref) {
      const hit = document.querySelector('[data-gpc-ref="' + String(actionCfg.ref).replace(/"/g, "") + '"]');
      if (hit) return hit;
    }
    if (actionCfg.selector) return document.querySelector(actionCfg.selector);
    if (typeof actionCfg.x === "number" && typeof actionCfg.y === "number") {
      return document.elementFromPoint(actionCfg.x, actionCfg.y);
    }
    return null;
  };
  const act = actionCfg.action;
  if (act === "scroll") {
    const el = actionCfg.ref || actionCfg.selector ? findEl() : null;
    const dx = Number(actionCfg.delta_x || 0);
    const dy = Number(actionCfg.delta_y ?? 500);
    if (el) el.scrollBy(dx, dy);
    else window.scrollBy(dx, dy);
    return { ok: true, scroll_y: Math.round(window.scrollY || 0) };
  }
  const el = findEl();
  if (!el) return { ok: false, error: "element_not_found" };
  el.scrollIntoView({ block: "center", inline: "center" });
  const r = el.getBoundingClientRect();
  const cx = Math.round(r.left + r.width / 2);
  const cy = Math.round(r.top + r.height / 2);
  if (act === "hover") {
    el.dispatchEvent(new MouseEvent("mouseover", { bubbles: true, clientX: cx, clientY: cy }));
    return { ok: true, cx, cy, tag: el.tagName.toLowerCase() };
  }
  if (act === "click" || act === "double_click") {
    if (el.focus) el.focus();
    el.click();
    if (act === "double_click") {
      el.dispatchEvent(new MouseEvent("dblclick", { bubbles: true, clientX: cx, clientY: cy }));
    }
    return { ok: true, cx, cy, tag: el.tagName.toLowerCase() };
  }
  if (act === "type" || act === "fill") {
    if (el.focus) el.focus();
    const val = String(actionCfg.text ?? "");
    if ("value" in el) {
      const proto = Object.getPrototypeOf(el);
      const setter = proto && Object.getOwnPropertyDescriptor(proto, "value")?.set;
      const nextVal = actionCfg.clear === false ? String(el.value || "") + val : val;
      if (setter) setter.call(el, nextVal);
      else el.value = nextVal;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    } else if (el.isContentEditable) {
      el.textContent = actionCfg.clear === false ? (el.textContent || "") + val : val;
      el.dispatchEvent(new Event("input", { bubbles: true }));
    } else {
      return { ok: false, error: "element_not_editable" };
    }
    return { ok: true, chars: val.length, tag: el.tagName.toLowerCase() };
  }
  if (act === "select") {
    if (el.tagName.toLowerCase() !== "select") return { ok: false, error: "not_select_element" };
    el.value = String(actionCfg.value ?? "");
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return { ok: true, value: el.value };
  }
  if (act === "press_key") {
    const key = String(actionCfg.key || "Enter");
    if (el.focus) el.focus();
    el.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true }));
    el.dispatchEvent(new KeyboardEvent("keyup", { key, bubbles: true }));
    return { ok: true, key };
  }
  return { ok: false, error: "unsupported_dom_action:" + act };
}

async function ensureDebuggerAttached(tabId) {
  if (!cfg.cdpMode) throw new Error("cdp_mode_disabled_in_extension_popup");
  if (!attachedDebuggerTabs.has(tabId)) {
    await chrome.debugger.attach({ tabId }, "1.3");
    attachedDebuggerTabs.add(tabId);
  }
}

async function handleCommand(op, params) {
  if (cfg.paused) return { ok: false, error: "extension_paused_by_user" };
  try {
    if (op === "tabs") {
      const tabs = await listAuthorizedTabs();
      return { ok: true, count: tabs.length, tabs };
    }
    if (op === "open_tab") {
      const url = String(params.url || "about:blank");
      const created = await chrome.tabs.create({ url, active: params.active !== false });
      if (created.id) await addTabToBlueGroup(created.id);
      return { ok: true, tab_id: created.id, url: created.pendingUrl || created.url || url };
    }
    if (op === "close_tab") {
      const resolved = await resolveTargetTab(params);
      if (resolved.error) return { ok: false, error: resolved.error };
      await detachDebuggerIfAttached(resolved.tab.tab_id);
      await chrome.tabs.remove(resolved.tab.tab_id);
      await sendStateSync();
      return { ok: true, closed_tab_id: resolved.tab.tab_id };
    }
    if (op === "activate_tab") {
      const resolved = await resolveTargetTab(params);
      if (resolved.error) return { ok: false, error: resolved.error };
      await chrome.tabs.update(resolved.tab.tab_id, { active: true });
      await chrome.windows.update(resolved.tab.window_id, { focused: true });
      return { ok: true, activated_tab_id: resolved.tab.tab_id };
    }
    if (op === "goto") {
      const resolved = await resolveTargetTab(params);
      if (resolved.error) return { ok: false, error: resolved.error };
      const url = String(params.url || "");
      await chrome.tabs.update(resolved.tab.tab_id, { url });
      return { ok: true, tab_id: resolved.tab.tab_id, url };
    }
    if (op === "observe") {
      const resolved = await resolveTargetTab(params);
      if (resolved.error) return { ok: false, error: resolved.error };
      const tab = resolved.tab;
      const mode = String(params.mode || "snapshot").toLowerCase();
      const out = { ok: true, tab_id: tab.tab_id, mode, url: tab.url, title: tab.title };
      if (mode === "text" || mode === "links" || mode === "tables") {
        const [{ result }] = await chrome.scripting.executeScript({
          target: { tabId: tab.tab_id },
          func: pageExtractTextScript,
          args: [mode],
        });
        out.content = String(result || "");
      } else {
        const maxEl = Math.max(1, Math.min(160, Number(params.max_elements || 100)));
        const [{ result }] = await chrome.scripting.executeScript({
          target: { tabId: tab.tab_id },
          func: pageSnapshotScript,
          args: [maxEl],
        });
        Object.assign(out, result || {});
        out.element_count = Array.isArray(out.elements) ? out.elements.length : 0;
      }
      if (params.include_screenshot || mode === "screenshot") {
        const q = Math.max(20, Math.min(95, Number(params.quality || 75)));
        const dataUrl = await chrome.tabs.captureVisibleTab(tab.window_id, { format: "jpeg", quality: q });
        const b64 = dataUrl.includes(",") ? dataUrl.split(",", 2)[1] : dataUrl;
        out.screenshot = { format: "jpeg", image_b64: b64, size_b64: b64.length };
      }
      return out;
    }
    if (op === "act") {
      const resolved = await resolveTargetTab(params);
      if (resolved.error) return { ok: false, error: resolved.error };
      const tab = resolved.tab;
      const action = String(params.action || "click").toLowerCase();
      if (action === "back") {
        await chrome.tabs.goBack(tab.tab_id);
        return { ok: true, tab_id: tab.tab_id, action };
      }
      if (action === "forward") {
        await chrome.tabs.goForward(tab.tab_id);
        return { ok: true, tab_id: tab.tab_id, action };
      }
      if (action === "reload") {
        await chrome.tabs.reload(tab.tab_id, { bypassCache: Boolean(params.ignore_cache) });
        return { ok: true, tab_id: tab.tab_id, action };
      }
      const [{ result }] = await chrome.scripting.executeScript({
        target: { tabId: tab.tab_id },
        func: pageDomActScript,
        args: [
          {
            action,
            ref: params.ref || null,
            selector: params.selector || null,
            x: typeof params.x === "number" ? params.x : null,
            y: typeof params.y === "number" ? params.y : null,
            text: params.text ?? "",
            value: params.value ?? "",
            key: params.key || "Enter",
            clear: params.clear !== false,
            delta_x: params.delta_x || 0,
            delta_y: params.delta_y ?? 500,
          },
        ],
      });
      return { ...(result || { ok: false, error: "empty_act_result" }), tab_id: tab.tab_id, action };
    }
    if (op === "eval_js") {
      const resolved = await resolveTargetTab(params);
      if (resolved.error) return { ok: false, error: resolved.error };
      await ensureDebuggerAttached(resolved.tab.tab_id);
      const res = await chrome.debugger.sendCommand({ tabId: resolved.tab.tab_id }, "Runtime.evaluate", {
        expression: String(params.expression || ""),
        returnByValue: true,
        awaitPromise: true,
      });
      if (res && res.exceptionDetails) {
        return { ok: false, error: "js_exception:" + String(res.exceptionDetails.text || "error") };
      }
      return { ok: true, tab_id: resolved.tab.tab_id, value: res && res.result ? res.result.value : null };
    }
    if (op === "cdp_raw") {
      const resolved = await resolveTargetTab(params);
      if (resolved.error) return { ok: false, error: resolved.error };
      await ensureDebuggerAttached(resolved.tab.tab_id);
      const method = String(params.method || "");
      const res = await chrome.debugger.sendCommand({ tabId: resolved.tab.tab_id }, method, params.params || {});
      return { ok: true, tab_id: resolved.tab.tab_id, result: res || {} };
    }
    if (op === "detach_cdp") {
      if (params.tab_id != null) await detachDebuggerIfAttached(Number(params.tab_id));
      else await detachAllDebuggers();
      return { ok: true, detached: true };
    }
    return { ok: false, error: "unknown_op:" + op };
  } catch (err) {
    return { ok: false, error: String(err && err.message ? err.message : err) };
  }
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    await loadConfig();
    if (msg.type === "get_popup_state") {
      const [curTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const tabs = await listAuthorizedTabs();
      const isCurAuth = Boolean(curTab && curTab.id && (cfg.unrestrictedMode || cfg.authorizedTabIds.includes(curTab.id)));
      sendResponse({
        connected,
        lastError,
        wsPort: cfg.wsPort,
        hasToken: Boolean(cfg.token),
        unrestrictedMode: cfg.unrestrictedMode,
        cdpMode: cfg.cdpMode,
        paused: cfg.paused,
        authorizedTabs: tabs,
        currentTab: curTab
          ? {
              id: curTab.id,
              title: curTab.title || "",
              url: curTab.url || "",
              controllable: isControllableUrl(curTab.url),
              authorized: isCurAuth,
            }
          : null,
      });
      return;
    }
    if (msg.type === "toggle_current_tab") {
      const [curTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!curTab || !curTab.id || !isControllableUrl(curTab.url)) {
        sendResponse({ ok: false, error: "non_web_tab" });
        return;
      }
      if (cfg.authorizedTabIds.includes(curTab.id)) {
        await removeTabFromBlueGroup(curTab.id);
      } else {
        await addTabToBlueGroup(curTab.id);
      }
      sendResponse({ ok: true });
      return;
    }
    if (msg.type === "remove_tab") {
      await removeTabFromBlueGroup(Number(msg.tabId));
      sendResponse({ ok: true });
      return;
    }
    if (msg.type === "revoke_all") {
      await revokeAllAuthorized();
      sendResponse({ ok: true });
      return;
    }
    if (msg.type === "update_flags") {
      if (typeof msg.unrestrictedMode === "boolean") cfg.unrestrictedMode = msg.unrestrictedMode;
      if (typeof msg.cdpMode === "boolean") {
        cfg.cdpMode = msg.cdpMode;
        if (!cfg.cdpMode) await detachAllDebuggers();
      }
      if (typeof msg.paused === "boolean") cfg.paused = msg.paused;
      await saveConfig();
      updateBadge();
      await sendStateSync();
      sendResponse({ ok: true });
      return;
    }
    if (msg.type === "save_connection") {
      const p = Number(msg.wsPort);
      if (Number.isInteger(p) && p >= 1024 && p <= 65000) cfg.wsPort = p;
      if (typeof msg.token === "string" && msg.token.trim()) cfg.token = msg.token.trim();
      await saveConfig();
      if (ws) {
        try {
          ws.close(1000, "reconnect");
        } catch (_) {}
        ws = null;
      }
      reconnectDelayMs = 1500;
      await connectWs();
      sendResponse({ ok: true });
      return;
    }
    sendResponse({ ok: false, error: "unknown_message" });
  })();
  return true;
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  attachedDebuggerTabs.delete(tabId);
  if (cfg.authorizedTabIds.includes(tabId)) {
    cfg.authorizedTabIds = cfg.authorizedTabIds.filter((id) => id !== tabId);
    await saveConfig();
    await sendStateSync();
  }
});

chrome.debugger.onDetach.addListener((source) => {
  if (source && source.tabId != null) attachedDebuggerTabs.delete(source.tabId);
});

chrome.alarms.create(KEEP_ALIVE_ALARM, { periodInMinutes: 0.4 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === KEEP_ALIVE_ALARM) {
    if (connected) sendJson({ type: "ping" });
    else connectWs();
  }
});

chrome.runtime.onInstalled.addListener(() => {
  connectWs();
});
chrome.runtime.onStartup.addListener(() => {
  connectWs();
});
connectWs();
