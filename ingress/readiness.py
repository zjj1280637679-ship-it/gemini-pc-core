"""Active end-to-end public readiness prober bound to e_route & Primitive 7' hysteresis.

Verifies real public HTTPS reachability:
1. Standard OS DNS + HTTPS (`urllib.request`).
2. If local ISP DNS fails with `gaierror` (e.g. Windows Errno 11001 on fresh
   `trycloudflare.com` subdomains), resolves via public DoH (`dns.google` /
   `cloudflare-dns.com`) and performs a FULL X.509 + SNI TLS-verified HTTPS
   request directly to the public edge IP — proving real cloud reachability
   (exact DNS view seen by Gemini Agent's cloud sandbox) with zero fake-green shortcuts.
"""

from __future__ import annotations

import http.client
import inspect
import json
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from core.decision_kernel import (
    DEVTUNNEL_HOST_SUFFIXES,
    NGROK_HOST_SUFFIXES,
    PINGGY_HOST_SUFFIXES,
    ZROK_HOST_SUFFIXES,
    ChannelHealthState,
    EpochVector,
    HysteresisProberState,
)
from handshake.bus import HandshakeBus


def _is_pinggy_host(host: str) -> bool:
    h = (host or "").strip().lower()
    return bool(h and h.endswith(PINGGY_HOST_SUFFIXES))


def _is_ngrok_host(host: str) -> bool:
    h = (host or "").strip().lower()
    return bool(h and h.endswith(NGROK_HOST_SUFFIXES))


def _is_devtunnel_host(host: str) -> bool:
    h = (host or "").strip().lower()
    return bool(h and h.endswith(DEVTUNNEL_HOST_SUFFIXES))


def _is_zrok_host(host: str) -> bool:
    h = (host or "").strip().lower()
    return bool(h and h.endswith(ZROK_HOST_SUFFIXES))


def _resolve_via_doh(host: str, timeout_s: float = 4.0) -> tuple[list[str], str]:
    endpoints = (
        ("doh_google", f"https://dns.google/resolve?name={urllib.parse.quote(host)}&type=A"),
        ("doh_cloudflare", f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(host)}&type=A"),
    )
    for tag, url in endpoints:
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "gemini-pc-core/0.1"})
            with urllib.request.urlopen(req, timeout=timeout_s) as r:
                if r.status != 200:
                    continue
                data = json.loads(r.read().decode("utf-8", "replace"))
                ips = [str(a["data"]) for a in (data.get("Answer") or []) if a.get("type") == 1 and a.get("data")]
                if ips:
                    return ips, tag
        except Exception:
            continue
    return [], ""


def _https_get_via_resolved_ip(
    host: str,
    ip: str,
    path: str,
    timeout_s: float = 5.0,
    port: int = 443,
) -> tuple[int, bytes]:
    """Perform a full X.509 certificate + SNI verified HTTPS GET directly against resolved edge IP."""
    eff_port = int(port or 443)
    ctx = ssl.create_default_context()
    raw = socket.create_connection((ip, eff_port), timeout=timeout_s)
    tls_sock = ctx.wrap_socket(raw, server_hostname=host)
    try:
        conn = http.client.HTTPSConnection(host, eff_port, timeout=timeout_s, context=ctx)
        conn.sock = tls_sock
        hdrs = {
            "Host": host if eff_port == 443 else f"{host}:{eff_port}",
            "Accept": "application/json",
            "Connection": "close",
            "User-Agent": "gemini-pc-core-prober/0.1",
        }
        if _is_pinggy_host(host):
            hdrs["X-Pinggy-No-Screen"] = "true"
        if _is_ngrok_host(host):
            hdrs["ngrok-skip-browser-warning"] = "1"
        if _is_devtunnel_host(host):
            hdrs["X-Tunnel-Skip-AntiPhishing-Page"] = "true"
        if _is_zrok_host(host):
            hdrs["skip_zrok_interstitial"] = "1"
        conn.request("GET", path, headers=hdrs)
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, body
    finally:
        try:
            tls_sock.close()
        except Exception:
            pass


def _validate_health_payload(
    status: int,
    raw_body: bytes,
    *,
    expected_plane: str,
    expected_route_epoch: int | None,
    dns_tag: str,
) -> tuple[bool, str]:
    if status != 200:
        return False, f"http_{status}({dns_tag})"
    try:
        data = json.loads(raw_body.decode("utf-8", "replace"))
    except ValueError:
        return False, f"invalid_json({dns_tag})"
    if not isinstance(data, dict) or not data.get("ok"):
        return False, f"payload_not_ok({dns_tag})"
    if str(data.get("plane") or "") != expected_plane:
        return False, f"plane_mismatch:{data.get('plane')}"
    if expected_route_epoch is not None and int(data.get("route_epoch") or -1) < int(expected_route_epoch):
        return False, "stale_route_epoch"
    return True, f"ok({dns_tag})"


def probe_public_health(
    public_url: str,
    *,
    expected_plane: str,
    expected_route_epoch: int | None = None,
    timeout_s: float = 5.0,
) -> tuple[bool, float | None, str]:
    """Actively verify `<public_url>/health` returns HTTP 200 + matching plane + route_epoch."""
    parsed = urllib.parse.urlsplit(public_url.rstrip("/"))
    host = parsed.hostname or ""
    path = (parsed.path.rstrip("/") + "/health") if parsed.path else "/health"
    url = public_url.rstrip("/") + "/health"
    t0 = time.monotonic()

    try:
        req_hdrs = {"Accept": "application/json", "User-Agent": "gemini-pc-core-prober/0.1"}
        if _is_pinggy_host(host):
            req_hdrs["X-Pinggy-No-Screen"] = "true"
        if _is_ngrok_host(host):
            req_hdrs["ngrok-skip-browser-warning"] = "1"
        if _is_devtunnel_host(host):
            req_hdrs["X-Tunnel-Skip-AntiPhishing-Page"] = "true"
        if _is_zrok_host(host):
            req_hdrs["skip_zrok_interstitial"] = "1"
        req = urllib.request.Request(
            url,
            method="GET",
            headers=req_hdrs,
        )
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
            ok, reason = _validate_health_payload(
                resp.status,
                resp.read(),
                expected_plane=expected_plane,
                expected_route_epoch=expected_route_epoch,
                dns_tag="system_dns",
            )
            return ok, dt_ms, reason
    except urllib.error.HTTPError as exc:
        dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return False, dt_ms, f"http_{exc.code}(system_dns)"
    except urllib.error.URLError as exc:
        # Local ISP DNS lag (Windows Errno 11001): verify real TLS edge reachability via public DoH
        if isinstance(exc.reason, socket.gaierror) and parsed.scheme == "https" and host:
            ips, doh_tag = _resolve_via_doh(host, timeout_s=min(4.0, timeout_s))
            if ips:
                try:
                    t1 = time.monotonic()
                    status, body = _https_get_via_resolved_ip(
                        host,
                        ips[0],
                        path,
                        timeout_s=timeout_s,
                        port=int(parsed.port or 443),
                    )
                    dt_ms = round((time.monotonic() - t1) * 1000.0, 1)
                    ok, reason = _validate_health_payload(
                        status,
                        body,
                        expected_plane=expected_plane,
                        expected_route_epoch=expected_route_epoch,
                        dns_tag=doh_tag,
                    )
                    return ok, dt_ms, reason
                except Exception as exc2:
                    dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
                    return False, dt_ms, f"doh_tls_err:{type(exc2).__name__}"
        dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return False, dt_ms, f"probe_err:{type(exc.reason).__name__ if exc.reason else 'URLError'}"
    except Exception as exc:
        dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return False, dt_ms, f"probe_err:{type(exc).__name__}"


class ActiveReadinessProber:
    """Background active prober preventing both false-green and false-red states (Pitfall C)."""

    def __init__(
        self,
        *,
        line_name: str,
        tls_tier: str,
        epochs: EpochVector,
        bus: HandshakeBus,
        url_getter: Callable[[], str | None],
        running_getter: Callable[[], bool],
        probe_fn: Callable[..., tuple[bool, float | None, str]] | None = None,
        interval_s: float = 4.0,
        steady_interval_s: float = 30.0,
        probe_timeout_s: float = 3.0,
        k_ok: int = 1,
        k_fail: int = 2,
        min_dwell_s: float = 3.0,
    ) -> None:
        self.line_name = line_name
        self.tls_tier = tls_tier
        self.epochs = epochs
        self.bus = bus
        self._url_getter = url_getter
        self._running_getter = running_getter
        self._probe_fn = probe_fn or probe_public_health
        self.interval_s = max(0.5, float(interval_s))
        self.steady_interval_s = max(self.interval_s, float(steady_interval_s))
        self.probe_timeout_s = max(1.0, float(probe_timeout_s))
        self.hysteresis = HysteresisProberState(k_ok=k_ok, k_fail=k_fail, min_dwell_s=min_dwell_s)
        self._stop_ev = threading.Event()
        self._wake_ev = threading.Event()
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._last_url: str | None = None
        try:
            sig = inspect.signature(self._probe_fn)
            self._probe_accepts_timeout = (
                "timeout_s" in sig.parameters
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            )
        except Exception:
            self._probe_accepts_timeout = False

    def apply_tuning(self, values: dict[str, Any]) -> None:
        """Hot-apply readiness probe intervals, timeout, and hysteresis parameters cleanly."""
        with self._lock:
            if "readiness.probe_interval_fast_s" in values:
                self.interval_s = max(0.5, float(values["readiness.probe_interval_fast_s"]))
            if "readiness.probe_interval_steady_s" in values:
                self.steady_interval_s = max(self.interval_s, float(values["readiness.probe_interval_steady_s"]))
            if "readiness.probe_timeout_s" in values:
                self.probe_timeout_s = max(1.0, float(values["readiness.probe_timeout_s"]))
            if "readiness.hysteresis_k_ok" in values:
                self.hysteresis.k_ok = max(1, int(values["readiness.hysteresis_k_ok"]))
            if "readiness.hysteresis_k_fail" in values:
                self.hysteresis.k_fail = max(1, int(values["readiness.hysteresis_k_fail"]))
            if "readiness.hysteresis_min_dwell_s" in values:
                self.hysteresis.min_dwell_s = max(0.0, float(values["readiness.hysteresis_min_dwell_s"]))
        self._wake_ev.set()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_ev.clear()
        self._thread = threading.Thread(target=self._loop, name=f"prober-{self.line_name}", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_ev.set()
        self._wake_ev.set()

    def notify_started(self) -> int:
        with self._lock:
            e_route = self.epochs.bump_route()
            self.hysteresis.mark_starting(e_route)
            self._last_url = None
        self._wake_ev.set()
        return e_route

    def notify_stopped(self, reason: str = "stopped") -> int:
        with self._lock:
            e_route = self.epochs.bump_route()
            self.hysteresis.mark_stopped(e_route, reason=reason)
            self._last_url = None
        self.bus.emit_route_changed(
            e_route=e_route,
            line_name=self.line_name,
            public_url=None,
            tls_tier=self.tls_tier,
            ready_verified=False,
        )
        return e_route

    def notify_url_discovered(self, url: str) -> None:
        with self._lock:
            if url != self._last_url:
                self._last_url = url
                e_route = self.epochs.bump_route()
                self.hysteresis.mark_starting(e_route)
        self._wake_ev.set()

    def probe_once(self) -> dict[str, Any]:
        if not self._running_getter():
            return self.hysteresis.snapshot()
        url = self._url_getter()
        if not url:
            return self.hysteresis.snapshot()
        e_route = self.hysteresis.snapshot()["route_epoch"]
        if self._probe_accepts_timeout:
            ok, lat, reason = self._probe_fn(
                url,
                expected_plane=self.line_name,
                expected_route_epoch=e_route,
                timeout_s=self.probe_timeout_s,
            )
        else:
            ok, lat, reason = self._probe_fn(
                url,
                expected_plane=self.line_name,
                expected_route_epoch=e_route,
            )
        state, transitioned = self.hysteresis.record_probe(
            probe_epoch=e_route,
            ok=ok,
            latency_ms=lat,
            reason=reason,
        )
        if transitioned:
            self.bus.emit_route_changed(
                e_route=e_route,
                line_name=self.line_name,
                public_url=url if state is ChannelHealthState.READY_VERIFIED else None,
                tls_tier=self.tls_tier,
                ready_verified=state is ChannelHealthState.READY_VERIFIED,
                latency_ms=lat,
            )
        return self.hysteresis.snapshot()

    def current_interval_s(self) -> float:
        """Fast 4s probe during startup/degraded recovery; relax to 30s steady-state once READY_VERIFIED."""
        st = self.hysteresis.snapshot()["state"]
        if st in (ChannelHealthState.READY_VERIFIED.value, ChannelHealthState.STOPPED.value):
            return self.steady_interval_s
        return self.interval_s

    def _loop(self) -> None:
        while not self._stop_ev.is_set():
            self._wake_ev.wait(timeout=self.current_interval_s())
            self._wake_ev.clear()
            if self._stop_ev.is_set():
                break
            try:
                self.probe_once()
            except Exception:
                pass
