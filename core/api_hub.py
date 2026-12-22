"""Independent API Aggregation & Module Relationship Hub (`M22` · Gemini PC Core v1.3.0).

Decouples cross-module collaboration through declarative API contracts and explicit directed edges:
- Every participating module registers a `ModuleApiNode` exposing named callable actions,
  its `tls_tier` (optional, for ingress trust-lattice checks), and subscribed tuning groups.
- Directed `ModuleEdge` records make inter-module relationships observable (`GET /api/topology`)
  and enforce the strict trust lattice (`self(3) > provider_edge(2) > untrusted_relay(1)`) on
  `relation == "downward_renew"` edges (rejecting any upward `untrusted_relay -> higher` edge!).
- Centralizes downward standby renewal resolution, cross-line in-band delivery aggregation,
  and hot-tuning fan-out broadcast — safely tolerating physical ablation of any module.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from core.decision_kernel import TLS_TIER_RANK, is_trust_strictly_higher


def _read_version() -> str:
    vp = Path(__file__).resolve().parent.parent / "VERSION"
    return vp.read_text(encoding="utf-8").strip() if vp.is_file() else "0.0.0"


@dataclass
class ModuleApiNode:
    node_id: str
    module_id: str
    kind: str  # "core" | "ingress" | "handshake" | "station"
    title_zh: str
    title_en: str
    actions: dict[str, Callable[..., Any]] = field(default_factory=dict)
    subscribed_tuning_groups: tuple[str, ...] = ()
    tls_tier: str = ""
    status_fn: Callable[[], dict[str, Any]] | None = None


@dataclass(frozen=True)
class ModuleEdge:
    edge_id: str
    source: str
    target: str
    contract: str
    relation: str  # "downward_renew" | "tuning_push" | "delivery_aggregate" | "handshake_route" | "prompt_build"
    trust_direction: str  # "downward" | "same" | "control"
    description: str


class ApiHub:
    """Thread-safe declarative API registry, directed topology graph, and cross-module dispatcher."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._nodes: dict[str, ModuleApiNode] = {}
        self._edges: dict[str, ModuleEdge] = {}
        self._call_counts: dict[str, dict[str, int]] = {}

    def register_node(
        self,
        *,
        node_id: str,
        module_id: str,
        kind: str,
        title_zh: str,
        title_en: str,
        actions: dict[str, Callable[..., Any]] | None = None,
        subscribed_tuning_groups: tuple[str, ...] | list[str] = (),
        tls_tier: str = "",
        status_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> ModuleApiNode:
        nid = (node_id or "").strip()
        if not nid:
            raise ValueError("node_id_required")
        node = ModuleApiNode(
            node_id=nid,
            module_id=(module_id or "").strip(),
            kind=(kind or "core").strip(),
            title_zh=str(title_zh or nid),
            title_en=str(title_en or nid),
            actions=dict(actions or {}),
            subscribed_tuning_groups=tuple(str(g).strip() for g in subscribed_tuning_groups if str(g).strip()),
            tls_tier=(tls_tier or "").strip(),
            status_fn=status_fn,
        )
        with self._lock:
            self._nodes[nid] = node
            self._call_counts.setdefault(nid, {})
        return node

    def unregister_node(self, node_id: str) -> bool:
        with self._lock:
            removed = self._nodes.pop(node_id, None) is not None
            self._call_counts.pop(node_id, None)
            stale_edges = [
                eid for eid, e in self._edges.items() if e.source == node_id or e.target == node_id
            ]
            for eid in stale_edges:
                self._edges.pop(eid, None)
            return removed

    def register_edge(
        self,
        *,
        edge_id: str,
        source: str,
        target: str,
        contract: str,
        relation: str,
        trust_direction: str = "control",
        description: str = "",
    ) -> ModuleEdge:
        eid = (edge_id or "").strip()
        if not eid:
            raise ValueError("edge_id_required")
        with self._lock:
            src_node = self._nodes.get(source)
            tgt_node = self._nodes.get(target)
            if relation == "downward_renew":
                src_tier = src_node.tls_tier if src_node else ""
                tgt_tier = tgt_node.tls_tier if tgt_node else ""
                if not is_trust_strictly_higher(src_tier, tgt_tier):
                    raise ValueError(
                        f"trust_lattice_violation:{source}({src_tier or 'unknown'})"
                        f"->{target}({tgt_tier or 'unknown'})"
                    )
            edge = ModuleEdge(
                edge_id=eid,
                source=source,
                target=target,
                contract=contract,
                relation=relation,
                trust_direction=trust_direction,
                description=description,
            )
            self._edges[eid] = edge
            return edge

    def query(self, node_id: str) -> ModuleApiNode | None:
        with self._lock:
            return self._nodes.get(node_id)

    def has_node(self, node_id: str) -> bool:
        with self._lock:
            return node_id in self._nodes

    def call(self, node_id: str, action: str, **kwargs: Any) -> Any:
        with self._lock:
            node = self._nodes.get(node_id)
            if node is None:
                raise KeyError(f"hub_node_not_found:{node_id}")
            fn = node.actions.get(action)
            if fn is None:
                raise KeyError(f"hub_action_not_found:{node_id}.{action}")
            counts = self._call_counts.setdefault(node_id, {})
            counts[action] = int(counts.get(action, 0)) + 1
        return fn(**kwargs)

    def resolve_downward_standby_renew(self, caller_line: str, caller_tier: str) -> dict[str, Any] | None:
        """Resolve `ssh_backup` ephemeral endpoints for same-line or strictly downward renewal.

        Returns `None` cleanly if `ingress.ssh_backup` is physically ablated, not running,
        or if `caller_tier` violates the trust lattice.
        """
        is_same_ssh = (caller_line == "ssh_backup" and caller_tier == "untrusted_relay")
        is_downward = (caller_line != "ssh_backup" and is_trust_strictly_higher(caller_tier, "untrusted_relay"))
        if not (is_same_ssh or is_downward):
            return None
        if not self.has_node("ingress.ssh_backup"):
            return None
        try:
            eps = self.call("ingress.ssh_backup", "active_endpoints")
            ep_num = int(self.call("ingress.ssh_backup", "line_epoch"))
        except Exception:
            return None
        if not eps:
            return None
        clean_eps = [
            {
                "url": str(ep["url"]),
                "key": str(ep["key"]),
                "slot_id": str(ep.get("slot_id") or ""),
            }
            for ep in eps
            if isinstance(ep, dict) and ep.get("url") and ep.get("key")
        ]
        if not clean_eps:
            return None
        return {
            "v": 1,
            "line": "ssh_backup",
            "tls_tier": "untrusted_relay",
            "line_epoch": ep_num,
            "endpoints": clean_eps,
        }

    def aggregate_inband_delivery(self, target_line: str = "ssh_backup") -> dict[str, int]:
        """Aggregate in-band renewal delivery stats across all registered ingress nodes."""
        with self._lock:
            ingress_ids = [
                nid
                for nid, n in self._nodes.items()
                if n.kind == "ingress" and "inband_delivery_stats" in n.actions
            ]
        max_epoch = 0
        total_deliveries = 0
        for nid in ingress_ids:
            try:
                st = self.call(nid, "inband_delivery_stats")
            except Exception:
                continue
            if not isinstance(st, dict):
                continue
            tgt = str(st.get("delivered_target_line") or "")
            if tgt in ("", target_line):
                ep_val = int(st.get("delivered_line_epoch") or 0)
                if ep_val > max_epoch:
                    max_epoch = ep_val
                total_deliveries += int(st.get("deliveries_count") or 0)
        return {
            "delivered_line_epoch": max_epoch,
            "deliveries_count": total_deliveries,
        }

    def broadcast_tuning(self, changed_keys: list[str], values: dict[str, Any]) -> dict[str, Any]:
        """Fan out hot-tuning updates to all registered nodes subscribed to any changed group."""
        changed_groups = {k.split(".", 1)[0] for k in changed_keys if "." in k}
        with self._lock:
            targets = [
                nid
                for nid, n in self._nodes.items()
                if "apply_tuning" in n.actions
                and (
                    not changed_groups
                    or bool(changed_groups.intersection(n.subscribed_tuning_groups))
                )
            ]
        applied_nodes: list[str] = []
        errors: dict[str, str] = {}
        for nid in targets:
            try:
                self.call(nid, "apply_tuning", values=dict(values))
                applied_nodes.append(nid)
            except Exception as exc:
                errors[nid] = str(exc)
        return {"applied_nodes": applied_nodes, "errors": errors}

    def topology(self, *, hub_version: str | None = None) -> dict[str, Any]:
        """Return a zero-secret declarative snapshot of all registered nodes, edges, and call stats."""
        if hub_version is None:
            hub_version = _read_version()
        with self._lock:
            nodes_copy = list(self._nodes.values())
            edges_copy = list(self._edges.values())
            counts_copy = {nid: dict(c) for nid, c in self._call_counts.items()}

        nodes_out: list[dict[str, Any]] = []
        total_calls = 0
        for n in sorted(nodes_copy, key=lambda x: (x.module_id, x.node_id)):
            c_map = counts_copy.get(n.node_id, {})
            total_calls += sum(int(v) for v in c_map.values())
            st_obj: dict[str, Any] = {}
            if n.status_fn is not None:
                try:
                    raw_st = n.status_fn()
                    if isinstance(raw_st, dict):
                        st_obj = raw_st
                except Exception as exc:
                    st_obj = {"status_error": str(exc)}
            nodes_out.append(
                {
                    "node_id": n.node_id,
                    "module_id": n.module_id,
                    "kind": n.kind,
                    "title_zh": n.title_zh,
                    "title_en": n.title_en,
                    "actions": sorted(n.actions.keys()),
                    "subscribed_tuning_groups": list(n.subscribed_tuning_groups),
                    "call_counts": c_map,
                    "status": st_obj,
                }
            )

        edges_out = [
            {
                "edge_id": e.edge_id,
                "source": e.source,
                "target": e.target,
                "contract": e.contract,
                "relation": e.relation,
                "trust_direction": e.trust_direction,
                "description": e.description,
            }
            for e in sorted(edges_copy, key=lambda x: x.edge_id)
        ]

        return {
            "ok": True,
            "schema": "api-hub-topology/v1",
            "hub_version": hub_version,
            "nodes": nodes_out,
            "edges": edges_out,
            "stats": {
                "node_count": len(nodes_out),
                "edge_count": len(edges_out),
                "total_calls": total_calls,
            },
        }
