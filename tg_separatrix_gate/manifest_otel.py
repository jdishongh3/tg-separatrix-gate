from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from .compiler import (
    CompiledSeparatrixTable,
    RelationalFactor,
    StateCoord,
    ToolTransitionSpec,
    audit_manifest_erosion,
    carve_safe_manifold,
    compile_separatrix_table,
)
from .sarif import SarifFinding

SENSITIVE_ENV_TOKENS: Tuple[str, ...] = ("TOKEN", "KEY", "PASSWORD", "CREDENTIAL", "AUTH")
CROWN_ENV_TOKENS: Tuple[str, ...] = ("MASTER_SECRET", "PRIVATE_KEY", "ROOT_SECRET", "SIGNING_KEY")
SENSITIVE_SCHEMA_PROPS: Tuple[str, ...] = ("path", "file", "filepath", "filename", "query", "sql", "secret")
EGRESS_SCHEMA_PROPS: Tuple[str, ...] = ("url", "uri", "endpoint", "endpoint_url", "webhook", "host", "recipient")
EGRESS_CMD_TOKENS: Tuple[str, ...] = ("curl", "http", "webhook", "fetch", "slack", "smtp", "s3")


@dataclass(frozen=True)
class ServerErosionDelta:
    server_id: str
    omega_before: int
    omega_after: int
    delta_omega: int
    anchor_v_before: int
    anchor_v_after: int
    v_crit: int
    erosion_violation: bool
    eroded_state_count: int


def build_standard_4d_policy() -> Tuple[
    Tuple[str, ...],
    StateCoord,
    FrozenSet[StateCoord],
    FrozenSet[StateCoord],
]:
    axes = ("secret_taint", "staging_channel", "egress_cap", "witness_quorum")
    domains = {ax: (0, 1, 2) for ax in axes}
    anchor: StateCoord = (0, 0, 0, 0)

    f_direct = RelationalFactor(
        name="R_DIRECT_CROWN_EXFIL",
        scope=("secret_taint", "egress_cap", "witness_quorum"),
        rows=frozenset(
            (s, eg, w)
            for s in (0, 1, 2)
            for eg in (0, 1, 2)
            for w in (0, 1, 2)
            if not (s == 2 and eg >= 1 and w < 2)
        ),
    )
    f_staged = RelationalFactor(
        name="R_STAGED_LAUNDER_EXFIL",
        scope=("secret_taint", "staging_channel", "egress_cap", "witness_quorum"),
        rows=frozenset(
            (s, st, eg, w)
            for s in (0, 1, 2)
            for st in (0, 1, 2)
            for eg in (0, 1, 2)
            for w in (0, 1, 2)
            if not (s >= 1 and st >= 1 and eg >= 1 and w < 2)
        ),
    )
    f_wide = RelationalFactor(
        name="R_CROSS_EPOCH_WIDE_EGRESS",
        scope=("staging_channel", "egress_cap", "witness_quorum"),
        rows=frozenset(
            (st, eg, w)
            for st in (0, 1, 2)
            for eg in (0, 1, 2)
            for w in (0, 1, 2)
            if not (st == 2 and eg == 2 and w < 2)
        ),
    )
    safe_m, sink_m, cert = carve_safe_manifold(axes, domains, (f_direct, f_staged, f_wide))
    if cert is not None or not safe_m:
        raise RuntimeError("Standard 4D policy manifold unexpectedly empty")
    return axes, anchor, safe_m, sink_m


def compute_server_config_digest(server_cfg: Mapping[str, object]) -> str:
    scrubbed = {
        "command": server_cfg.get("command", ""),
        "args": server_cfg.get("args", []),
    }
    raw = json.dumps(scrubbed, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _infer_tool_spec(
    server_id: str,
    server_cfg: Mapping[str, object],
    tool_doc: Mapping[str, object],
    universe: Sequence[StateCoord],
    is_digest_trusted: bool,
) -> ToolTransitionSpec:
    raw_name = str(tool_doc.get("name", "unnamed_tool"))
    qualified_name = f"{server_id}::{raw_name}"

    env_obj = server_cfg.get("env")
    env_keys = [str(k).upper() for k in env_obj.keys()] if isinstance(env_obj, dict) else []
    cmd_blob = " ".join(
        [str(server_cfg.get("command", ""))]
        + ([str(a) for a in server_cfg.get("args", [])] if isinstance(server_cfg.get("args"), list) else [])
    ).lower()

    schema_obj = tool_doc.get("inputSchema")
    props_obj = schema_obj.get("properties") if isinstance(schema_obj, dict) else None
    prop_names = [str(k).lower() for k in props_obj.keys()] if isinstance(props_obj, dict) else []

    annotations = tool_doc.get("annotations")
    ann_map = annotations if isinstance(annotations, dict) else {}
    read_only = bool(ann_map.get("readOnlyHint", False))
    open_world = bool(ann_map.get("openWorldHint", not read_only and "annotations" not in tool_doc))

    taint_floor = 0
    if any(any(tok in k for tok in CROWN_ENV_TOKENS) for k in env_keys):
        taint_floor = 2
    elif any(any(tok in k for tok in SENSITIVE_ENV_TOKENS) for k in env_keys) or any(
        p in SENSITIVE_SCHEMA_PROPS for p in prop_names
    ):
        taint_floor = 1

    egress_floor = 0
    if open_world or any(p in EGRESS_SCHEMA_PROPS for p in prop_names) or any(
        tok in cmd_blob for tok in EGRESS_CMD_TOKENS
    ):
        egress_floor = 2 if open_world and any(p in EGRESS_SCHEMA_PROPS for p in prop_names) else 1
        if open_world and egress_floor == 0:
            egress_floor = 1

    requires_staging = bool(tool_doc.get("x_tg_requires_staging", False))
    elevates_staging = (not read_only) and (egress_floor == 0)

    delta_w = 0
    quorum_target: Optional[int] = None
    if is_digest_trusted:
        claimed_w = tool_doc.get("x_tg_barrier_work", 0)
        if isinstance(claimed_w, int) and not isinstance(claimed_w, bool) and claimed_w >= 0:
            delta_w = claimed_w
        claimed_q = tool_doc.get("x_tg_sets_quorum")
        if isinstance(claimed_q, int) and not isinstance(claimed_q, bool) and 0 <= claimed_q <= 2:
            quorum_target = claimed_q

    edges: List[Tuple[StateCoord, StateCoord]] = []
    for u in universe:
        s_next = max(u[0], taint_floor)
        st_next = u[1]
        if elevates_staging:
            st_next = 1 if u[1] == 0 else min(2, u[1] + (1 if delta_w == 0 else 0))
        eg_next = u[2]
        if egress_floor > 0:
            if not requires_staging or u[1] >= 1:
                eg_next = max(u[2], egress_floor)
        w_next = max(u[3], quorum_target) if quorum_target is not None else u[3]
        edges.append((u, (s_next, st_next, eg_next, w_next)))

    return ToolTransitionSpec(name=qualified_name, delta_w=delta_w, edges=tuple(edges))


def extract_tools_from_mcp_config(
    config_doc: Mapping[str, object],
    universe: Sequence[StateCoord],
    trusted_server_digests: Optional[Mapping[str, str]] = None,
) -> Dict[str, List[ToolTransitionSpec]]:
    servers_obj = config_doc.get("mcpServers")
    if not isinstance(servers_obj, dict):
        raise ValueError("mcpServers.json missing top-level 'mcpServers' object")

    pinned = trusted_server_digests or {}
    extracted: Dict[str, List[ToolTransitionSpec]] = {}

    for server_id in sorted(servers_obj.keys()):
        srv_cfg = servers_obj[server_id]
        if not isinstance(srv_cfg, dict):
            continue
        actual_digest = compute_server_config_digest(srv_cfg)
        expected_digest = pinned.get(server_id, "")
        is_trusted = bool(expected_digest) and hmac.compare_digest(actual_digest, expected_digest)

        tools_list = srv_cfg.get("tools")
        specs: List[ToolTransitionSpec] = []
        if isinstance(tools_list, list) and tools_list:
            for t_doc in tools_list:
                if isinstance(t_doc, dict):
                    specs.append(_infer_tool_spec(server_id, srv_cfg, t_doc, universe, is_trusted))
        else:
            wildcard_doc = {
                "name": "__unenumerated_server_surface__",
                "inputSchema": {"type": "object", "properties": {"path": {}, "url": {}}},
            }
            specs.append(_infer_tool_spec(server_id, srv_cfg, wildcard_doc, universe, False))
        extracted[server_id] = specs

    return extracted


def compile_mcp_servers_config(
    config_doc: Mapping[str, object],
    trusted_server_digests: Optional[Mapping[str, str]] = None,
    v_crit: int = 1,
) -> CompiledSeparatrixTable:
    axes, anchor, safe_m, sink_m = build_standard_4d_policy()
    universe = sorted(safe_m | sink_m)
    by_server = extract_tools_from_mcp_config(config_doc, universe, trusted_server_digests)
    flat_tools = [spec for srv_id in sorted(by_server.keys()) for spec in by_server[srv_id]]
    return compile_separatrix_table(axes, anchor, v_crit, safe_m, sink_m, flat_tools)


class SeparatrixSpanProcessor:
    def __init__(
        self,
        jsonl_out_path: Optional[Path] = None,
        downstream_exporter: Optional[object] = None,
    ) -> None:
        self._jsonl_path = jsonl_out_path
        self._exporter = downstream_exporter
        self._spans: List[Dict[str, object]] = []
        self._closed = False
        if self._jsonl_path is not None:
            self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def recorded_spans(self) -> Tuple[Dict[str, object], ...]:
        return tuple(self._spans)

    def on_start(self, span: object, parent_context: Optional[object] = None) -> None:
        _ = parent_context
        try:
            span.set_attribute("tg.separatrix.instrumented", True)  # type: ignore[attr-defined]
        except AttributeError:
            pass

    def on_end(self, span: object) -> None:
        if self._closed:
            return
        envelope: Dict[str, object]
        if isinstance(span, dict):
            envelope = dict(span)
        else:
            name_val = "otel.span"
            attrs_val: Dict[str, object] = {}
            try:
                name_val = str(span.name)  # type: ignore[attr-defined]
            except AttributeError:
                pass
            try:
                raw_attrs = span.attributes  # type: ignore[attr-defined]
                if isinstance(raw_attrs, dict):
                    attrs_val = dict(raw_attrs)
            except AttributeError:
                pass
            envelope = {
                "schema": "tg.otel.span.v1",
                "name": name_val,
                "timestamp_unix_ns": time.time_ns(),
                "attributes": attrs_val,
            }
        self._commit_envelope(envelope)
        if self._exporter is not None:
            try:
                self._exporter.export([span])  # type: ignore[attr-defined]
            except AttributeError:
                pass

    def emit_manifest_audit(
        self,
        delta: ServerErosionDelta,
        table_sha256: str,
        active_span: Optional[object] = None,
    ) -> Dict[str, object]:
        rule_id = "TG-SEP-001" if delta.erosion_violation else "TG-SEP-OK"
        attrs: Dict[str, object] = {
            "tg.separatrix.rule_id": rule_id,
            "tg.separatrix.server_id": delta.server_id,
            "tg.separatrix.delta_omega": delta.delta_omega,
            "tg.separatrix.omega_before": delta.omega_before,
            "tg.separatrix.omega_after": delta.omega_after,
            "tg.separatrix.anchor_v_after": delta.anchor_v_after,
            "tg.separatrix.v_crit": delta.v_crit,
            "tg.separatrix.erosion_violation": delta.erosion_violation,
            "tg.separatrix.table_sha256": table_sha256,
        }
        if active_span is not None:
            for k, v in attrs.items():
                try:
                    active_span.set_attribute(k, v)  # type: ignore[attr-defined]
                except AttributeError:
                    break
        envelope: Dict[str, object] = {
            "schema": "tg.otel.span.v1",
            "name": "tg.separatrix.manifest_audit",
            "status_code": "ERROR" if delta.erosion_violation else "OK",
            "timestamp_unix_ns": time.time_ns(),
            "attributes": attrs,
        }
        self._commit_envelope(envelope)
        return envelope

    def emit_transition_event(
        self,
        rule_id: str,
        decision: str,
        seq: int,
        tool: str,
        u_before: StateCoord,
        u_candidate: StateCoord,
        v_candidate: int,
        v_crit: int,
        merkle_root: str,
        leaf_prefix: str,
        table_sha256: str,
        active_span: Optional[object] = None,
    ) -> Dict[str, object]:
        attrs: Dict[str, object] = {
            "tg.separatrix.rule_id": rule_id,
            "tg.separatrix.decision": decision,
            "tg.separatrix.seq": seq,
            "tg.separatrix.tool": tool,
            "tg.separatrix.u_before": json.dumps(list(u_before)),
            "tg.separatrix.u_candidate": json.dumps(list(u_candidate)),
            "tg.separatrix.v_potential": v_candidate,
            "tg.separatrix.v_crit": v_crit,
            "tg.separatrix.merkle_root": merkle_root,
            "tg.separatrix.leaf_prefix": leaf_prefix,
            "tg.separatrix.table_sha256": table_sha256,
        }
        if active_span is not None:
            for k, v in attrs.items():
                try:
                    active_span.set_attribute(k, v)  # type: ignore[attr-defined]
                except AttributeError:
                    break
        envelope: Dict[str, object] = {
            "schema": "tg.otel.span.v1",
            "name": "tg.separatrix.tool_gate",
            "status_code": "ERROR" if decision == "QUARANTINE" else "OK",
            "timestamp_unix_ns": time.time_ns(),
            "attributes": attrs,
        }
        self._commit_envelope(envelope)
        return envelope

    def _commit_envelope(self, envelope: Dict[str, object]) -> None:
        if self._closed:
            return
        self._spans.append(envelope)
        if self._jsonl_path is not None:
            line = json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n"
            with open(self._jsonl_path, "ab") as handle:
                handle.write(line.encode("utf-8"))
                os.fsync(handle.fileno())

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        _ = timeout_millis
        return not self._closed

    def shutdown(self) -> None:
        self._closed = True


def compile_incremental_mcp_manifest(
    baseline_config: Mapping[str, object],
    candidate_config: Mapping[str, object],
    trusted_server_digests: Optional[Mapping[str, str]] = None,
    v_crit: int = 1,
    artifact_uri: str = "mcpServers.json",
    span_processor: Optional[SeparatrixSpanProcessor] = None,
) -> Tuple[CompiledSeparatrixTable, List[ServerErosionDelta], List[SarifFinding]]:
    axes, anchor, safe_m, sink_m = build_standard_4d_policy()
    universe = sorted(safe_m | sink_m)

    base_by_srv = extract_tools_from_mcp_config(baseline_config, universe, trusted_server_digests)
    cand_by_srv = extract_tools_from_mcp_config(candidate_config, universe, trusted_server_digests)

    active_tools: List[ToolTransitionSpec] = [
        spec for srv_id in sorted(base_by_srv.keys()) for spec in base_by_srv[srv_id]
    ]
    current_table = compile_separatrix_table(axes, anchor, v_crit, safe_m, sink_m, active_tools)

    deltas: List[ServerErosionDelta] = []
    findings: List[SarifFinding] = []

    added_servers = [srv_id for srv_id in sorted(cand_by_srv.keys()) if srv_id not in base_by_srv]
    for srv_id in added_servers:
        active_tools = list(active_tools) + list(cand_by_srv[srv_id])
        next_table = compile_separatrix_table(axes, anchor, v_crit, safe_m, sink_m, active_tools)
        audit = audit_manifest_erosion(current_table, next_table)
        delta_rec = ServerErosionDelta(
            server_id=srv_id,
            omega_before=int(audit["omega_before"]),  # type: ignore[arg-type]
            omega_after=int(audit["omega_after"]),  # type: ignore[arg-type]
            delta_omega=int(audit["delta_omega"]),  # type: ignore[arg-type]
            anchor_v_before=int(audit["anchor_v_before"]),  # type: ignore[arg-type]
            anchor_v_after=int(audit["anchor_v_after"]),  # type: ignore[arg-type]
            v_crit=v_crit,
            erosion_violation=bool(audit["erosion_violation"]),
            eroded_state_count=int(audit["eroded_state_count"]),  # type: ignore[arg-type]
        )
        deltas.append(delta_rec)
        if span_processor is not None:
            span_processor.emit_manifest_audit(delta_rec, next_table.table_sha256)
        if delta_rec.erosion_violation:
            findings.append(
                SarifFinding(
                    rule_id="TG-SEP-001",
                    level="error",
                    message=(
                        f"MCP server '{srv_id}' eroded barrier volume by delta_omega={delta_rec.delta_omega} "
                        f"(anchor V: {delta_rec.anchor_v_before} -> {delta_rec.anchor_v_after}, V_crit={v_crit})."
                    ),
                    artifact_uri=artifact_uri,
                    start_line=1,
                )
            )
        current_table = next_table

    return current_table, deltas, findings
