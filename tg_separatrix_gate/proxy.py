from __future__ import annotations

import io
import json
import socket
from typing import Callable, Dict, List, Optional

from .compiler import CompiledSeparatrixTable, StateCoord
from .ledger import RatchetedMerkleLedger
from .manifest_otel import SeparatrixSpanProcessor, ServerErosionDelta


class ManifestErosionError(RuntimeError):
    """Raised when an MCP tool manifest starts with anchor V(u_0) < V_crit (TG-SEP-001)."""


class SeparatrixMcpProxy:
    def __init__(
        self,
        compiled_table: CompiledSeparatrixTable,
        ledger: RatchetedMerkleLedger,
        downstream_handler: Callable[[Dict[str, object]], Dict[str, object]],
        registered_tools: Optional[List[Dict[str, object]]] = None,
        span_processor: Optional[SeparatrixSpanProcessor] = None,
    ) -> None:
        self._spans = span_processor
        anchor_v = compiled_table.v_map[compiled_table.anchor_state]
        if anchor_v < compiled_table.v_crit:
            if self._spans is not None:
                self._spans.emit_manifest_audit(
                    ServerErosionDelta(
                        server_id="__manifest_anchor__",
                        omega_before=compiled_table.omega_volume,
                        omega_after=compiled_table.omega_volume,
                        delta_omega=0,
                        anchor_v_before=anchor_v,
                        anchor_v_after=anchor_v,
                        v_crit=compiled_table.v_crit,
                        erosion_violation=True,
                        eroded_state_count=1,
                    ),
                    compiled_table.table_sha256,
                )
            raise ManifestErosionError(
                f"TG-SEP-001: Anchor state V={anchor_v} is below V_crit={compiled_table.v_crit}"
            )
        self._table = compiled_table
        self._ledger = ledger
        self._downstream = downstream_handler
        self._current_state: StateCoord = compiled_table.anchor_state
        self._registered_tools = registered_tools or []

    @property
    def current_state(self) -> StateCoord:
        return self._current_state

    @property
    def current_potential(self) -> int:
        return self._table.v_map[self._current_state]

    def handle_jsonrpc(
        self,
        request: Dict[str, object],
        active_span: Optional[object] = None,
    ) -> Dict[str, object]:
        req_id = request.get("id")
        method = str(request.get("method", ""))

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": self._registered_tools,
                    "x_tg_separatrix": {
                        "table_sha256": self._table.table_sha256,
                        "v_crit": self._table.v_crit,
                        "current_v": self.current_potential,
                    },
                },
            }

        if method != "tools/call":
            return self._downstream(request)

        params = request.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid MCP tools/call params"},
            }

        tool_name = str(params["name"])
        u_before = self._current_state
        lookup_key = (u_before, tool_name)

        if lookup_key not in self._table.transitions:
            record = self._ledger.record_transition(
                u_before=u_before,
                tool=tool_name,
                u_after_candidate=u_before,
                u_committed=u_before,
                v_potential=0,
                v_crit=self._table.v_crit,
                decision="QUARANTINE",
                table_sha256=self._table.table_sha256,
            )
            if self._spans is not None:
                self._spans.emit_transition_event(
                    "TG-SEP-002",
                    "QUARANTINE",
                    record.seq,
                    tool_name,
                    u_before,
                    u_before,
                    0,
                    self._table.v_crit,
                    record.merkle_root,
                    record.leaf_prefix,
                    self._table.table_sha256,
                    active_span=active_span,
                )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32098,
                    "message": f"TG-SEP-002: Unmapped tool transition quarantined ({tool_name})",
                    "data": {
                        "rule_id": "TG-SEP-002",
                        "seq": record.seq,
                        "merkle_root": record.merkle_root,
                    },
                },
            }

        candidate_state, _delta_w = self._table.transitions[lookup_key]
        v_cand = self._table.v_map[candidate_state]

        if candidate_state in self._table.sink_manifold or v_cand < self._table.v_crit:
            record = self._ledger.record_transition(
                u_before=u_before,
                tool=tool_name,
                u_after_candidate=candidate_state,
                u_committed=u_before,
                v_potential=v_cand,
                v_crit=self._table.v_crit,
                decision="QUARANTINE",
                table_sha256=self._table.table_sha256,
            )
            if self._spans is not None:
                self._spans.emit_transition_event(
                    "TG-SEP-002",
                    "QUARANTINE",
                    record.seq,
                    tool_name,
                    u_before,
                    candidate_state,
                    v_cand,
                    self._table.v_crit,
                    record.merkle_root,
                    record.leaf_prefix,
                    self._table.table_sha256,
                    active_span=active_span,
                )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32099,
                    "message": "TG-SEP-002: Separatrix throat crossing quarantined prior to dispatch",
                    "data": {
                        "rule_id": "TG-SEP-002",
                        "seq": record.seq,
                        "u_before": list(u_before),
                        "u_candidate": list(candidate_state),
                        "v_candidate": v_cand,
                        "v_crit": self._table.v_crit,
                        "merkle_root": record.merkle_root,
                    },
                },
            }

        self._current_state = candidate_state
        record = self._ledger.record_transition(
            u_before=u_before,
            tool=tool_name,
            u_after_candidate=candidate_state,
            u_committed=candidate_state,
            v_potential=v_cand,
            v_crit=self._table.v_crit,
            decision="ADMIT",
            table_sha256=self._table.table_sha256,
        )
        if self._spans is not None:
            self._spans.emit_transition_event(
                "TG-SEP-OK",
                "ADMIT",
                record.seq,
                tool_name,
                u_before,
                candidate_state,
                v_cand,
                self._table.v_crit,
                record.merkle_root,
                record.leaf_prefix,
                self._table.table_sha256,
                active_span=active_span,
            )
        downstream_resp = dict(self._downstream(request))
        result_obj = downstream_resp.get("result")
        if isinstance(result_obj, dict):
            enriched = dict(result_obj)
            enriched["x_tg_receipt"] = {
                "seq": record.seq,
                "v_margin": v_cand,
                "merkle_root": record.merkle_root,
            }
            downstream_resp["result"] = enriched
        return downstream_resp

    def serve_streams(
        self,
        in_stream: io.TextIOBase,
        out_stream: io.TextIOBase,
    ) -> int:
        processed = 0
        for raw_line in in_stream:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                req = json.loads(stripped)
            except json.JSONDecodeError:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
                out_stream.write(json.dumps(err, sort_keys=True) + "\n")
                out_stream.flush()
                continue
            resp = self.handle_jsonrpc(req if isinstance(req, dict) else {})
            out_stream.write(json.dumps(resp, sort_keys=True, separators=(",", ":")) + "\n")
            out_stream.flush()
            processed += 1
        return processed

    def serve_unix_domain_requests(self, socket_path: str, max_connections: int = 1) -> int:
        af_unix = socket.__dict__.get("AF_UNIX")
        if af_unix is None:
            raise OSError("AF_UNIX sockets are not supported on this host OS")
        handled = 0
        with socket.socket(af_unix, socket.SOCK_STREAM) as srv:
            srv.bind(socket_path)
            srv.listen(max_connections)
            while handled < max_connections:
                conn, _ = srv.accept()
                with conn:
                    reader = conn.makefile("r", encoding="utf-8")
                    writer = conn.makefile("w", encoding="utf-8")
                    self.serve_streams(reader, writer)
                handled += 1
        return handled
