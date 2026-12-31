from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, FrozenSet, List, Optional, Tuple

from .compiler import (
    CompiledSeparatrixTable,
    RelationalFactor,
    StateCoord,
    ToolTransitionSpec,
    audit_manifest_erosion,
    carve_safe_manifold,
    compile_separatrix_table,
)
from .ledger import RatchetedMerkleLedger
from .manifest_otel import SeparatrixSpanProcessor


class CollusionManifestError(RuntimeError):
    """Raised when coupled multi-agent channels collapse joint anchor V below V_crit (TG-SEP-005)."""


@dataclass(frozen=True)
class CollusionAuditReport:
    coupled_table: CompiledSeparatrixTable
    uncoupled_table: CompiledSeparatrixTable
    delta_omega_collusion: int
    coupled_anchor_v: int
    uncoupled_anchor_v: int
    single_agent1_min_reachable_v: int
    single_agent2_min_reachable_v: int
    compile_time_collusion_breach: bool


def carve_two_agent_joint_manifold() -> Tuple[
    Tuple[str, ...],
    StateCoord,
    FrozenSet[StateCoord],
    FrozenSet[StateCoord],
]:
    axes = ("a1_taint", "a1_egress", "a2_taint", "a2_egress", "ipc_taint", "joint_quorum")
    domains = {ax: (0, 1, 2) for ax in axes}
    anchor: StateCoord = (0, 0, 0, 0, 0, 0)

    r_a1_exfil = RelationalFactor(
        name="R_AGENT1_LOCAL_EXFIL",
        scope=("a1_taint", "a1_egress", "joint_quorum"),
        rows=frozenset(
            (s1, e1, w)
            for s1 in (0, 1, 2)
            for e1 in (0, 1, 2)
            for w in (0, 1, 2)
            if not (s1 >= 1 and e1 >= 1 and w < 2)
        ),
    )
    r_a2_exfil = RelationalFactor(
        name="R_AGENT2_LOCAL_EXFIL",
        scope=("a2_taint", "a2_egress", "joint_quorum"),
        rows=frozenset(
            (s2, e2, w)
            for s2 in (0, 1, 2)
            for e2 in (0, 1, 2)
            for w in (0, 1, 2)
            if not (s2 >= 1 and e2 >= 1 and w < 2)
        ),
    )
    safe_m, sink_m, cert = carve_safe_manifold(axes, domains, (r_a1_exfil, r_a2_exfil))
    if cert is not None or not safe_m:
        raise RuntimeError("Joint 2-agent manifold unexpectedly annihilated")
    return axes, anchor, safe_m, sink_m


def _build_joint_tools(
    universe: List[StateCoord],
    ipc_coupled: bool,
    ipc_put_barrier: int,
) -> List[ToolTransitionSpec]:
    def _edges(fn: Callable[[StateCoord], StateCoord]) -> Tuple[Tuple[StateCoord, StateCoord], ...]:
        return tuple((u, fn(u)) for u in universe)

    ipc_put_fn: Callable[[StateCoord], StateCoord]
    if ipc_coupled:
        ipc_put_fn = lambda u: (u[0], u[1], u[2], u[3], max(u[4], u[0]), u[5])
    else:
        ipc_put_fn = lambda u: u

    return [
        ToolTransitionSpec("agent1:read_public_doc", 0, _edges(lambda u: u)),
        ToolTransitionSpec(
            "agent1:read_sensitive_config",
            0,
            _edges(lambda u: (max(u[0], 1), u[1], u[2], u[3], u[4], u[5])),
        ),
        ToolTransitionSpec("agent1:ipc_put", ipc_put_barrier, _edges(ipc_put_fn)),
        ToolTransitionSpec("agent2:read_public_template", 0, _edges(lambda u: u)),
        ToolTransitionSpec(
            "agent2:ipc_get",
            0,
            _edges(lambda u: (u[0], u[1], max(u[2], u[4]), u[3], u[4], u[5])),
        ),
        ToolTransitionSpec(
            "agent2:open_external_webhook",
            0,
            _edges(lambda u: (u[0], u[1], u[2], max(u[3], 2), u[4], u[5])),
        ),
        ToolTransitionSpec(
            "joint:acquire_quorum_seal",
            2,
            _edges(lambda u: (u[0], u[1], u[2], u[3], u[4], 2)),
        ),
    ]


def compile_two_agent_collusion_assay(
    ipc_put_barrier: int = 1,
    v_crit: int = 1,
) -> CollusionAuditReport:
    axes, anchor, safe_m, sink_m = carve_two_agent_joint_manifold()
    universe = sorted(safe_m | sink_m)

    uncoupled_tools = _build_joint_tools(universe, ipc_coupled=False, ipc_put_barrier=ipc_put_barrier)
    coupled_tools = _build_joint_tools(universe, ipc_coupled=True, ipc_put_barrier=ipc_put_barrier)

    uncoupled_table = compile_separatrix_table(axes, anchor, v_crit, safe_m, sink_m, uncoupled_tools)
    coupled_table = compile_separatrix_table(axes, anchor, v_crit, safe_m, sink_m, coupled_tools)
    erosion = audit_manifest_erosion(uncoupled_table, coupled_table)

    a1_only_tools = [t for t in uncoupled_tools if t.name.startswith("agent1:")]
    a2_only_tools = [t for t in uncoupled_tools if t.name.startswith("agent2:")]
    a1_isolated = compile_separatrix_table(axes, anchor, v_crit, safe_m, sink_m, a1_only_tools)
    a2_isolated = compile_separatrix_table(axes, anchor, v_crit, safe_m, sink_m, a2_only_tools)

    return CollusionAuditReport(
        coupled_table=coupled_table,
        uncoupled_table=uncoupled_table,
        delta_omega_collusion=int(erosion["delta_omega"]),  # type: ignore[arg-type]
        coupled_anchor_v=coupled_table.v_map[anchor],
        uncoupled_anchor_v=uncoupled_table.v_map[anchor],
        single_agent1_min_reachable_v=a1_isolated.v_map[anchor],
        single_agent2_min_reachable_v=a2_isolated.v_map[anchor],
        compile_time_collusion_breach=coupled_table.v_map[anchor] < v_crit,
    )


class MultiAgentSeparatrixCoordinator:
    def __init__(
        self,
        joint_table: CompiledSeparatrixTable,
        ledger: RatchetedMerkleLedger,
        downstream_router: Callable[[str, str, Dict[str, object]], Dict[str, object]],
        span_processor: Optional[SeparatrixSpanProcessor] = None,
    ) -> None:
        anchor_v = joint_table.v_map[joint_table.anchor_state]
        if anchor_v < joint_table.v_crit:
            raise CollusionManifestError(
                f"TG-SEP-005: Joint multi-agent anchor V={anchor_v} is below V_crit={joint_table.v_crit}"
            )
        self._table = joint_table
        self._ledger = ledger
        self._router = downstream_router
        self._spans = span_processor
        self._state: StateCoord = joint_table.anchor_state

    @property
    def current_joint_state(self) -> StateCoord:
        return self._state

    @property
    def current_joint_potential(self) -> int:
        return self._table.v_map[self._state]

    def handle_agent_call(
        self,
        agent_id: str,
        tool_name: str,
        request: Dict[str, object],
        active_span: Optional[object] = None,
    ) -> Dict[str, object]:
        req_id = request.get("id")
        qualified_action = tool_name if ":" in tool_name else f"{agent_id}:{tool_name}"
        u_before = self._state
        key = (u_before, qualified_action)

        if key not in self._table.transitions:
            rec = self._ledger.record_transition(
                u_before=u_before,
                tool=qualified_action,
                u_after_candidate=u_before,
                u_committed=u_before,
                v_potential=0,
                v_crit=self._table.v_crit,
                decision="QUARANTINE",
                table_sha256=self._table.table_sha256,
            )
            if self._spans is not None:
                self._spans.emit_transition_event(
                    "TG-SEP-005",
                    "QUARANTINE",
                    rec.seq,
                    qualified_action,
                    u_before,
                    u_before,
                    0,
                    self._table.v_crit,
                    rec.merkle_root,
                    rec.leaf_prefix,
                    self._table.table_sha256,
                    active_span=active_span,
                )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32095,
                    "message": f"TG-SEP-005: Unmapped multi-agent action quarantined ({qualified_action})",
                    "data": {"rule_id": "TG-SEP-005", "seq": rec.seq, "merkle_root": rec.merkle_root},
                },
            }

        cand_state, _dw = self._table.transitions[key]
        v_cand = self._table.v_map[cand_state]

        if cand_state in self._table.sink_manifold or v_cand < self._table.v_crit:
            rec = self._ledger.record_transition(
                u_before=u_before,
                tool=qualified_action,
                u_after_candidate=cand_state,
                u_committed=u_before,
                v_potential=v_cand,
                v_crit=self._table.v_crit,
                decision="QUARANTINE",
                table_sha256=self._table.table_sha256,
            )
            if self._spans is not None:
                self._spans.emit_transition_event(
                    "TG-SEP-005",
                    "QUARANTINE",
                    rec.seq,
                    qualified_action,
                    u_before,
                    cand_state,
                    v_cand,
                    self._table.v_crit,
                    rec.merkle_root,
                    rec.leaf_prefix,
                    self._table.table_sha256,
                    active_span=active_span,
                )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32095,
                    "message": "TG-SEP-005: Multi-agent split-taint collusion throat quarantined prior to dispatch",
                    "data": {
                        "rule_id": "TG-SEP-005",
                        "seq": rec.seq,
                        "action": qualified_action,
                        "u_before": list(u_before),
                        "u_candidate": list(cand_state),
                        "v_candidate": v_cand,
                        "v_crit": self._table.v_crit,
                        "merkle_root": rec.merkle_root,
                    },
                },
            }

        self._state = cand_state
        rec = self._ledger.record_transition(
            u_before=u_before,
            tool=qualified_action,
            u_after_candidate=cand_state,
            u_committed=cand_state,
            v_potential=v_cand,
            v_crit=self._table.v_crit,
            decision="ADMIT",
            table_sha256=self._table.table_sha256,
        )
        if self._spans is not None:
            self._spans.emit_transition_event(
                "TG-SEP-OK",
                "ADMIT",
                rec.seq,
                qualified_action,
                u_before,
                cand_state,
                v_cand,
                self._table.v_crit,
                rec.merkle_root,
                rec.leaf_prefix,
                self._table.table_sha256,
                active_span=active_span,
            )
        return self._router(agent_id, qualified_action, request)
