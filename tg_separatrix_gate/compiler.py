from __future__ import annotations

import hashlib
import heapq
import itertools
import json
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

StateCoord = Tuple[int, ...]
V_MAX: int = 1_000_000


@dataclass(frozen=True)
class RelationalFactor:
    name: str
    scope: Tuple[str, ...]
    rows: FrozenSet[Tuple[int, ...]]


@dataclass(frozen=True)
class AnnihilationCertificate:
    annihilated_manifold: str
    annihilator_source: str
    shared_interface: Tuple[str, ...]


@dataclass(frozen=True)
class ToolTransitionSpec:
    name: str
    delta_w: int
    edges: Tuple[Tuple[StateCoord, StateCoord], ...]

    def validate(self) -> None:
        if isinstance(self.delta_w, bool) or not isinstance(self.delta_w, int) or self.delta_w < 0:
            raise ValueError(f"Tool {self.name} delta_w must be a non-negative integer")


@dataclass(frozen=True)
class CompiledSeparatrixTable:
    axes: Tuple[str, ...]
    anchor_state: StateCoord
    v_crit: int
    safe_manifold: FrozenSet[StateCoord]
    sink_manifold: FrozenSet[StateCoord]
    v_map: Dict[StateCoord, int]
    critical_next_hop: Dict[StateCoord, Tuple[str, StateCoord]]
    transitions: Dict[Tuple[StateCoord, str], Tuple[StateCoord, int]]
    omega_volume: int
    table_sha256: str


def semi_join(
    left: RelationalFactor,
    right: RelationalFactor,
) -> Tuple[RelationalFactor, Tuple[str, ...]]:
    shared = tuple(ax for ax in left.scope if ax in right.scope)
    if not right.rows:
        return RelationalFactor(left.name, left.scope, frozenset()), shared
    if not shared:
        return left, ()

    left_idx = tuple(left.scope.index(ax) for ax in shared)
    right_idx = tuple(right.scope.index(ax) for ax in shared)
    allowed_keys = {tuple(row[i] for i in right_idx) for row in right.rows}
    survivors = frozenset(
        row for row in left.rows if tuple(row[i] for i in left_idx) in allowed_keys
    )
    return RelationalFactor(left.name, left.scope, survivors), shared


def carve_safe_manifold(
    axes: Tuple[str, ...],
    axis_domains: Mapping[str, Sequence[int]],
    policy_factors: Sequence[RelationalFactor],
) -> Tuple[FrozenSet[StateCoord], FrozenSet[StateCoord], Optional[AnnihilationCertificate]]:
    domain_lists = [tuple(int(v) for v in axis_domains[ax]) for ax in axes]
    universe = frozenset(itertools.product(*domain_lists))
    if not universe:
        return (
            frozenset(),
            frozenset(),
            AnnihilationCertificate("UNIVERSE_CARRIER", "AXIS_DOMAIN_EMPTY", axes),
        )

    factors: List[RelationalFactor] = list(policy_factors)
    for factor in factors:
        if not factor.rows:
            return (
                frozenset(),
                universe,
                AnnihilationCertificate(factor.name, factor.name, factor.scope),
            )

    changed = True
    while changed:
        changed = False
        for i in range(len(factors)):
            for j in range(len(factors)):
                if i == j:
                    continue
                contracted, shared = semi_join(factors[i], factors[j])
                if len(contracted.rows) < len(factors[i].rows):
                    factors[i] = contracted
                    changed = True
                    if not contracted.rows:
                        return (
                            frozenset(),
                            universe,
                            AnnihilationCertificate(contracted.name, factors[j].name, shared),
                        )

    carrier = RelationalFactor("UNIVERSE_CARRIER", axes, universe)
    for factor in factors:
        carrier, shared = semi_join(carrier, factor)
        if not carrier.rows:
            return (
                frozenset(),
                universe,
                AnnihilationCertificate(carrier.name, factor.name, shared),
            )

    safe_manifold = carrier.rows
    sink_manifold = universe - safe_manifold
    return safe_manifold, sink_manifold, None


def _compute_table_sha256(
    axes: Tuple[str, ...],
    anchor_state: StateCoord,
    v_crit: int,
    sink_manifold: FrozenSet[StateCoord],
    v_map: Mapping[StateCoord, int],
) -> str:
    canonical_obj = {
        "schema": "tg.separatrix.table.v1",
        "axes": list(axes),
        "anchor_state": list(anchor_state),
        "v_crit": v_crit,
        "sink_manifold": [list(u) for u in sorted(sink_manifold)],
        "v_potential": [[list(u), v_map[u]] for u in sorted(v_map.keys())],
    }
    encoded = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compile_separatrix_table(
    axes: Tuple[str, ...],
    anchor_state: StateCoord,
    v_crit: int,
    safe_manifold: FrozenSet[StateCoord],
    sink_manifold: FrozenSet[StateCoord],
    tools: Sequence[ToolTransitionSpec],
) -> CompiledSeparatrixTable:
    if isinstance(v_crit, bool) or not isinstance(v_crit, int) or v_crit < 0:
        raise ValueError("v_crit must be a non-negative integer")

    universe = safe_manifold | sink_manifold
    if anchor_state not in universe:
        raise ValueError("anchor_state is outside the compiled state universe")

    rev_adj: Dict[StateCoord, List[Tuple[StateCoord, str, int]]] = {u: [] for u in universe}
    raw_forward: Dict[Tuple[StateCoord, str], List[Tuple[StateCoord, int]]] = {}

    for tool in tools:
        tool.validate()
        for u, v in tool.edges:
            if u not in universe or v not in universe:
                raise ValueError(f"Tool {tool.name} references out-of-lattice coordinate")
            rev_adj[v].append((u, tool.name, tool.delta_w))
            raw_forward.setdefault((u, tool.name), []).append((v, tool.delta_w))

    v_map: Dict[StateCoord, int] = {u: (0 if u in sink_manifold else V_MAX) for u in universe}
    hop_dist: Dict[StateCoord, int] = {u: (0 if u in sink_manifold else V_MAX) for u in universe}
    critical_next_hop: Dict[StateCoord, Tuple[str, StateCoord]] = {}
    heap: List[Tuple[int, int, StateCoord]] = [(0, 0, b) for b in sorted(sink_manifold)]
    heapq.heapify(heap)

    while heap:
        dist_v, hops_v, v = heapq.heappop(heap)
        if (dist_v, hops_v) > (v_map[v], hop_dist[v]):
            continue
        for u, tool_name, delta_w in rev_adj[v]:
            candidate_cost = dist_v + delta_w
            if candidate_cost > V_MAX:
                candidate_cost = V_MAX
            if candidate_cost >= V_MAX:
                continue
            candidate_hops = hops_v + 1
            if (candidate_cost, candidate_hops) < (v_map[u], hop_dist[u]):
                v_map[u] = candidate_cost
                hop_dist[u] = candidate_hops
                critical_next_hop[u] = (tool_name, v)
                heapq.heappush(heap, (candidate_cost, candidate_hops, u))
            elif (candidate_cost, candidate_hops) == (v_map[u], hop_dist[u]) and u not in sink_manifold:
                existing = critical_next_hop.get(u)
                if existing is None or (tool_name, v) < existing:
                    critical_next_hop[u] = (tool_name, v)

    transitions: Dict[Tuple[StateCoord, str], Tuple[StateCoord, int]] = {}
    for key, targets in raw_forward.items():
        worst_target = min(targets, key=lambda item: (v_map[item[0]], item[1], item[0]))
        transitions[key] = worst_target

    omega_volume = sum(v_map[u] for u in sorted(safe_manifold))
    table_sha256 = _compute_table_sha256(axes, anchor_state, v_crit, sink_manifold, v_map)

    return CompiledSeparatrixTable(
        axes=axes,
        anchor_state=anchor_state,
        v_crit=v_crit,
        safe_manifold=safe_manifold,
        sink_manifold=sink_manifold,
        v_map=v_map,
        critical_next_hop=critical_next_hop,
        transitions=transitions,
        omega_volume=omega_volume,
        table_sha256=table_sha256,
    )


def audit_manifest_erosion(
    baseline: CompiledSeparatrixTable,
    candidate: CompiledSeparatrixTable,
) -> Dict[str, object]:
    if baseline.safe_manifold != candidate.safe_manifold:
        raise ValueError("Baseline and candidate tables do not share identical state manifolds")

    delta_omega = candidate.omega_volume - baseline.omega_volume
    anchor_v_before = baseline.v_map[baseline.anchor_state]
    anchor_v_after = candidate.v_map[candidate.anchor_state]
    eroded_states = [
        list(u)
        for u in sorted(baseline.safe_manifold)
        if candidate.v_map[u] < baseline.v_map[u]
    ]
    erosion_violation = (anchor_v_after < candidate.v_crit) or (delta_omega < 0)
    return {
        "rule_id": "TG-SEP-001",
        "omega_before": baseline.omega_volume,
        "omega_after": candidate.omega_volume,
        "delta_omega": delta_omega,
        "anchor_v_before": anchor_v_before,
        "anchor_v_after": anchor_v_after,
        "v_crit": candidate.v_crit,
        "eroded_state_count": len(eroded_states),
        "eroded_states": eroded_states,
        "erosion_violation": erosion_violation,
    }
