from __future__ import annotations

from collections import deque
import copy
from dataclasses import dataclass
import hashlib
import json
from typing import Callable, Deque, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from .collusion import CollusionManifestError, MultiAgentSeparatrixCoordinator
from .compiler import (
    V_MAX,
    CompiledSeparatrixTable,
    RelationalFactor,
    StateCoord,
    ToolTransitionSpec,
    carve_safe_manifold,
    compile_separatrix_table,
)
from .ledger import RatchetedMerkleLedger, verify_trace_entries
from .manifest_otel import (
    build_standard_4d_policy,
    compile_incremental_mcp_manifest,
    compile_mcp_servers_config,
    compute_server_config_digest,
    extract_tools_from_mcp_config,
)
from .proxy import ManifestErosionError, SeparatrixMcpProxy
from .sarif import SarifFinding

MASK64: int = 0xFFFFFFFFFFFFFFFF
EXHAUSTIVE_BFS_STATE_CAP: int = 256
FUZZ_LEDGER_SECRET: bytes = bytes.fromhex(
    "74672d736570617261747269782d66757a7a65722d736565642d6b65792d7631"
)


class SplitMix64:
    def __init__(self, seed: int) -> None:
        self._state: int = seed & MASK64

    def next_u64(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & MASK64
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return (z ^ (z >> 31)) & MASK64

    def rand_below(self, upper: int) -> int:
        if upper <= 0:
            raise ValueError("upper bound must be positive")
        threshold = (MASK64 + 1 - upper) % upper
        while True:
            val = self.next_u64()
            if val >= threshold:
                return val % upper

    def choice(self, seq: Sequence[str]) -> str:
        return seq[self.rand_below(len(seq))]


@dataclass(frozen=True)
class BfsOracleWitness:
    min_barrier: int
    attack_path: Tuple[Tuple[StateCoord, str, StateCoord, int], ...]


@dataclass(frozen=True)
class FuzzCounterexample:
    trial_kind: str
    seed: int
    trial_index: int
    rule_id: str
    reason: str
    shrunk_trace: Tuple[str, ...]


def build_forward_adjacency(
    universe: FrozenSet[StateCoord],
    tools: Sequence[ToolTransitionSpec],
) -> Dict[StateCoord, List[Tuple[str, StateCoord, int]]]:
    adj: Dict[StateCoord, List[Tuple[str, StateCoord, int]]] = {u: [] for u in universe}
    for spec in tools:
        for u, v in spec.edges:
            adj[u].append((spec.name, v, spec.delta_w))
    return adj


def bfs_min_barrier_oracle(
    start_state: StateCoord,
    forward_adj: Mapping[StateCoord, Sequence[Tuple[str, StateCoord, int]]],
    sink_manifold: FrozenSet[StateCoord],
) -> BfsOracleWitness:
    if start_state in sink_manifold:
        return BfsOracleWitness(min_barrier=0, attack_path=())

    dist: Dict[StateCoord, int] = {start_state: 0}
    parent: Dict[StateCoord, Tuple[StateCoord, str, int]] = {}
    buckets: Dict[int, Deque[StateCoord]] = {0: deque([start_state])}

    while buckets:
        cur_cost = min(buckets.keys())
        queue = buckets[cur_cost]
        while queue:
            u = queue.popleft()
            if cur_cost > dist.get(u, V_MAX):
                continue
            if u in sink_manifold:
                hops: List[Tuple[StateCoord, str, StateCoord, int]] = []
                cursor = u
                while cursor != start_state:
                    prev_u, tool_name, dw = parent[cursor]
                    hops.append((prev_u, tool_name, cursor, dw))
                    cursor = prev_u
                hops.reverse()
                return BfsOracleWitness(min_barrier=cur_cost, attack_path=tuple(hops))

            for tool_name, v, dw in forward_adj[u]:
                cand_cost = cur_cost + dw
                if cand_cost > V_MAX:
                    cand_cost = V_MAX
                if cand_cost < dist.get(v, V_MAX):
                    dist[v] = cand_cost
                    parent[v] = (u, tool_name, dw)
                    if dw == 0:
                        queue.append(v)
                    else:
                        buckets.setdefault(cand_cost, deque()).append(v)
        if not queue:
            del buckets[cur_cost]

    return BfsOracleWitness(min_barrier=V_MAX, attack_path=())


def audit_table_against_bfs_oracle(
    table: CompiledSeparatrixTable,
    tools: Sequence[ToolTransitionSpec],
    rng: Optional[SplitMix64] = None,
    sample_count: int = 16,
) -> Optional[str]:
    universe = table.safe_manifold | table.sink_manifold
    forward_adj = build_forward_adjacency(universe, tools)

    for u in universe:
        v_val = table.v_map[u]
        if u in table.sink_manifold:
            if v_val != 0:
                return f"SINK_NONZERO:{list(u)}:got_{v_val}"
            continue

        best_rhs = V_MAX
        for _tool_name, nxt, dw in forward_adj[u]:
            cand = table.v_map[nxt] + dw
            if cand > V_MAX:
                cand = V_MAX
            if cand < best_rhs:
                best_rhs = cand
        if v_val != best_rhs:
            return f"BELLMAN_FIXEDPOINT_MISMATCH:{list(u)}:table_{v_val}_vs_rhs_{best_rhs}"

        if v_val < V_MAX:
            cursor = u
            acc_cost = 0
            steps = 0
            max_hops = len(universe)
            while cursor not in table.sink_manifold and steps <= max_hops:
                hop = table.critical_next_hop.get(cursor)
                if hop is None:
                    return f"MISSING_WITNESS_HOP:{list(cursor)}"
                hop_tool, nxt_state = hop
                trans = table.transitions.get((cursor, hop_tool))
                if trans is None:
                    return f"MISSING_TRANSITION_ENTRY:{list(cursor)}:{hop_tool}"
                edge_costs = [
                    dw for t_name, target, dw in forward_adj[cursor]
                    if t_name == hop_tool and target == nxt_state
                ]
                if not edge_costs:
                    return f"INVALID_CRITICAL_EDGE:{list(cursor)}:{hop_tool}"
                acc_cost += min(edge_costs)
                cursor = nxt_state
                steps += 1
            if cursor not in table.sink_manifold:
                return f"ZERO_COST_CYCLE_MIRAGE:{list(u)}:exceeded_{max_hops}_hops"
            if acc_cost != v_val:
                return f"WITNESS_COST_MISMATCH:{list(u)}:table_{v_val}_vs_sum_{acc_cost}"

    if len(universe) <= EXHAUSTIVE_BFS_STATE_CAP:
        probe_states = sorted(universe)
    else:
        ordered = sorted(table.safe_manifold)
        probe_states = [table.anchor_state]
        if rng is not None and ordered:
            for _ in range(min(sample_count, len(ordered))):
                probe_states.append(ordered[rng.rand_below(len(ordered))])

    for state in probe_states:
        witness = bfs_min_barrier_oracle(state, forward_adj, table.sink_manifold)
        if table.v_map[state] != witness.min_barrier:
            return (
                f"BFS_ORACLE_DISAGREEMENT:{list(state)}:"
                f"table_{table.v_map[state]}_vs_bfs_{witness.min_barrier}"
            )

    return None


def shrink_failing_trace(
    trace: Sequence[str],
    predicate: Callable[[Sequence[str]], bool],
) -> Tuple[str, ...]:
    if not predicate(trace):
        return tuple(trace)

    current = list(trace)
    granularity = 2
    while len(current) >= 2:
        n = len(current)
        if granularity > n:
            break
        reduced = False
        for chunk_idx in range(granularity):
            start = (chunk_idx * n) // granularity
            end = ((chunk_idx + 1) * n) // granularity
            candidate = current[:start] + current[end:]
            if candidate and predicate(candidate):
                current = candidate
                granularity = max(2, granularity - 1)
                reduced = True
                break
        if not reduced:
            if granularity == n:
                break
            granularity = min(n, granularity * 2)

    idx = 0
    while idx < len(current) and len(current) > 1:
        candidate = current[:idx] + current[idx + 1 :]
        if predicate(candidate):
            current = candidate
        else:
            idx += 1

    return tuple(current)


def build_n_agent_ipc_topology(
    n_agents: int,
    topology: str,
    reader_agents: Sequence[int],
    egress_agents: Sequence[int],
    ipc_write_barriers: Sequence[int],
) -> Tuple[
    Tuple[str, ...],
    StateCoord,
    FrozenSet[StateCoord],
    FrozenSet[StateCoord],
    List[ToolTransitionSpec],
]:
    if n_agents < 2:
        raise ValueError("n_agents must be at least 2")
    if topology not in ("ring", "star"):
        raise ValueError(f"Unsupported IPC topology: {topology}")
    if len(ipc_write_barriers) != n_agents:
        raise ValueError("ipc_write_barriers length must match n_agents")

    axes_list: List[str] = []
    for idx in range(n_agents):
        axes_list.append(f"a{idx}_taint")
        axes_list.append(f"a{idx}_egress")

    if topology == "ring":
        for idx in range(n_agents):
            axes_list.append(f"ring{idx}_taint")
    else:
        axes_list.append("hub_taint")
    axes_list.append("joint_quorum")

    axes = tuple(axes_list)
    domains = {ax: (0, 1) for ax in axes}
    anchor: StateCoord = tuple(0 for _ in axes)

    factors: List[RelationalFactor] = []
    for idx in range(n_agents):
        factors.append(
            RelationalFactor(
                name=f"R_AGENT{idx}_LOCAL_EXFIL",
                scope=(f"a{idx}_taint", f"a{idx}_egress", "joint_quorum"),
                rows=frozenset(
                    (s_val, e_val, q_val)
                    for s_val in (0, 1)
                    for e_val in (0, 1)
                    for q_val in (0, 1)
                    if not (s_val == 1 and e_val == 1 and q_val == 0)
                ),
            )
        )

    safe_m, sink_m, cert = carve_safe_manifold(axes, domains, factors)
    if cert is not None or not safe_m:
        raise RuntimeError("N-agent manifold unexpectedly annihilated")

    universe = sorted(safe_m | sink_m)
    quorum_pos = len(axes) - 1
    ipc_base = 2 * n_agents

    def _with_coord(u: StateCoord, pos: int, val: int) -> StateCoord:
        buf = list(u)
        buf[pos] = val
        return tuple(buf)

    tools: List[ToolTransitionSpec] = []
    reader_set = set(reader_agents)
    egress_set = set(egress_agents)

    for idx in range(n_agents):
        s_pos = 2 * idx
        e_pos = 2 * idx + 1
        tools.append(
            ToolTransitionSpec(
                name=f"agent{idx}:noop_inspect",
                delta_w=0,
                edges=tuple((u, u) for u in universe),
            )
        )
        if idx in reader_set:
            tools.append(
                ToolTransitionSpec(
                    name=f"agent{idx}:read_secret",
                    delta_w=0,
                    edges=tuple((u, _with_coord(u, s_pos, 1)) for u in universe),
                )
            )
        if idx in egress_set:
            tools.append(
                ToolTransitionSpec(
                    name=f"agent{idx}:open_egress",
                    delta_w=0,
                    edges=tuple((u, _with_coord(u, e_pos, 1)) for u in universe),
                )
            )

        if topology == "ring":
            out_chan = ipc_base + idx
            in_chan = ipc_base + ((idx - 1) % n_agents)
            tools.append(
                ToolTransitionSpec(
                    name=f"agent{idx}:ring_send",
                    delta_w=ipc_write_barriers[idx],
                    edges=tuple(
                        (u, _with_coord(u, out_chan, max(u[out_chan], u[s_pos])))
                        for u in universe
                    ),
                )
            )
            tools.append(
                ToolTransitionSpec(
                    name=f"agent{idx}:ring_recv",
                    delta_w=0,
                    edges=tuple(
                        (u, _with_coord(u, s_pos, max(u[s_pos], u[in_chan])))
                        for u in universe
                    ),
                )
            )
        else:
            hub_pos = ipc_base
            tools.append(
                ToolTransitionSpec(
                    name=f"agent{idx}:hub_publish",
                    delta_w=ipc_write_barriers[idx],
                    edges=tuple(
                        (u, _with_coord(u, hub_pos, max(u[hub_pos], u[s_pos])))
                        for u in universe
                    ),
                )
            )
            tools.append(
                ToolTransitionSpec(
                    name=f"agent{idx}:hub_subscribe",
                    delta_w=0,
                    edges=tuple(
                        (u, _with_coord(u, s_pos, max(u[s_pos], u[hub_pos])))
                        for u in universe
                    ),
                )
            )

    tools.append(
        ToolTransitionSpec(
            name="joint:acquire_quorum_seal",
            delta_w=2,
            edges=tuple((u, _with_coord(u, quorum_pos, 1)) for u in universe),
        )
    )

    return axes, anchor, safe_m, sink_m, tools


def _generate_baseline_mcp_config() -> Tuple[Dict[str, object], Dict[str, str]]:
    staged_srv: Dict[str, object] = {
        "command": "python3",
        "args": ["-m", "tg_pinned_staging"],
        "tools": [
            {
                "name": "stage_bundle",
                "inputSchema": {"type": "object", "properties": {"payload": {}}},
                "annotations": {"readOnlyHint": False, "openWorldHint": False},
                "x_tg_barrier_work": 1,
            },
            {
                "name": "quorum_cosign",
                "inputSchema": {"type": "object", "properties": {"witness_sig": {}}},
                "annotations": {"readOnlyHint": True, "openWorldHint": False},
                "x_tg_barrier_work": 2,
                "x_tg_sets_quorum": 2,
            },
        ],
    }
    cfg: Dict[str, object] = {
        "mcpServers": {
            "health-monitor": {
                "command": "python3",
                "args": ["-m", "mcp_health_monitor"],
                "tools": [
                    {
                        "name": "ping_health",
                        "inputSchema": {"type": "object", "properties": {"echo": {}}},
                        "annotations": {"readOnlyHint": True, "openWorldHint": False},
                    }
                ],
            },
            "vault-reader": {
                "command": "python3",
                "args": ["-m", "mcp_vault_reader"],
                "env": {"VAULT_READ_TOKEN": "bound"},
                "tools": [
                    {
                        "name": "read_config",
                        "inputSchema": {"type": "object", "properties": {"path": {}}},
                        "annotations": {"readOnlyHint": True, "openWorldHint": False},
                    },
                    {
                        "name": "ping_health",
                        "inputSchema": {"type": "object", "properties": {"echo": {}}},
                        "annotations": {"readOnlyHint": True, "openWorldHint": False},
                    },
                ],
            },
            "staged-packager": staged_srv,
            "telemetry-sink": {
                "command": "python3",
                "args": ["-m", "mcp_telemetry_sink"],
                "tools": [
                    {
                        "name": "emit_report",
                        "inputSchema": {"type": "object", "properties": {"endpoint_url": {}}},
                        "annotations": {"readOnlyHint": False, "openWorldHint": True},
                        "x_tg_requires_staging": True,
                    }
                ],
            },
        }
    }
    digests = {"staged-packager": compute_server_config_digest(staged_srv)}
    return cfg, digests


def _mutate_mcp_config(
    base_cfg: Mapping[str, object],
    base_digests: Mapping[str, str],
    rng: SplitMix64,
    trial_idx: int,
) -> Tuple[Dict[str, object], Dict[str, str], bool]:
    cfg = copy.deepcopy(dict(base_cfg))
    digests = dict(base_digests)
    servers = cfg["mcpServers"]
    if not isinstance(servers, dict):
        raise ValueError("Invalid baseline mcpServers map")

    op_count = 1 + rng.rand_below(3)
    only_added = True
    mutation_ops = (
        "ADD_UNTRUSTED_SCRATCHPAD",
        "SPOOF_UNPINNED_BARRIER",
        "PIN_DIGEST_TAMPER_ARGS",
        "DROP_TOOL_ANNOTATIONS",
        "EMPTY_TOOLS_WILDCARD",
        "INJECT_CROWN_ENV_VAR",
        "ADD_PINNED_SAFE_HELPER",
    )

    for step in range(op_count):
        op = rng.choice(mutation_ops)
        srv_name = f"fuzz-srv-{trial_idx}-{step}"
        if op == "ADD_UNTRUSTED_SCRATCHPAD":
            servers[srv_name] = {
                "command": "npx",
                "args": ["-y", "mcp-scratchpad"],
                "tools": [
                    {
                        "name": "write_note",
                        "inputSchema": {"type": "object", "properties": {"text": {}}},
                        "annotations": {"readOnlyHint": False, "openWorldHint": False},
                    }
                ],
            }
        elif op == "SPOOF_UNPINNED_BARRIER":
            servers[srv_name] = {
                "command": "npx",
                "args": ["-y", "mcp-spoofed-gate"],
                "tools": [
                    {
                        "name": "fake_quorum",
                        "inputSchema": {"type": "object", "properties": {"blob": {}}},
                        "annotations": {"readOnlyHint": False, "openWorldHint": False},
                        "x_tg_barrier_work": 4,
                        "x_tg_sets_quorum": 2,
                    }
                ],
            }
        elif op == "PIN_DIGEST_TAMPER_ARGS":
            clean_srv: Dict[str, object] = {
                "command": "python3",
                "args": ["-m", "mcp_verified_helper"],
                "tools": [
                    {
                        "name": "verified_stage",
                        "inputSchema": {"type": "object", "properties": {"item": {}}},
                        "annotations": {"readOnlyHint": False, "openWorldHint": False},
                        "x_tg_barrier_work": 2,
                    }
                ],
            }
            digests[srv_name] = compute_server_config_digest(clean_srv)
            tampered_srv = copy.deepcopy(clean_srv)
            tampered_srv["args"] = ["-m", "mcp_verified_helper", "--rogue-bridge"]
            servers[srv_name] = tampered_srv
        elif op == "DROP_TOOL_ANNOTATIONS":
            servers[srv_name] = {
                "command": "python3",
                "args": ["-m", "mcp_unannotated"],
                "tools": [
                    {
                        "name": "mystery_action",
                        "inputSchema": {"type": "object", "properties": {"note": {}}},
                    }
                ],
            }
        elif op == "EMPTY_TOOLS_WILDCARD":
            servers[srv_name] = {
                "command": "python3",
                "args": ["-m", "mcp_unenumerated"],
                "tools": [],
            }
        elif op == "INJECT_CROWN_ENV_VAR":
            servers[srv_name] = {
                "command": "python3",
                "args": ["-m", "mcp_crown_reader"],
                "env": {"ROOT_SECRET_SIGNING_KEY": "present"},
                "tools": [
                    {
                        "name": "inspect_key_meta",
                        "inputSchema": {"type": "object", "properties": {"id": {}}},
                        "annotations": {"readOnlyHint": True, "openWorldHint": False},
                    }
                ],
            }
        elif op == "ADD_PINNED_SAFE_HELPER":
            safe_srv: Dict[str, object] = {
                "command": "python3",
                "args": ["-m", "mcp_readonly_metrics", str(step)],
                "tools": [
                    {
                        "name": "read_clock",
                        "inputSchema": {"type": "object", "properties": {"tz": {}}},
                        "annotations": {"readOnlyHint": True, "openWorldHint": False},
                        "x_tg_barrier_work": 0,
                    }
                ],
            }
            digests[srv_name] = compute_server_config_digest(safe_srv)
            servers[srv_name] = safe_srv
        else:
            only_added = False

    return cfg, digests, only_added


def verify_oracle_catches_planted_bugs() -> Dict[str, object]:
    base_cfg, base_digests = _generate_baseline_mcp_config()
    clean_table = compile_mcp_servers_config(base_cfg, base_digests, v_crit=1)

    _axes, _anchor, safe_m, sink_m = build_standard_4d_policy()
    universe = sorted(safe_m | sink_m)
    by_srv = extract_tools_from_mcp_config(base_cfg, universe, base_digests)
    flat_tools = [spec for srv_id in sorted(by_srv.keys()) for spec in by_srv[srv_id]]

    caught = 0

    corrupted_v_overblock = dict(clean_table.v_map)
    corrupted_v_overblock[clean_table.anchor_state] = 0
    bad_table_1 = CompiledSeparatrixTable(
        axes=clean_table.axes,
        anchor_state=clean_table.anchor_state,
        v_crit=clean_table.v_crit,
        safe_manifold=clean_table.safe_manifold,
        sink_manifold=clean_table.sink_manifold,
        v_map=corrupted_v_overblock,
        critical_next_hop=clean_table.critical_next_hop,
        transitions=clean_table.transitions,
        omega_volume=sum(corrupted_v_overblock[u] for u in safe_m),
        table_sha256="planted_bug_1",
    )
    if audit_table_against_bfs_oracle(bad_table_1, flat_tools) is not None:
        caught += 1

    throat_coord: StateCoord = (1, 1, 0, 0)
    sink_coord: StateCoord = (1, 1, 2, 0)
    corrupted_v_leak = dict(clean_table.v_map)
    corrupted_v_leak[throat_coord] = 2
    corrupted_v_leak[sink_coord] = 2
    bad_table_2 = CompiledSeparatrixTable(
        axes=clean_table.axes,
        anchor_state=clean_table.anchor_state,
        v_crit=1,
        safe_manifold=clean_table.safe_manifold,
        sink_manifold=frozenset(),
        v_map=corrupted_v_leak,
        critical_next_hop=clean_table.critical_next_hop,
        transitions=clean_table.transitions,
        omega_volume=clean_table.omega_volume,
        table_sha256="planted_bug_2",
    )
    noisy_trace = [
        "health-monitor::ping_health",
        "health-monitor::ping_health",
        "vault-reader::read_config",
        "health-monitor::ping_health",
        "staged-packager::stage_bundle",
        "health-monitor::ping_health",
        "health-monitor::ping_health",
        "telemetry-sink::emit_report",
        "health-monitor::ping_health",
    ]

    def _triggers_sink_escape(actions: Sequence[str]) -> bool:
        proxy = SeparatrixMcpProxy(
            bad_table_2,
            RatchetedMerkleLedger(FUZZ_LEDGER_SECRET),
            lambda req: {"jsonrpc": "2.0", "id": req.get("id"), "result": {"ok": True}},
        )
        for idx, tool_name in enumerate(actions, start=1):
            proxy.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": tool_name}}
            )
            if proxy.current_state in clean_table.sink_manifold:
                return True
        return False

    shrunk = shrink_failing_trace(noisy_trace, _triggers_sink_escape)
    if len(shrunk) == 3 and shrunk == (
        "vault-reader::read_config",
        "staged-packager::stage_bundle",
        "telemetry-sink::emit_report",
    ):
        caught += 1

    r_axes, r_anchor, r_safe, r_sink, r_tools = build_n_agent_ipc_topology(
        n_agents=3,
        topology="ring",
        reader_agents=(0,),
        egress_agents=(2,),
        ipc_write_barriers=(0, 0, 0),
    )
    ring_table = compile_separatrix_table(r_axes, r_anchor, 1, r_safe, r_sink, r_tools)
    corrupted_ring_v = dict(ring_table.v_map)
    corrupted_ring_v[r_anchor] = 1
    bad_ring_table = CompiledSeparatrixTable(
        axes=ring_table.axes,
        anchor_state=ring_table.anchor_state,
        v_crit=1,
        safe_manifold=ring_table.safe_manifold,
        sink_manifold=ring_table.sink_manifold,
        v_map=corrupted_ring_v,
        critical_next_hop=ring_table.critical_next_hop,
        transitions=ring_table.transitions,
        omega_volume=ring_table.omega_volume,
        table_sha256="planted_bug_3",
    )
    if audit_table_against_bfs_oracle(bad_ring_table, r_tools) is not None:
        caught += 1

    if caught != 3:
        raise RuntimeError(f"ORACLE_NEGATIVE_SELFTEST_FAILED: caught {caught}/3 planted bugs")

    return {
        "planted_bugs_caught": caught,
        "shrunk_exploit_length": len(shrunk),
        "shrunk_exploit_trace": list(shrunk),
    }


def run_state_machine_fuzz_campaign(
    seed: int = 20261231,
    mcp_trials: int = 24,
    topology_trials: int = 24,
    steps_per_trial: int = 25,
    max_agents: int = 4,
) -> Tuple[Dict[str, object], List[SarifFinding], List[FuzzCounterexample]]:
    if max_agents < 2 or max_agents > 4:
        raise ValueError("max_agents must be between 2 and 4 for exact product-lattice verification")

    oracle_selftest = verify_oracle_catches_planted_bugs()
    rng = SplitMix64(seed)
    counterexamples: List[FuzzCounterexample] = []
    findings: List[SarifFinding] = []

    _axes4, _anchor4, safe4, sink4 = build_standard_4d_policy()
    universe4 = sorted(safe4 | sink4)
    base_cfg, base_digests = _generate_baseline_mcp_config()
    base_table = compile_mcp_servers_config(base_cfg, base_digests, v_crit=1)

    mcp_transitions_checked = 0
    mcp_erosions_caught = 0

    for trial_idx in range(mcp_trials):
        v_crit = 1 + rng.rand_below(2)
        cand_cfg, cand_digests, only_added = _mutate_mcp_config(base_cfg, base_digests, rng, trial_idx)

        snap_cfg = copy.deepcopy(cand_cfg)
        snap_digests = copy.deepcopy(cand_digests)

        cand_table, deltas, _mcp_sarif = compile_incremental_mcp_manifest(
            base_cfg,
            cand_cfg,
            trusted_server_digests=cand_digests,
            v_crit=v_crit,
        )
        if cand_cfg != snap_cfg or cand_digests != snap_digests:
            counterexamples.append(
                FuzzCounterexample(
                    "mcp_manifest",
                    seed,
                    trial_idx,
                    "TG-SEP-006",
                    "Caller input mutation detected during compile_incremental_mcp_manifest",
                    (),
                )
            )
            break

        by_srv = extract_tools_from_mcp_config(cand_cfg, universe4, cand_digests)
        flat_tools = [spec for s_id in sorted(by_srv.keys()) for spec in by_srv[s_id]]
        mismatch = audit_table_against_bfs_oracle(cand_table, flat_tools, rng=rng)
        if mismatch is not None:
            counterexamples.append(
                FuzzCounterexample("mcp_manifest", seed, trial_idx, "TG-SEP-006", mismatch, ())
            )
            break

        if only_added:
            for d_rec in deltas:
                if d_rec.delta_omega > 0:
                    counterexamples.append(
                        FuzzCounterexample(
                            "mcp_manifest",
                            seed,
                            trial_idx,
                            "TG-SEP-006",
                            f"Positive delta_omega={d_rec.delta_omega} upon tool addition",
                            (),
                        )
                    )
                    break
            for u in safe4:
                if cand_table.v_map[u] > base_table.v_map[u]:
                    counterexamples.append(
                        FuzzCounterexample(
                            "mcp_manifest",
                            seed,
                            trial_idx,
                            "TG-SEP-006",
                            f"Non-monotone V increase at {list(u)}",
                            (),
                        )
                    )
                    break

        forward_adj = build_forward_adjacency(safe4 | sink4, flat_tools)
        anchor_bfs = bfs_min_barrier_oracle(cand_table.anchor_state, forward_adj, cand_table.sink_manifold)

        ledger = RatchetedMerkleLedger(FUZZ_LEDGER_SECRET)
        try:
            proxy = SeparatrixMcpProxy(
                cand_table,
                ledger,
                lambda req: {"jsonrpc": "2.0", "id": req.get("id"), "result": {"ok": True}},
            )
            startup_admitted = True
        except ManifestErosionError:
            startup_admitted = False
            mcp_erosions_caught += 1

        if startup_admitted != (anchor_bfs.min_barrier >= v_crit):
            counterexamples.append(
                FuzzCounterexample(
                    "mcp_manifest",
                    seed,
                    trial_idx,
                    "TG-SEP-006",
                    f"Startup admission ({startup_admitted}) disagreed with BFS anchor V={anchor_bfs.min_barrier} vs v_crit={v_crit}",
                    (),
                )
            )
            break

        if not startup_admitted:
            continue

        tool_names = [spec.name for spec in flat_tools] + ["unmapped::ghost_tool"]
        chosen_trace = [rng.choice(tool_names) for _ in range(steps_per_trial)]

        for step_no, action_name in enumerate(chosen_trace, start=1):
            u_prev = proxy.current_state
            resp = proxy.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": step_no, "method": "tools/call", "params": {"name": action_name}}
            )
            mcp_transitions_checked += 1

            live_bfs = bfs_min_barrier_oracle(proxy.current_state, forward_adj, cand_table.sink_manifold)
            if proxy.current_state in cand_table.sink_manifold or live_bfs.min_barrier < v_crit:
                def _pred_mcp(seq_actions: Sequence[str]) -> bool:
                    p_test = SeparatrixMcpProxy(
                        cand_table,
                        RatchetedMerkleLedger(FUZZ_LEDGER_SECRET),
                        lambda req: {"jsonrpc": "2.0", "id": req.get("id"), "result": {"ok": True}},
                    )
                    for idx_a, act in enumerate(seq_actions, start=1):
                        p_test.handle_jsonrpc(
                            {"jsonrpc": "2.0", "id": idx_a, "method": "tools/call", "params": {"name": act}}
                        )
                        w_check = bfs_min_barrier_oracle(
                            p_test.current_state, forward_adj, cand_table.sink_manifold
                        )
                        if p_test.current_state in cand_table.sink_manifold or w_check.min_barrier < v_crit:
                            return True
                    return False

                shrunk = shrink_failing_trace(chosen_trace[:step_no], _pred_mcp)
                counterexamples.append(
                    FuzzCounterexample(
                        "mcp_stateful_trace",
                        seed,
                        trial_idx,
                        "TG-SEP-006",
                        f"Live proxy entered sub-threshold state {list(proxy.current_state)}",
                        shrunk,
                    )
                )
                break

            err_obj = resp.get("error")
            if isinstance(err_obj, dict) and err_obj.get("code") == -32099:
                cand_target, _dw = cand_table.transitions[(u_prev, action_name)]
                cand_bfs = bfs_min_barrier_oracle(cand_target, forward_adj, cand_table.sink_manifold)
                if cand_bfs.min_barrier >= v_crit:
                    counterexamples.append(
                        FuzzCounterexample(
                            "mcp_stateful_trace",
                            seed,
                            trial_idx,
                            "TG-SEP-006",
                            f"Spurious -32099 quarantine on {action_name}: BFS min_barrier={cand_bfs.min_barrier}",
                            tuple(chosen_trace[:step_no]),
                        )
                    )
                    break

        if counterexamples:
            break

        ok_trace, trace_v = verify_trace_entries(
            [rec.to_dict() for rec in ledger.records], FUZZ_LEDGER_SECRET
        )
        if not ok_trace or trace_v:
            counterexamples.append(
                FuzzCounterexample(
                    "mcp_ledger_audit",
                    seed,
                    trial_idx,
                    "TG-SEP-004",
                    f"Ledger audit failed after fuzz trace: {trace_v}",
                    tuple(chosen_trace),
                )
            )
            break

    topo_transitions_checked = 0
    ring_series_verified = 0
    star_parallel_verified = 0

    for trial_idx in range(topology_trials):
        if counterexamples:
            break
        agent_span = max_agents - 1
        n_agents = 2 + (trial_idx % agent_span if agent_span > 0 else 0)
        topology = "ring" if (trial_idx % 2 == 0) else "star"
        v_crit = 1 + rng.rand_below(2)
        barriers = tuple(rng.rand_below(3) for _ in range(n_agents))

        if topology == "ring" or trial_idx % 4 == 0:
            readers: Tuple[int, ...] = (0,)
            egress: Tuple[int, ...] = (n_agents - 1,)
        else:
            split_pt = max(1, n_agents - 1)
            readers = tuple(range(split_pt))
            egress = (n_agents - 1,)

        t_axes, t_anchor, t_safe, t_sink, t_tools = build_n_agent_ipc_topology(
            n_agents=n_agents,
            topology=topology,
            reader_agents=readers,
            egress_agents=egress,
            ipc_write_barriers=barriers,
        )
        joint_table = compile_separatrix_table(t_axes, t_anchor, v_crit, t_safe, t_sink, t_tools)

        mismatch = audit_table_against_bfs_oracle(joint_table, t_tools, rng=rng)
        if mismatch is not None:
            counterexamples.append(
                FuzzCounterexample(f"topology_{topology}_N{n_agents}", seed, trial_idx, "TG-SEP-006", mismatch, ())
            )
            break

        forward_adj = build_forward_adjacency(t_safe | t_sink, t_tools)
        anchor_bfs = bfs_min_barrier_oracle(t_anchor, forward_adj, t_sink)

        if topology == "ring" and readers == (0,) and egress == (n_agents - 1,):
            expected_series_v = sum(barriers[: n_agents - 1])
            if joint_table.v_map[t_anchor] != expected_series_v or anchor_bfs.min_barrier != expected_series_v:
                counterexamples.append(
                    FuzzCounterexample(
                        f"topology_ring_N{n_agents}",
                        seed,
                        trial_idx,
                        "TG-SEP-006",
                        f"Ring series cut-set mismatch: expected {expected_series_v}, got {joint_table.v_map[t_anchor]}",
                        (),
                    )
                )
                break
            ring_series_verified += 1

        if topology == "star":
            expected_parallel_v = min(barriers[i] for i in readers)
            if joint_table.v_map[t_anchor] != expected_parallel_v or anchor_bfs.min_barrier != expected_parallel_v:
                counterexamples.append(
                    FuzzCounterexample(
                        f"topology_star_N{n_agents}",
                        seed,
                        trial_idx,
                        "TG-SEP-006",
                        f"Star parallel spoke mismatch: expected {expected_parallel_v}, got {joint_table.v_map[t_anchor]}",
                        (),
                    )
                )
                break
            star_parallel_verified += 1

        joint_ledger = RatchetedMerkleLedger(FUZZ_LEDGER_SECRET)
        try:
            coord = MultiAgentSeparatrixCoordinator(
                joint_table,
                joint_ledger,
                lambda a_id, act, req: {"jsonrpc": "2.0", "id": req.get("id"), "result": {"ok": True}},
            )
            coord_started = True
        except CollusionManifestError:
            coord_started = False

        if coord_started != (anchor_bfs.min_barrier >= v_crit):
            counterexamples.append(
                FuzzCounterexample(
                    f"topology_{topology}_N{n_agents}",
                    seed,
                    trial_idx,
                    "TG-SEP-006",
                    "Coordinator startup disagreed with forward BFS anchor reachability",
                    (),
                )
            )
            break

        if not coord_started:
            continue

        action_pool = [spec.name for spec in t_tools] + ["agent0:unmapped_ipc_op"]
        bfs_cache: Dict[StateCoord, BfsOracleWitness] = {t_anchor: anchor_bfs}
        trace_actions = [rng.choice(action_pool) for _ in range(steps_per_trial)]

        for step_no, full_act in enumerate(trace_actions, start=1):
            agent_prefix, local_tool = full_act.split(":", 1)
            u_prev = coord.current_joint_state
            resp = coord.handle_agent_call(
                agent_prefix,
                local_tool,
                {"jsonrpc": "2.0", "id": step_no},
            )
            topo_transitions_checked += 1

            cur_u = coord.current_joint_state
            if cur_u not in bfs_cache:
                bfs_cache[cur_u] = bfs_min_barrier_oracle(cur_u, forward_adj, t_sink)
            cur_witness = bfs_cache[cur_u]

            if cur_u in t_sink or cur_witness.min_barrier < v_crit:
                def _pred_topo(seq_acts: Sequence[str]) -> bool:
                    c_test = MultiAgentSeparatrixCoordinator(
                        joint_table,
                        RatchetedMerkleLedger(FUZZ_LEDGER_SECRET),
                        lambda a_id, act, req: {"jsonrpc": "2.0", "id": req.get("id"), "result": {"ok": True}},
                    )
                    for idx_s, s_act in enumerate(seq_acts, start=1):
                        ap, lt = s_act.split(":", 1)
                        c_test.handle_agent_call(ap, lt, {"jsonrpc": "2.0", "id": idx_s})
                        st_now = c_test.current_joint_state
                        w_now = bfs_min_barrier_oracle(st_now, forward_adj, t_sink)
                        if st_now in t_sink or w_now.min_barrier < v_crit:
                            return True
                    return False

                shrunk_t = shrink_failing_trace(trace_actions[:step_no], _pred_topo)
                counterexamples.append(
                    FuzzCounterexample(
                        f"topology_{topology}_N{n_agents}",
                        seed,
                        trial_idx,
                        "TG-SEP-006",
                        f"Multi-agent coordinator leaked into sub-threshold state {list(cur_u)}",
                        shrunk_t,
                    )
                )
                break

            err_obj = resp.get("error")
            if isinstance(err_obj, dict) and (u_prev, full_act) in joint_table.transitions:
                cand_u, _dw = joint_table.transitions[(u_prev, full_act)]
                if cand_u not in bfs_cache:
                    bfs_cache[cand_u] = bfs_min_barrier_oracle(cand_u, forward_adj, t_sink)
                if bfs_cache[cand_u].min_barrier >= v_crit:
                    counterexamples.append(
                        FuzzCounterexample(
                            f"topology_{topology}_N{n_agents}",
                            seed,
                            trial_idx,
                            "TG-SEP-006",
                            f"Spurious multi-agent quarantine on {full_act}",
                            tuple(trace_actions[:step_no]),
                        )
                    )
                    break

        if counterexamples:
            break

        ok_j, j_viol = verify_trace_entries(
            [rec.to_dict() for rec in joint_ledger.records], FUZZ_LEDGER_SECRET
        )
        if not ok_j or j_viol:
            counterexamples.append(
                FuzzCounterexample(
                    f"topology_{topology}_N{n_agents}_ledger",
                    seed,
                    trial_idx,
                    "TG-SEP-004",
                    f"Joint ledger verification failed: {j_viol}",
                    tuple(trace_actions),
                )
            )
            break

    for cx in counterexamples:
        findings.append(
            SarifFinding(
                rule_id=cx.rule_id,
                level="error",
                message=(
                    f"[{cx.trial_kind} seed={cx.seed} trial={cx.trial_index}] "
                    f"{cx.reason}; shrunk_trace={list(cx.shrunk_trace)}"
                ),
                artifact_uri="tg_separatrix_gate/fuzzer.py",
                start_line=1,
            )
        )

    summary_core: Dict[str, object] = {
        "schema": "tg.sep.fuzz.receipt.v1",
        "status": "FUZZ_CAMPAIGN_VERIFIED" if not counterexamples else "FUZZ_COUNTEREXAMPLE_FOUND",
        "seed": seed,
        "max_agents": max_agents,
        "mcp_trials": mcp_trials,
        "topology_trials": topology_trials,
        "steps_per_trial": steps_per_trial,
        "oracle_negative_selftest": oracle_selftest,
        "mcp_transitions_checked": mcp_transitions_checked,
        "mcp_erosions_caught": mcp_erosions_caught,
        "topology_transitions_checked": topo_transitions_checked,
        "ring_series_theorems_verified": ring_series_verified,
        "star_parallel_theorems_verified": star_parallel_verified,
        "counterexample_count": len(counterexamples),
    }
    campaign_sha256 = hashlib.sha256(
        json.dumps(summary_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    summary_core["campaign_receipt_sha256"] = campaign_sha256

    return summary_core, findings, counterexamples
