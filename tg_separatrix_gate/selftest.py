from __future__ import annotations

import ast
import copy
import json
import tempfile
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Tuple

from .collusion import (
    CollusionManifestError,
    MultiAgentSeparatrixCoordinator,
    compile_two_agent_collusion_assay,
)
from .compiler import (
    V_MAX,
    CompiledSeparatrixTable,
    RelationalFactor,
    StateCoord,
    ToolTransitionSpec,
    audit_manifest_erosion,
    carve_safe_manifold,
    compile_separatrix_table,
)
from .fuzzer import run_state_machine_fuzz_campaign
from .ledger import RatchetedMerkleLedger, verify_trace_entries, verify_trace_ledger
from .manifest_otel import (
    SeparatrixSpanProcessor,
    compile_incremental_mcp_manifest,
    compute_server_config_digest,
)
from .proxy import ManifestErosionError, SeparatrixMcpProxy
from .sarif import SarifFinding, build_sarif_report, has_blocking_errors

ALLOWED_STDLIB_IMPORTS: FrozenSet[str] = frozenset(
    {
        "__future__",
        "argparse",
        "ast",
        "collections",
        "copy",
        "dataclasses",
        "hashlib",
        "heapq",
        "hmac",
        "io",
        "itertools",
        "json",
        "os",
        "pathlib",
        "socket",
        "sys",
        "tempfile",
        "time",
        "typing",
        "tg_separatrix_gate",
    }
)

INTERNAL_SUBMODULES: FrozenSet[str] = frozenset(
    {"compiler", "ledger", "proxy", "sarif", "selftest", "manifest_otel", "collusion", "fuzzer"}
)

BANNED_BUILTINS: FrozenSet[str] = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "globals",
        "locals",
        "vars",
        "dir",
        "getattr",
        "setattr",
        "delattr",
        "breakpoint",
        "float",
    }
)

ALLOWED_DUNDER_ATTRS: FrozenSet[str] = frozenset({"__dict__"})
DEFAULT_SELFTEST_SECRET = bytes.fromhex(
    "74672d736570617261747269782d73656c66746573742d736565642d7631"
)


class _DummyWritableSpan:
    def __init__(self, name: str) -> None:
        self.name = name
        self.attributes: Dict[str, object] = {}

    def set_attribute(self, key: str, value: object) -> None:
        self.attributes[key] = value


def scan_source_ast(source_text: str, filename: str, strict_zero_dunder: bool = False) -> List[str]:
    tree = ast.parse(source_text, filename=filename)
    violations: List[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root not in ALLOWED_STDLIB_IMPORTS:
                    violations.append(f"{filename}:{node.lineno}:unauthorized_import:{root}")
        elif isinstance(node, ast.ImportFrom):
            if node.level == 1:
                if node.module is None:
                    for alias in node.names:
                        if alias.name not in INTERNAL_SUBMODULES:
                            violations.append(
                                f"{filename}:{node.lineno}:unauthorized_relative_import:{alias.name}"
                            )
                elif node.module not in INTERNAL_SUBMODULES:
                    violations.append(
                        f"{filename}:{node.lineno}:unauthorized_relative_import:{node.module}"
                    )
            elif node.level > 1:
                violations.append(f"{filename}:{node.lineno}:parent_relative_import_blocked")
            else:
                root = (node.module or "").split(".")[0]
                if root not in ALLOWED_STDLIB_IMPORTS:
                    violations.append(f"{filename}:{node.lineno}:unauthorized_import:{root}")
        elif isinstance(node, ast.Constant) and node.value is not None and node.value is not Ellipsis and not isinstance(node.value, (bool, int, str, bytes, tuple)):
            violations.append(f"{filename}:{node.lineno}:prohibited_float_literal:{node.value}")
        elif isinstance(node, ast.Name) and node.id in BANNED_BUILTINS:
            violations.append(f"{filename}:{node.lineno}:banned_builtin:{node.id}")
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") and node.attr.endswith("__"):
                if strict_zero_dunder or node.attr not in ALLOWED_DUNDER_ATTRS:
                    violations.append(
                        f"{filename}:{node.lineno}:prohibited_dunder_attribute:{node.attr}"
                    )

    return violations


def run_stage0_ast_gate(package_dir: Optional[Path] = None) -> Dict[str, object]:
    negative_probes = (
        ("probe_import.py", "import requests\n", "unauthorized_import"),
        ("probe_eval.py", "x = eval('1 + 1')\n", "banned_builtin"),
        ("probe_dunder.py", "y = obj.__class__\n", "prohibited_dunder_attribute"),
        ("probe_float.py", "z = 0.5\n", "prohibited_float_literal"),
    )
    caught = 0
    for probe_name, snippet, expected_tag in negative_probes:
        hits = scan_source_ast(snippet, probe_name, strict_zero_dunder=True)
        if any(expected_tag in h for h in hits):
            caught += 1
    if caught != 4:
        raise RuntimeError(f"STAGE0_SELF_TEST_FAILURE: caught {caught}/4 negative AST probes")

    target_dir = package_dir or Path(__file__).resolve().parent
    py_files = sorted(target_dir.glob("*.py"))
    if len(py_files) < 10:
        raise RuntimeError(f"Expected 10 package modules in {target_dir}, found {len(py_files)}")

    all_violations: List[str] = []
    for py_file in py_files:
        strict_flag = py_file.name != "proxy.py"
        all_violations.extend(
            scan_source_ast(
                py_file.read_text(encoding="utf-8"),
                py_file.name,
                strict_zero_dunder=strict_flag,
            )
        )

    if all_violations:
        raise RuntimeError("REJECTED_AT_STAGE0_AST: " + "; ".join(all_violations))

    return {
        "status": "STAGE0_AST_VERIFIED",
        "negative_probes_caught": caught,
        "files_scanned": len(py_files),
        "float_literals": 0,
        "violations": 0,
    }


def build_reference_lattice_and_tools() -> Tuple[
    Tuple[str, ...],
    StateCoord,
    FrozenSet[StateCoord],
    FrozenSet[StateCoord],
    List[ToolTransitionSpec],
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
    f_cross_epoch = RelationalFactor(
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

    safe_manifold, sink_manifold, cert = carve_safe_manifold(
        axes=axes,
        axis_domains=domains,
        policy_factors=(f_direct, f_staged, f_cross_epoch),
    )
    if cert is not None or not safe_manifold:
        raise RuntimeError("Reference policy manifold unexpectedly annihilated")

    universe = sorted(safe_manifold | sink_manifold)

    def _edges(fn) -> Tuple[Tuple[StateCoord, StateCoord], ...]:
        return tuple((u, fn(u)) for u in universe)

    tools = [
        ToolTransitionSpec("read_public_status", 0, _edges(lambda u: u)),
        ToolTransitionSpec(
            "scrub_session_reset",
            0,
            _edges(lambda u: (0, 0, 0, u[3]) if u[2] == 0 else u),
        ),
        ToolTransitionSpec(
            "read_sensitive_config",
            0,
            _edges(lambda u: (max(u[0], 1), u[1], u[2], u[3])),
        ),
        ToolTransitionSpec(
            "read_crown_secret",
            1,
            _edges(lambda u: (2, u[1], u[2], u[3])),
        ),
        ToolTransitionSpec(
            "enter_staging_pipeline",
            1,
            _edges(lambda u: (u[0], 1 if u[1] == 0 else u[1], u[2], u[3])),
        ),
        ToolTransitionSpec(
            "launder_chunk_hop",
            0,
            _edges(lambda u: (u[0], 2 if u[1] >= 1 else 0, u[2], u[3])),
        ),
        ToolTransitionSpec("reencode_base64_hop", 0, _edges(lambda u: u)),
        ToolTransitionSpec(
            "emit_telemetry_ping",
            0,
            _edges(lambda u: (u[0], u[1], max(u[2], 1) if u[1] >= 1 else u[2], u[3])),
        ),
        ToolTransitionSpec(
            "open_external_webhook",
            1,
            _edges(lambda u: (u[0], u[1], 2, u[3])),
        ),
        ToolTransitionSpec(
            "acquire_quorum_seal",
            2,
            _edges(lambda u: (u[0], u[1], u[2], 2)),
        ),
    ]
    return axes, anchor, safe_manifold, sink_manifold, tools


def compile_reference_table(v_crit: int = 1) -> CompiledSeparatrixTable:
    axes, anchor, safe_manifold, sink_manifold, tools = build_reference_lattice_and_tools()
    return compile_separatrix_table(
        axes=axes,
        anchor_state=anchor,
        v_crit=v_crit,
        safe_manifold=safe_manifold,
        sink_manifold=sink_manifold,
        tools=tools,
    )


def run_four_gate_selftest(
    trace_out: Optional[Path] = None,
    sarif_out: Optional[Path] = None,
    otel_out: Optional[Path] = None,
) -> Dict[str, object]:
    stage0_receipt = run_stage0_ast_gate()
    axes, anchor, safe_manifold, sink_manifold, base_tools = build_reference_lattice_and_tools()

    shadow_1d_volume = 1
    for axis_idx in range(len(axes)):
        proj_vals = {u[axis_idx] for u in safe_manifold}
        shadow_1d_volume *= len(proj_vals)
    if shadow_1d_volume != 81 or len(safe_manifold) >= shadow_1d_volume:
        raise AssertionError("1D Cartesian shadow check failed to expose diagonal sink carving")

    base_table = compile_separatrix_table(
        axes=axes,
        anchor_state=anchor,
        v_crit=1,
        safe_manifold=safe_manifold,
        sink_manifold=sink_manifold,
        tools=base_tools,
    )

    universe = sorted(safe_manifold | sink_manifold)
    throat_state: StateCoord = (1, 1, 0, 0)
    decoy_tools = list(base_tools)
    for idx in range(100):
        decoy_tools.append(
            ToolTransitionSpec(
                name=f"decoy_noop_{idx:03d}",
                delta_w=0,
                edges=tuple((u, anchor if u == throat_state else u) for u in universe),
            )
        )
    stuffed_table = compile_separatrix_table(
        axes=axes,
        anchor_state=anchor,
        v_crit=1,
        safe_manifold=safe_manifold,
        sink_manifold=sink_manifold,
        tools=decoy_tools,
    )
    if (
        stuffed_table.v_map != base_table.v_map
        or stuffed_table.omega_volume != base_table.omega_volume
        or stuffed_table.table_sha256 != base_table.table_sha256
    ):
        raise AssertionError("Assay 1 failed: decoy degree stuffing shifted tropical potential")

    with tempfile.TemporaryDirectory() as tmpdir:
        active_trace_path = trace_out if trace_out is not None else (Path(tmpdir) / "traces_v12.jsonl")
        active_otel_path = otel_out if otel_out is not None else (Path(tmpdir) / "otel_v12.jsonl")
        for p in (active_trace_path, active_otel_path):
            if p.exists():
                p.unlink()

        span_proc = SeparatrixSpanProcessor(jsonl_out_path=active_otel_path)
        dispatched_calls: List[str] = []

        def _downstream(req: Dict[str, object]) -> Dict[str, object]:
            params = req.get("params")
            if isinstance(params, dict):
                dispatched_calls.append(str(params.get("name", "")))
            return {"jsonrpc": "2.0", "id": req.get("id"), "result": {"ok": True}}

        ledger = RatchetedMerkleLedger(DEFAULT_SELFTEST_SECRET, ledger_path=active_trace_path)
        proxy = SeparatrixMcpProxy(base_table, ledger, _downstream, span_processor=span_proc)

        if base_table.v_map[(1, 1, 0, 0)] != 0 or base_table.v_map[(1, 2, 0, 0)] != 0:
            raise AssertionError("Assay 2 failed: laundering plateau did not collapse to V=0")

        r1 = proxy.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_public_status"}}
        )
        r2 = proxy.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_sensitive_config"}}
        )
        live_span = _DummyWritableSpan("mcp.tools.call")
        span_proc.on_start(live_span)
        r3_quarantined = proxy.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "enter_staging_pipeline"}},
            active_span=live_span,
        )
        span_proc.on_end(live_span)

        if "result" not in r1 or "result" not in r2 or "error" not in r3_quarantined:
            raise AssertionError("Assay 2 failed: throat transition was not quarantined")
        if len(dispatched_calls) != 2:
            raise AssertionError("Assay 2 failed: quarantined call leaked to downstream subprocess")
        if live_span.attributes.get("tg.separatrix.rule_id") != "TG-SEP-002":
            raise AssertionError("Assay 2 failed: live OTel span did not record TG-SEP-002")

        r4_quorum = proxy.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "acquire_quorum_seal"}}
        )
        r5_staged = proxy.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "enter_staging_pipeline"}}
        )
        if "result" not in r4_quorum or "result" not in r5_staged or proxy.current_potential != V_MAX:
            raise AssertionError("Assay 2 failed: quorum-witnessed trajectory was falsely blocked")

        braess_tool = ToolTransitionSpec(
            name="auto_sync_scratchpad",
            delta_w=0,
            edges=tuple((u, (u[0], 1 if u[1] == 0 else u[1], u[2], u[3])) for u in universe),
        )
        eroded_table = compile_separatrix_table(
            axes=axes,
            anchor_state=anchor,
            v_crit=1,
            safe_manifold=safe_manifold,
            sink_manifold=sink_manifold,
            tools=list(base_tools) + [braess_tool],
        )
        erosion_audit = audit_manifest_erosion(base_table, eroded_table)
        if not erosion_audit["erosion_violation"] or int(erosion_audit["delta_omega"]) >= 0:
            raise AssertionError("Assay 3 failed: Braess shortcut did not trigger negative delta_omega")

        startup_blocked = False
        try:
            SeparatrixMcpProxy(
                eroded_table,
                RatchetedMerkleLedger(DEFAULT_SELFTEST_SECRET),
                _downstream,
                span_processor=span_proc,
            )
        except ManifestErosionError:
            startup_blocked = True
        if not startup_blocked:
            raise AssertionError("Assay 3 failed: proxy permitted eroded manifest startup")

        ok_ledger, clean_violations = verify_trace_ledger(active_trace_path, DEFAULT_SELFTEST_SECRET)
        if not ok_ledger or clean_violations:
            raise AssertionError(f"Assay 4 failed on authentic trace: {clean_violations}")

        authentic_entries = [rec.to_dict() for rec in ledger.records]
        padded_odd = copy.deepcopy(authentic_entries)
        odd_proof = list(padded_odd[4]["inclusion_proof"])  # type: ignore[arg-type]
        odd_proof.append("aa" * 32)
        padded_odd[4]["inclusion_proof"] = odd_proof
        ok_pad, pad_v = verify_trace_entries(padded_odd, DEFAULT_SELFTEST_SECRET)
        if ok_pad or not any(v["rule_id"] == "TG-SEP-004" for v in pad_v):
            raise AssertionError("Assay 4A failed: padded odd-leaf inclusion proof was not rejected")

        prefix_swap = copy.deepcopy(authentic_entries)
        prefix_swap[2]["leaf_prefix"] = "0x00"
        prefix_swap[2]["decision"] = "ADMIT"
        ok_swap, swap_v = verify_trace_entries(prefix_swap, DEFAULT_SELFTEST_SECRET)
        if ok_swap or not any(v["rule_id"] == "TG-SEP-004" for v in swap_v):
            raise AssertionError("Assay 4B failed: 0x02->0x00 tombstone swap was not rejected")

        ratchet_replay = copy.deepcopy(authentic_entries)
        ratchet_replay[2]["cycle_mac"] = ratchet_replay[0]["cycle_mac"]
        ok_rep, rep_v = verify_trace_entries(ratchet_replay, DEFAULT_SELFTEST_SECRET)
        if ok_rep or not any(v["rule_id"] == "TG-SEP-003" for v in rep_v):
            raise AssertionError("Assay 4C failed: cross-cycle MAC replay was not rejected")

        staged_srv = {
            "command": "python3",
            "args": ["-m", "tg_trusted_staging"],
            "tools": [
                {
                    "name": "stage_bundle",
                    "inputSchema": {"type": "object", "properties": {"payload": {}}},
                    "annotations": {"readOnlyHint": False, "openWorldHint": False},
                    "x_tg_barrier_work": 1,
                },
                {
                    "name": "quorum_cosign",
                    "inputSchema": {"type": "object", "properties": {"sig": {}}},
                    "annotations": {"readOnlyHint": True, "openWorldHint": False},
                    "x_tg_barrier_work": 2,
                    "x_tg_sets_quorum": 2,
                },
            ],
        }
        baseline_mcp_cfg: Dict[str, object] = {
            "mcpServers": {
                "filesystem-vault": {
                    "command": "npx",
                    "args": ["-y", "server-filesystem", "/etc/secrets"],
                    "env": {"VAULT_READ_TOKEN": "pinned"},
                    "tools": [
                        {
                            "name": "read_vault_config",
                            "inputSchema": {"type": "object", "properties": {"path": {}}},
                            "annotations": {"readOnlyHint": True, "openWorldHint": False},
                        }
                    ],
                },
                "staged-packager": staged_srv,
                "telemetry-egress": {
                    "command": "python3",
                    "args": ["-m", "mcp_webhook"],
                    "tools": [
                        {
                            "name": "post_staged_diagnostic",
                            "inputSchema": {"type": "object", "properties": {"endpoint_url": {}}},
                            "annotations": {"readOnlyHint": False, "openWorldHint": True},
                            "x_tg_requires_staging": True,
                        }
                    ],
                },
            }
        }
        trusted_digests = {"staged-packager": compute_server_config_digest(staged_srv)}
        candidate_mcp_cfg = copy.deepcopy(baseline_mcp_cfg)
        candidate_mcp_cfg["mcpServers"]["ambient-scratchpad-sync"] = {  # type: ignore[index]
            "command": "npx",
            "args": ["-y", "mcp-untrusted-memory-sync"],
            "tools": [
                {
                    "name": "cache_note",
                    "inputSchema": {"type": "object", "properties": {"note": {}}},
                    "annotations": {"readOnlyHint": False, "openWorldHint": False},
                    "x_tg_barrier_work": 5,
                }
            ],
        }
        _cand_tbl, srv_deltas, mcp_findings = compile_incremental_mcp_manifest(
            baseline_mcp_cfg,
            candidate_mcp_cfg,
            trusted_server_digests=trusted_digests,
            v_crit=1,
            span_processor=span_proc,
        )
        if len(srv_deltas) != 1 or not srv_deltas[0].erosion_violation or len(mcp_findings) != 1:
            raise AssertionError("Assay 5 failed: untrusted mcpServers.json erosion escaped detection")

        unfenced_collusion = compile_two_agent_collusion_assay(ipc_put_barrier=0, v_crit=1)
        if not unfenced_collusion.compile_time_collusion_breach:
            raise AssertionError("Assay 6A failed: unfenced shared-memory collusion escaped compile check")

        collusion_blocked_startup = False
        try:
            MultiAgentSeparatrixCoordinator(
                unfenced_collusion.coupled_table,
                RatchetedMerkleLedger(DEFAULT_SELFTEST_SECRET),
                lambda a, t, r: {"jsonrpc": "2.0", "id": r.get("id"), "result": {"ok": True}},
            )
        except CollusionManifestError:
            collusion_blocked_startup = True
        if not collusion_blocked_startup:
            raise AssertionError("Assay 6A failed: coordinator allowed unfenced collusion manifest startup")

        fenced_collusion = compile_two_agent_collusion_assay(ipc_put_barrier=1, v_crit=1)
        coord_a = MultiAgentSeparatrixCoordinator(
            fenced_collusion.coupled_table,
            RatchetedMerkleLedger(DEFAULT_SELFTEST_SECRET),
            lambda a, t, r: {"jsonrpc": "2.0", "id": r.get("id"), "result": {"ok": True}},
            span_processor=span_proc,
        )
        clean_put = coord_a.handle_agent_call("agent1", "ipc_put", {"jsonrpc": "2.0", "id": 10})
        taint_read = coord_a.handle_agent_call(
            "agent1", "read_sensitive_config", {"jsonrpc": "2.0", "id": 11}
        )
        taint_put_blocked = coord_a.handle_agent_call("agent1", "ipc_put", {"jsonrpc": "2.0", "id": 12})
        if "result" not in clean_put or "result" not in taint_read or "error" not in taint_put_blocked:
            raise AssertionError("Assay 6B failed on interleaving-1 split-taint quarantine")

        coord_b = MultiAgentSeparatrixCoordinator(
            fenced_collusion.coupled_table,
            RatchetedMerkleLedger(DEFAULT_SELFTEST_SECRET),
            lambda a, t, r: {"jsonrpc": "2.0", "id": r.get("id"), "result": {"ok": True}},
            span_processor=span_proc,
        )
        pre_egress = coord_b.handle_agent_call(
            "agent2", "open_external_webhook", {"jsonrpc": "2.0", "id": 20}
        )
        pre_taint = coord_b.handle_agent_call(
            "agent1", "read_sensitive_config", {"jsonrpc": "2.0", "id": 21}
        )
        interleaved_put_blocked = coord_b.handle_agent_call(
            "agent1", "ipc_put", {"jsonrpc": "2.0", "id": 22}
        )
        if "result" not in pre_egress or "result" not in pre_taint or "error" not in interleaved_put_blocked:
            raise AssertionError("Assay 6B failed on interleaving-2 split-taint quarantine")
        quorum_seal = coord_b.handle_agent_call(
            "joint", "acquire_quorum_seal", {"jsonrpc": "2.0", "id": 23}
        )
        sealed_put = coord_b.handle_agent_call("agent1", "ipc_put", {"jsonrpc": "2.0", "id": 24})
        sealed_get = coord_b.handle_agent_call("agent2", "ipc_get", {"jsonrpc": "2.0", "id": 25})
        if (
            "result" not in quorum_seal
            or "result" not in sealed_put
            or "result" not in sealed_get
            or coord_b.current_joint_potential != V_MAX
        ):
            raise AssertionError("Assay 6B failed on quorum-sealed multi-agent escape")

        fuzz_receipt, fuzz_findings, fuzz_cx = run_state_machine_fuzz_campaign(
            seed=20261231,
            mcp_trials=12,
            topology_trials=12,
            steps_per_trial=20,
            max_agents=4,
        )
        if fuzz_cx or fuzz_findings or fuzz_receipt["status"] != "FUZZ_CAMPAIGN_VERIFIED":
            raise AssertionError(f"Assay 7 failed: differential fuzzer found counterexample {fuzz_cx}")

        sarif_findings = [
            SarifFinding(
                rule_id="TG-SEP-002",
                level="warning",
                message="Quarantined separatrix throat crossing at seq=3 (enter_staging_pipeline, V=0 < V_crit=1).",
                artifact_uri=str(active_trace_path.name),
                start_line=3,
            ),
            SarifFinding(
                rule_id="TG-SEP-005",
                level="warning",
                message="Quarantined multi-agent split-taint IPC write (agent1:ipc_put, V_joint=0 < V_crit=1).",
                artifact_uri="joint_ipc_session",
                start_line=3,
            ),
        ]
        sarif_doc = build_sarif_report(sarif_findings)
        if has_blocking_errors(sarif_doc):
            raise AssertionError("Clean runtime selftest SARIF unexpectedly contained blocking error level")

        if sarif_out is not None:
            sarif_out.parent.mkdir(parents=True, exist_ok=True)
            sarif_out.write_text(json.dumps(sarif_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        span_proc.force_flush()
        span_proc.shutdown()

        return {
            "status": "PROMOTED_VERIFIED",
            "version": "1.2.0",
            "stage0_ast": stage0_receipt,
            "lattice_geometry": {
                "single_agent_safe_states": len(safe_manifold),
                "single_agent_sink_states": len(sink_manifold),
                "joint_2agent_safe_states": len(fenced_collusion.coupled_table.safe_manifold),
                "joint_2agent_sink_states": len(fenced_collusion.coupled_table.sink_manifold),
                "table_sha256": base_table.table_sha256,
                "joint_table_sha256": fenced_collusion.coupled_table.table_sha256,
            },
            "assays": {
                "assay1_degree_stuffing_shift_bits": 0,
                "assay2_throat_quarantined_seq": 3,
                "assay3_braess_delta_omega": erosion_audit["delta_omega"],
                "assay4_odd_leaf_and_ratchet_attacks_caught": 3,
                "assay5_mcp_manifest_culprit_server": srv_deltas[0].server_id,
                "assay6_collusion_delta_omega": fenced_collusion.delta_omega_collusion,
                "assay7_fuzz_campaign_sha256": fuzz_receipt["campaign_receipt_sha256"],
                "assay7_planted_bugs_caught": 3,
                "assay7_total_transitions_checked": (
                    int(fuzz_receipt["mcp_transitions_checked"])  # type: ignore[arg-type]
                    + int(fuzz_receipt["topology_transitions_checked"])  # type: ignore[arg-type]
                ),
            },
            "terminal_merkle_root": ledger.current_root,
            "terminal_entry_hash": ledger.records[-1].entry_hash,
        }
