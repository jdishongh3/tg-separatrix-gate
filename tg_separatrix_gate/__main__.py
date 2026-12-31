from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

from .collusion import compile_two_agent_collusion_assay
from .fuzzer import run_state_machine_fuzz_campaign
from .ledger import RatchetedMerkleLedger, verify_trace_ledger
from .manifest_otel import SeparatrixSpanProcessor, compile_incremental_mcp_manifest
from .proxy import SeparatrixMcpProxy
from .sarif import SarifFinding, build_sarif_report, has_blocking_errors
from .selftest import (
    DEFAULT_SELFTEST_SECRET,
    compile_reference_table,
    run_four_gate_selftest,
)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tg_separatrix_gate",
        description="Zero-dependency O(1) MCP tropical separatrix gate, state-machine fuzzer, and RFC-6962 ledger.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_self = sub.add_parser("selftest", help="Run Stage-0 AST lock and 7 adversarial assays.")
    p_self.add_argument("--trace-out", type=Path, default=None, help="Output JSONL trace path.")
    p_self.add_argument("--sarif-out", type=Path, default=None, help="Output SARIF 2.1.0 path.")
    p_self.add_argument("--otel-out", type=Path, default=None, help="Output OTel JSONL spans path.")

    p_fuzz = sub.add_parser(
        "fuzz",
        help="Run deterministic SplitMix64 state-machine fuzzer against exhaustive forward BFS oracle.",
    )
    p_fuzz.add_argument("--seed", type=int, default=20261231, help="64-bit integer PRNG seed.")
    p_fuzz.add_argument("--mcp-trials", type=int, default=32, help="Mutated mcpServers.json trials.")
    p_fuzz.add_argument("--topology-trials", type=int, default=24, help="N-agent ring/star IPC trials.")
    p_fuzz.add_argument("--steps-per-trial", type=int, default=30, help="Stateful calls per trial.")
    p_fuzz.add_argument("--max-agents", type=int, default=4, help="Maximum coupled agents (2..4).")
    p_fuzz.add_argument("--sarif-out", type=Path, default=None, help="Optional SARIF 2.1.0 output path.")

    p_ver = sub.add_parser("verify-trace", help="Offline audit of a ratcheted RFC-6962 JSONL trace.")
    p_ver.add_argument("trace_path", type=Path, help="Path to tg.sep.trace.v1 JSONL file.")
    p_ver.add_argument(
        "--secret-hex",
        type=str,
        default=DEFAULT_SELFTEST_SECRET.hex(),
        help="Root HMAC secret in hex.",
    )
    p_ver.add_argument("--sarif-out", type=Path, default=None, help="Optional SARIF output path.")

    p_mcp = sub.add_parser(
        "audit-mcp-config",
        help="Audit candidate mcpServers.json against a baseline config for TG-SEP-001 Braess erosion.",
    )
    p_mcp.add_argument("--baseline", type=Path, required=True, help="Baseline mcpServers.json path.")
    p_mcp.add_argument("--candidate", type=Path, required=True, help="Candidate mcpServers.json path.")
    p_mcp.add_argument("--trusted-digests", type=Path, default=None, help="JSON map of server_id -> sha256.")
    p_mcp.add_argument("--v-crit", type=int, default=1, help="Integer critical barrier threshold.")
    p_mcp.add_argument("--sarif-out", type=Path, default=None, help="Optional SARIF output path.")
    p_mcp.add_argument("--otel-out", type=Path, default=None, help="Optional OTel JSONL output path.")

    sub.add_parser("audit-collusion", help="Compile 729-state 2-agent IPC split-taint collusion report.")
    sub.add_parser("inspect-default", help="Compile and print default 81-state lattice summary.")

    p_proxy = sub.add_parser("proxy-stdio", help="Run inline JSON-RPC 2.0 separatrix gate over stdio.")
    p_proxy.add_argument("--trace-out", type=Path, required=True, help="Append-only JSONL trace path.")
    p_proxy.add_argument("--secret-hex", type=str, required=True, help="Root HMAC secret in hex.")
    p_proxy.add_argument("--otel-out", type=Path, default=None, help="Optional OTel JSONL spans path.")

    args = parser.parse_args(argv)

    if args.command == "selftest":
        receipt = run_four_gate_selftest(
            trace_out=args.trace_out,
            sarif_out=args.sarif_out,
            otel_out=args.otel_out,
        )
        sys.stdout.write(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        return 0

    if args.command == "fuzz":
        receipt, findings, counterexamples = run_state_machine_fuzz_campaign(
            seed=args.seed,
            mcp_trials=args.mcp_trials,
            topology_trials=args.topology_trials,
            steps_per_trial=args.steps_per_trial,
            max_agents=args.max_agents,
        )
        sarif_doc = build_sarif_report(findings)
        if args.sarif_out is not None:
            args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
            args.sarif_out.write_text(json.dumps(sarif_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        sys.stdout.write(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        return 1 if (counterexamples or has_blocking_errors(sarif_doc)) else 0

    if args.command == "verify-trace":
        secret = bytes.fromhex(args.secret_hex)
        ok, violations = verify_trace_ledger(args.trace_path, secret)
        findings = [
            SarifFinding(
                rule_id=str(v["rule_id"]),
                level="error",
                message=str(v["message"]),
                artifact_uri=str(args.trace_path),
                start_line=int(v["line"]),
            )
            for v in violations
        ]
        sarif_doc = build_sarif_report(findings)
        if args.sarif_out is not None:
            args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
            args.sarif_out.write_text(json.dumps(sarif_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        summary = {
            "verified": ok and not has_blocking_errors(sarif_doc),
            "violation_count": len(violations),
            "violations": violations,
        }
        sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        return 0 if ok else 1

    if args.command == "audit-mcp-config":
        base_doc = json.loads(args.baseline.read_text(encoding="utf-8"))
        cand_doc = json.loads(args.candidate.read_text(encoding="utf-8"))
        digests: Dict[str, str] = {}
        if args.trusted_digests is not None:
            digests = json.loads(args.trusted_digests.read_text(encoding="utf-8"))
        span_proc = SeparatrixSpanProcessor(jsonl_out_path=args.otel_out) if args.otel_out else None
        tbl, deltas, findings = compile_incremental_mcp_manifest(
            base_doc,
            cand_doc,
            trusted_server_digests=digests,
            v_crit=args.v_crit,
            artifact_uri=str(args.candidate),
            span_processor=span_proc,
        )
        sarif_doc = build_sarif_report(findings)
        if args.sarif_out is not None:
            args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
            args.sarif_out.write_text(json.dumps(sarif_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        out = {
            "table_sha256": tbl.table_sha256,
            "omega_volume": tbl.omega_volume,
            "blocking_erosion": has_blocking_errors(sarif_doc),
            "server_deltas": [
                {
                    "server_id": d.server_id,
                    "delta_omega": d.delta_omega,
                    "anchor_v_before": d.anchor_v_before,
                    "anchor_v_after": d.anchor_v_after,
                    "erosion_violation": d.erosion_violation,
                }
                for d in deltas
            ],
        }
        sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
        return 1 if has_blocking_errors(sarif_doc) else 0

    if args.command == "audit-collusion":
        fenced = compile_two_agent_collusion_assay(ipc_put_barrier=1, v_crit=1)
        unfenced = compile_two_agent_collusion_assay(ipc_put_barrier=0, v_crit=1)
        report = {
            "joint_state_count": 729,
            "safe_manifold_states": len(fenced.coupled_table.safe_manifold),
            "sink_manifold_states": len(fenced.coupled_table.sink_manifold),
            "isolated_agent1_anchor_v": fenced.single_agent1_min_reachable_v,
            "isolated_agent2_anchor_v": fenced.single_agent2_min_reachable_v,
            "fenced_ipc_anchor_v": fenced.coupled_anchor_v,
            "fenced_delta_omega_collusion": fenced.delta_omega_collusion,
            "unfenced_ipc_anchor_v": unfenced.coupled_anchor_v,
            "unfenced_compile_time_breach": unfenced.compile_time_collusion_breach,
            "joint_table_sha256": fenced.coupled_table.table_sha256,
        }
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
        return 0

    if args.command == "inspect-default":
        table = compile_reference_table(v_crit=1)
        info = {
            "axes": list(table.axes),
            "anchor_state": list(table.anchor_state),
            "anchor_v": table.v_map[table.anchor_state],
            "v_crit": table.v_crit,
            "safe_states": len(table.safe_manifold),
            "sink_states": len(table.sink_manifold),
            "omega_volume": table.omega_volume,
            "table_sha256": table.table_sha256,
        }
        sys.stdout.write(json.dumps(info, indent=2, sort_keys=True) + "\n")
        return 0

    if args.command == "proxy-stdio":
        table = compile_reference_table(v_crit=1)
        span_proc = SeparatrixSpanProcessor(jsonl_out_path=args.otel_out) if args.otel_out else None
        ledger = RatchetedMerkleLedger(bytes.fromhex(args.secret_hex), ledger_path=args.trace_out)
        proxy = SeparatrixMcpProxy(
            table,
            ledger,
            lambda req: {"jsonrpc": "2.0", "id": req.get("id"), "result": {"forwarded": True}},
            span_processor=span_proc,
        )
        proxy.serve_streams(sys.stdin, sys.stdout)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
