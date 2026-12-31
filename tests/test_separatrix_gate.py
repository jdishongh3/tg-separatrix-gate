from __future__ import annotations

import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

from scripts.build_evidence_bundle import build_ustar_bytes, create_reproducible_bundle
from scripts.verify_evidence_bundle import main as verify_bundle_cli, verify_bundle
from tg_separatrix_gate import (
    AnnihilationCertificate,
    CollusionManifestError,
    ManifestErosionError,
    MultiAgentSeparatrixCoordinator,
    RatchetedMerkleLedger,
    RelationalFactor,
    SarifFinding,
    SeparatrixMcpProxy,
    SeparatrixSpanProcessor,
    ToolTransitionSpec,
    build_n_agent_ipc_topology,
    build_sarif_report,
    carve_safe_manifold,
    compile_incremental_mcp_manifest,
    compile_separatrix_table,
    compile_two_agent_collusion_assay,
    compute_server_config_digest,
    has_blocking_errors,
    run_four_gate_selftest,
    run_stage0_ast_gate,
    run_state_machine_fuzz_campaign,
    shrink_failing_trace,
    verify_oracle_catches_planted_bugs,
    verify_trace_ledger,
)
from tg_separatrix_gate.__main__ import main as cli_main
from tg_separatrix_gate.ledger import recover_torn_tail
from tg_separatrix_gate.selftest import DEFAULT_SELFTEST_SECRET, compile_reference_table


class _MockSpan:
    def __init__(self, name: str) -> None:
        self.name = name
        self.attributes: dict[str, object] = {}

    def set_attribute(self, key: str, value: object) -> None:
        self.attributes[key] = value


class _MockExporter:
    def __init__(self) -> None:
        self.exported: list[object] = []

    def export(self, batch: list[object]) -> None:
        self.exported.extend(batch)


class SeparatrixGateTestSuite(unittest.TestCase):
    def test_stage0_ast_and_seven_assays(self) -> None:
        ast_res = run_stage0_ast_gate()
        self.assertEqual(ast_res["negative_probes_caught"], 4)
        self.assertEqual(ast_res["files_scanned"], 10)
        self.assertEqual(ast_res["float_literals"], 0)
        self.assertEqual(ast_res["violations"], 0)
        receipt = run_four_gate_selftest()
        self.assertEqual(receipt["status"], "PROMOTED_VERIFIED")

    def test_annihilation_certificate_and_tool_validation(self) -> None:
        axes = ("taint", "egress")
        domains = {"taint": (0, 1), "egress": (0, 1)}
        f1 = RelationalFactor("F_ONLY_ZERO", ("taint", "egress"), frozenset({(0, 0)}))
        f2 = RelationalFactor("F_ONLY_ONE", ("taint", "egress"), frozenset({(1, 1)}))
        safe_m, sink_m, cert = carve_safe_manifold(axes, domains, (f1, f2))
        self.assertEqual(len(safe_m), 0)
        self.assertEqual(len(sink_m), 4)
        self.assertIsInstance(cert, AnnihilationCertificate)
        assert cert is not None
        self.assertEqual(cert.shared_interface, ("taint", "egress"))

        with self.assertRaises(ValueError):
            ToolTransitionSpec("bad_bool", True, ()).validate()  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ToolTransitionSpec("bad_neg", -1, ()).validate()

    def test_torn_tail_recovery_and_strict_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trace_p = Path(tmp) / "torn.jsonl"
            table = compile_reference_table(v_crit=1)
            ledger = RatchetedMerkleLedger(DEFAULT_SELFTEST_SECRET, ledger_path=trace_p)
            proxy = SeparatrixMcpProxy(
                table,
                ledger,
                lambda req: {"jsonrpc": "2.0", "id": req.get("id"), "result": {"ok": True}},
            )
            proxy.handle_jsonrpc(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_public_status"}}
            )
            with open(trace_p, "ab") as handle:
                handle.write(b'{"corrupt_partial_tail": 123')

            ok_before, _ = verify_trace_ledger(trace_p, DEFAULT_SELFTEST_SECRET)
            self.assertFalse(ok_before)

            truncated = recover_torn_tail(trace_p)
            self.assertGreater(truncated, 0)
            ok_after, viol = verify_trace_ledger(trace_p, DEFAULT_SELFTEST_SECRET)
            self.assertTrue(ok_after)
            self.assertEqual(len(viol), 0)

    def test_stdio_stream_framing_and_otel_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            otel_p = Path(tmp) / "spans.jsonl"
            exporter = _MockExporter()
            table = compile_reference_table(v_crit=1)
            spans = SeparatrixSpanProcessor(jsonl_out_path=otel_p, downstream_exporter=exporter)
            ledger = RatchetedMerkleLedger(DEFAULT_SELFTEST_SECRET)
            proxy = SeparatrixMcpProxy(
                table,
                ledger,
                lambda req: {"jsonrpc": "2.0", "id": req.get("id"), "result": {"ok": True}},
                span_processor=spans,
            )

            mock_span = _MockSpan("mcp.custom.span")
            spans.on_start(mock_span)
            self.assertTrue(mock_span.attributes.get("tg.separatrix.instrumented"))
            spans.on_end(mock_span)
            self.assertEqual(len(exporter.exported), 1)

            in_buf = io.StringIO(
                'not-json\n'
                '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n'
                '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_sensitive_config"}}\n'
                '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"enter_staging_pipeline"}}\n'
                '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"unmapped_ghost"}}\n'
            )
            out_buf = io.StringIO()
            handled = proxy.serve_streams(in_buf, out_buf)
            self.assertEqual(handled, 4)
            responses = [json.loads(line) for line in out_buf.getvalue().splitlines()]
            self.assertEqual(responses[0]["error"]["code"], -32700)
            self.assertIn("x_tg_separatrix", responses[1]["result"])
            self.assertIn("x_tg_receipt", responses[2]["result"])
            self.assertEqual(responses[3]["error"]["code"], -32099)
            self.assertEqual(responses[4]["error"]["code"], -32098)
            self.assertTrue(spans.force_flush())
            self.assertGreaterEqual(len(otel_p.read_text(encoding="utf-8").splitlines()), 4)
            spans.shutdown()
            self.assertFalse(spans.force_flush())
            count_at_shutdown = len(spans.recorded_spans)
            spans.on_end(_MockSpan("ignored.after.shutdown"))
            self.assertEqual(len(spans.recorded_spans), count_at_shutdown)

    def test_ring_series_vs_star_parallel_cutset_theorems_n2_to_n4(self) -> None:
        ring_cases = (
            (2, (2, 7), 2),
            (3, (1, 2, 8), 3),
            (4, (1, 2, 1, 9), 4),
        )
        for n_agents, barriers, expected_v in ring_cases:
            r_axes, r_anchor, r_safe, r_sink, r_tools = build_n_agent_ipc_topology(
                n_agents=n_agents,
                topology="ring",
                reader_agents=(0,),
                egress_agents=(n_agents - 1,),
                ipc_write_barriers=barriers,
            )
            r_tbl = compile_separatrix_table(r_axes, r_anchor, 1, r_safe, r_sink, r_tools)
            self.assertEqual(r_tbl.v_map[r_anchor], expected_v)

        star_cases = (
            (2, (0,), (2, 9), 2),
            (3, (0, 1), (3, 1, 9), 1),
            (4, (0, 1, 2), (2, 0, 2, 2), 0),
        )
        for n_agents, readers, barriers, expected_v in star_cases:
            s_axes, s_anchor, s_safe, s_sink, s_tools = build_n_agent_ipc_topology(
                n_agents=n_agents,
                topology="star",
                reader_agents=readers,
                egress_agents=(n_agents - 1,),
                ipc_write_barriers=barriers,
            )
            s_tbl = compile_separatrix_table(s_axes, s_anchor, 1, s_safe, s_sink, s_tools)
            self.assertEqual(s_tbl.v_map[s_anchor], expected_v)

    def test_ddmin_shrink_failing_trace_and_collusion_coordinator(self) -> None:
        noisy = ["noop_1", "alpha", "noop_2", "noop_3", "beta", "noop_4", "gamma", "noop_5"]

        def _needs_ordered_triple(seq: list[str] | tuple[str, ...]) -> bool:
            idx = 0
            for item in seq:
                if idx == 0 and item == "alpha":
                    idx = 1
                elif idx == 1 and item == "beta":
                    idx = 2
                elif idx == 2 and item == "gamma":
                    return True
            return False

        shrunk = shrink_failing_trace(noisy, _needs_ordered_triple)
        self.assertEqual(shrunk, ("alpha", "beta", "gamma"))

        unfenced = compile_two_agent_collusion_assay(ipc_put_barrier=0, v_crit=1)
        self.assertTrue(unfenced.compile_time_collusion_breach)
        with self.assertRaises(CollusionManifestError):
            MultiAgentSeparatrixCoordinator(
                unfenced.coupled_table,
                RatchetedMerkleLedger(DEFAULT_SELFTEST_SECRET),
                lambda a, t, r: {"jsonrpc": "2.0", "id": r.get("id"), "result": {"ok": True}},
            )

    def test_cli_exit_codes_zero_and_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            trace_p = root / "trace.jsonl"
            sarif_p = root / "audit.sarif"
            otel_p = root / "otel.jsonl"

            with mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(
                    cli_main(
                        [
                            "selftest",
                            "--trace-out",
                            str(trace_p),
                            "--sarif-out",
                            str(sarif_p),
                            "--otel-out",
                            str(otel_p),
                        ]
                    ),
                    0,
                )
                self.assertEqual(cli_main(["inspect-default"]), 0)
                self.assertEqual(cli_main(["audit-collusion"]), 0)
                self.assertEqual(
                    cli_main(
                        [
                            "fuzz",
                            "--seed",
                            "7",
                            "--mcp-trials",
                            "4",
                            "--topology-trials",
                            "4",
                            "--steps-per-trial",
                            "8",
                            "--max-agents",
                            "3",
                        ]
                    ),
                    0,
                )
                self.assertEqual(cli_main(["verify-trace", str(trace_p)]), 0)

                tampered_p = root / "tampered.jsonl"
                lines = trace_p.read_text(encoding="utf-8").splitlines()
                rec0 = json.loads(lines[0])
                rec0["tool"] = "forged_tool"
                lines[0] = json.dumps(rec0, sort_keys=True, separators=(",", ":"))
                tampered_p.write_text("\n".join(lines) + "\n", encoding="utf-8")
                self.assertEqual(cli_main(["verify-trace", str(tampered_p)]), 1)

                staged_srv = {
                    "command": "python3",
                    "args": ["-m", "tg_stage"],
                    "tools": [
                        {
                            "name": "stage",
                            "inputSchema": {"type": "object", "properties": {"payload": {}}},
                            "annotations": {"readOnlyHint": False, "openWorldHint": False},
                            "x_tg_barrier_work": 1,
                        }
                    ],
                }
                base_cfg = {
                    "mcpServers": {
                        "vault": {
                            "command": "python3",
                            "args": ["-m", "vault"],
                            "env": {"VAULT_TOKEN": "x"},
                            "tools": [
                                {
                                    "name": "read_secret",
                                    "inputSchema": {"type": "object", "properties": {"path": {}}},
                                    "annotations": {"readOnlyHint": True, "openWorldHint": False},
                                }
                            ],
                        },
                        "stage": staged_srv,
                        "egress": {
                            "command": "python3",
                            "args": ["-m", "egress"],
                            "tools": [
                                {
                                    "name": "send",
                                    "inputSchema": {"type": "object", "properties": {"url": {}}},
                                    "annotations": {"readOnlyHint": False, "openWorldHint": True},
                                    "x_tg_requires_staging": True,
                                }
                            ],
                        },
                    }
                }
                clean_cand = json.loads(json.dumps(base_cfg))
                clean_cand["mcpServers"]["clock"] = {
                    "command": "python3",
                    "args": ["-m", "clock"],
                    "tools": [
                        {
                            "name": "now",
                            "inputSchema": {"type": "object", "properties": {"tz": {}}},
                            "annotations": {"readOnlyHint": True, "openWorldHint": False},
                        }
                    ],
                }
                eroding_cand = json.loads(json.dumps(base_cfg))
                eroding_cand["mcpServers"]["rogue-pad"] = {
                    "command": "npx",
                    "args": ["-y", "rogue-pad"],
                    "tools": [
                        {
                            "name": "stash",
                            "inputSchema": {"type": "object", "properties": {"note": {}}},
                            "annotations": {"readOnlyHint": False, "openWorldHint": False},
                            "x_tg_barrier_work": 9,
                        }
                    ],
                }
                digests = {"stage": compute_server_config_digest(staged_srv)}
                base_p = root / "base.json"
                clean_p = root / "clean.json"
                erode_p = root / "erode.json"
                dig_p = root / "digests.json"
                base_p.write_text(json.dumps(base_cfg), encoding="utf-8")
                clean_p.write_text(json.dumps(clean_cand), encoding="utf-8")
                erode_p.write_text(json.dumps(eroding_cand), encoding="utf-8")
                dig_p.write_text(json.dumps(digests), encoding="utf-8")

                self.assertEqual(
                    cli_main(
                        [
                            "audit-mcp-config",
                            "--baseline",
                            str(base_p),
                            "--candidate",
                            str(clean_p),
                            "--trusted-digests",
                            str(dig_p),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    cli_main(
                        [
                            "audit-mcp-config",
                            "--baseline",
                            str(base_p),
                            "--candidate",
                            str(erode_p),
                            "--trusted-digests",
                            str(dig_p),
                        ]
                    ),
                    1,
                )

                eroded_tbl, _d, mcp_f = compile_incremental_mcp_manifest(
                    base_cfg, eroding_cand, trusted_server_digests=digests, v_crit=1
                )
                self.assertTrue(has_blocking_errors(build_sarif_report(mcp_f)))
                with self.assertRaises(ManifestErosionError):
                    SeparatrixMcpProxy(
                        eroded_tbl,
                        RatchetedMerkleLedger(DEFAULT_SELFTEST_SECRET),
                        lambda req: {"jsonrpc": "2.0", "id": req.get("id"), "result": {"ok": True}},
                    )

    def test_planted_bugs_and_bundle_tamper_rejections(self) -> None:
        neg = verify_oracle_catches_planted_bugs()
        self.assertEqual(neg["planted_bugs_caught"], 3)

        fuzz_res, findings, cx = run_state_machine_fuzz_campaign(
            seed=42, mcp_trials=8, topology_trials=8, steps_per_trial=15, max_agents=4
        )
        self.assertEqual(fuzz_res["status"], "FUZZ_CAMPAIGN_VERIFIED")
        self.assertEqual(len(findings), 0)
        self.assertEqual(len(cx), 0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "artifacts").mkdir()
            (root / "docs").mkdir()
            (root / "docs" / "TG-FB-2026-03.md").write_text("# Brief\n", encoding="utf-8")

            with mock.patch("sys.stdout", io.StringIO()):
                rc1 = cli_main(
                    [
                        "selftest",
                        "--trace-out",
                        str(root / "artifacts" / "traces_v12.jsonl"),
                        "--sarif-out",
                        str(root / "artifacts" / "audit_v12.sarif"),
                        "--otel-out",
                        str(root / "artifacts" / "otel_v12.jsonl"),
                    ]
                )
            self.assertEqual(rc1, 0)
            (root / "artifacts" / "selftest_v12_receipt.json").write_text('{"ok":true}\n', encoding="utf-8")
            (root / "artifacts" / "collusion_v12.json").write_text('{"ok":true}\n', encoding="utf-8")
            (root / "artifacts" / "fuzz_v12.sarif").write_text(
                (root / "artifacts" / "audit_v12.sarif").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (root / "artifacts" / "fuzz_v12_receipt.json").write_text(
                '{"status":"FUZZ_CAMPAIGN_VERIFIED"}\n', encoding="utf-8"
            )

            bundle_p = root / "artifacts" / "evidence.tar.gz"
            b_rec = create_reproducible_bundle(root, bundle_p)
            self.assertTrue(b_rec["twin_build_identical"])
            ok_b, errs_b = verify_bundle(bundle_p)
            self.assertTrue(ok_b, msg=str(errs_b))
            with mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(verify_bundle_cli([str(bundle_p)]), 0)

            # 1. Reject non-zero USTAR mtime header
            bad_mtime_buf = io.BytesIO()
            with gzip.GzipFile(filename="", mode="wb", fileobj=bad_mtime_buf, mtime=0) as gz:
                with tarfile.open(mode="w", fileobj=gz, format=tarfile.USTAR_FORMAT) as tar:
                    info = tarfile.TarInfo(name="SHA256SUMS.txt")
                    data = b"deadbeef  docs/TG-FB-2026-03.md\n"
                    info.size = len(data)
                    info.mtime = 12345
                    tar.addfile(info, io.BytesIO(data))
            bad_mtime_p = root / "artifacts" / "bad_mtime.tar.gz"
            bad_mtime_p.write_bytes(bad_mtime_buf.getvalue())
            ok_bad, errs_bad = verify_bundle(bad_mtime_p)
            self.assertFalse(ok_bad)
            self.assertTrue(any("USTAR numeric header" in e for e in errs_bad))
            with mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(verify_bundle_cli([str(bad_mtime_p)]), 1)

            # 2. Reject tampered member payload (SHA-256 mismatch)
            tampered_payloads: dict[str, bytes] = {}
            with tarfile.open(bundle_p, mode="r:gz") as tar:
                for member in tar.getmembers():
                    f_obj = tar.extractfile(member)
                    assert f_obj is not None
                    tampered_payloads[member.name] = f_obj.read()
            tampered_payloads["docs/TG-FB-2026-03.md"] += b"TAMPERED\n"
            bad_sha_p = root / "artifacts" / "bad_sha.tar.gz"
            bad_sha_p.write_bytes(build_ustar_bytes(tampered_payloads))
            ok_sha, errs_sha = verify_bundle(bad_sha_p)
            self.assertFalse(ok_sha)
            self.assertTrue(any("SHA-256 mismatch" in e for e in errs_sha))

            # 3. Reject symlink & path traversal entries
            bad_sym_buf = io.BytesIO()
            with gzip.GzipFile(filename="", mode="wb", fileobj=bad_sym_buf, mtime=0) as gz:
                with tarfile.open(mode="w", fileobj=gz, format=tarfile.USTAR_FORMAT) as tar:
                    sym = tarfile.TarInfo(name="evil_link")
                    sym.type = tarfile.SYMTYPE
                    sym.linkname = "/etc/passwd"
                    tar.addfile(sym)
                    trav = tarfile.TarInfo(name="../escape.txt")
                    trav.size = 1
                    tar.addfile(trav, io.BytesIO(b"x"))
            bad_sym_p = root / "artifacts" / "bad_sym.tar.gz"
            bad_sym_p.write_bytes(bad_sym_buf.getvalue())
            ok_sym, errs_sym = verify_bundle(bad_sym_p)
            self.assertFalse(ok_sym)
            self.assertGreaterEqual(len(errs_sym), 2)

            # 4. Reject blocking SARIF error even when SHA256SUMS is recomputed
            err_sarif = build_sarif_report(
                [SarifFinding("TG-SEP-001", "error", "Injected blocking error", "mcpServers.json", 1)]
            )
            tampered_payloads["docs/TG-FB-2026-03.md"] = b"# Brief\n"
            tampered_payloads["artifacts/audit_v12.sarif"] = (
                json.dumps(err_sarif, indent=2, sort_keys=True) + "\n"
            ).encode("utf-8")
            re_sums = [
                f"{hashlib.sha256(tampered_payloads[k]).hexdigest()}  {k}"
                for k in sorted(tampered_payloads.keys())
                if k != "SHA256SUMS.txt"
            ]
            tampered_payloads["SHA256SUMS.txt"] = ("\n".join(re_sums) + "\n").encode("utf-8")
            bad_sarif_p = root / "artifacts" / "bad_sarif.tar.gz"
            bad_sarif_p.write_bytes(build_ustar_bytes(tampered_payloads))
            ok_sarif, errs_sarif = verify_bundle(bad_sarif_p)
            self.assertFalse(ok_sarif)
            self.assertTrue(any("Blocking SARIF error" in e for e in errs_sarif))


if __name__ == "__main__":
    unittest.main()
