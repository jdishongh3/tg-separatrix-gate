# tg-separatrix-gate (v1.2.0)

Zero-dependency, integer-only Python 3.10+ inline Model Context Protocol (MCP) trajectory gate, multi-agent split-taint coordinator, `SplitMix64` differential forward-BFS state-machine fuzzer, and forward-ratcheted RFC-6962 binary Merkle audit ledger.

## Core Modules

- `tg_separatrix_gate/compiler.py`: Multi-variable relational semi-join sink carver and backward `heapq` minimax tropical potential compiler (`V(u) = min(delta_w + V(v))`, `V|_B = 0`).
- `tg_separatrix_gate/ledger.py`: Per-call HMAC-SHA256 ratchet, RFC-6962 `0x00`/`0x02` leaves, exact odd-leaf parity inclusion proof verification, and append-only `SUBPROOF` consistency verification.
- `tg_separatrix_gate/manifest_otel.py`: Fail-closed `mcpServers.json` compiler, per-server Braess erosion delta (`TG-SEP-001`) attribution, and duck-typed OpenTelemetry `SpanProcessor` (`tg.otel.span.v1`).
- `tg_separatrix_gate/collusion.py`: 729-state (`{0,1,2}^6`) two-agent + shared-IPC product-lattice compiler and `MultiAgentSeparatrixCoordinator` (`TG-SEP-005`).
- `tg_separatrix_gate/proxy.py`: Constant-time JSON-RPC 2.0 `tools/list` and `tools/call` gate over in-memory, `stdio`, and guarded `AF_UNIX` streams (`TG-SEP-002`).
- `tg_separatrix_gate/fuzzer.py`: Pure-integer `SplitMix64` state-machine fuzzer, independent forward bucketed BFS reachability oracle, `ddmin` shrinker, and `N = 2..4` ring/star IPC topology checks (`TG-SEP-006`).
- `tg_separatrix_gate/sarif.py`: Deterministic OASIS SARIF 2.1.0 report generator (`TG-SEP-001`..`TG-SEP-006`).
- `tg_separatrix_gate/selftest.py`: Stage-0 AST policy scanner (4/4 negative probes, 0 floats, 0 third-party imports) and 7 falsification assays.
- `scripts/build_evidence_bundle.py` & `scripts/verify_evidence_bundle.py`: Reproducible USTAR `.tar.gz` evidence packager and zero-install offline verifier.

## Quickstart

```bash
bash scripts/run_all_gates.sh
```

Or run individual CLI commands:

```bash
PYTHONPATH=. python3 -m tg_separatrix_gate selftest --trace-out artifacts/traces_v12.jsonl --sarif-out artifacts/audit_v12.sarif --otel-out artifacts/otel_v12.jsonl
PYTHONPATH=. python3 -m tg_separatrix_gate fuzz --seed 20261231 --mcp-trials 32 --topology-trials 24 --steps-per-trial 30 --max-agents 4 --sarif-out artifacts/fuzz_v12.sarif
PYTHONPATH=. python3 -m tg_separatrix_gate verify-trace artifacts/traces_v12.jsonl
PYTHONPATH=. python3 -m unittest discover -s tests -v
```
