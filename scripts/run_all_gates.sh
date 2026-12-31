#!/usr/bin/env bash
set -euo pipefail

mkdir -p artifacts

echo "[Gate 1/5] Running 10-Module Stage-0 AST Lock & 7-Assay Self-Test..."
PYTHONPATH=. python3 -m tg_separatrix_gate selftest \
  --trace-out artifacts/traces_v12.jsonl \
  --sarif-out artifacts/audit_v12.sarif \
  --otel-out artifacts/otel_v12.jsonl > artifacts/selftest_v12_receipt.json

echo "[Gate 2/5] Running SplitMix64 Differential BFS Fuzz Campaign & Collusion Audit..."
PYTHONPATH=. python3 -m tg_separatrix_gate fuzz \
  --seed 20261231 \
  --mcp-trials 32 \
  --topology-trials 24 \
  --steps-per-trial 30 \
  --max-agents 4 \
  --sarif-out artifacts/fuzz_v12.sarif > artifacts/fuzz_v12_receipt.json
PYTHONPATH=. python3 -m tg_separatrix_gate audit-collusion > artifacts/collusion_v12.json

echo "[Gate 3/5] Running Offline RFC-6962 Odd-Leaf & Forward-Ratchet Trace Audit..."
PYTHONPATH=. python3 -m tg_separatrix_gate verify-trace artifacts/traces_v12.jsonl \
  --secret-hex 74672d736570617261747269782d73656c66746573742d736565642d7631 \
  --sarif-out artifacts/verify_v12.sarif

echo "[Gate 4/5] Building & Verifying Reproducible USTAR Evidence Bundle..."
PYTHONPATH=. python3 scripts/build_evidence_bundle.py
PYTHONPATH=. python3 scripts/verify_evidence_bundle.py artifacts/tg-separatrix-gate-v1.2.0-evidence.tar.gz

echo "[Gate 5/5] Running Full Unit Test Matrix..."
PYTHONPATH=. python3 -m unittest discover -s tests -v
