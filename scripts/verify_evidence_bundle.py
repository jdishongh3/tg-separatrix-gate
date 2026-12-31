from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import sys
import tarfile
import tempfile
from typing import Dict, List, Tuple

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tg_separatrix_gate.ledger import verify_trace_ledger
from tg_separatrix_gate.sarif import has_blocking_errors
from tg_separatrix_gate.selftest import DEFAULT_SELFTEST_SECRET


def verify_bundle(bundle_path: Path) -> Tuple[bool, List[str]]:
    errors: List[str] = []
    if not bundle_path.exists():
        return False, [f"Bundle does not exist: {bundle_path}"]

    extracted: Dict[str, bytes] = {}
    try:
        with tarfile.open(bundle_path, mode="r:gz") as tar:
            for member in tar.getmembers():
                name = member.name
                if name.startswith("/") or ".." in Path(name).parts:
                    errors.append(f"Unsafe archive path traversal entry: {name}")
                    continue
                if member.issym() or member.islnk() or member.isfifo() or not member.isfile():
                    errors.append(f"Non-regular file prohibited in evidence bundle: {name}")
                    continue
                if name in extracted:
                    errors.append(f"Duplicate archive member prohibited: {name}")
                    continue
                if member.mtime != 0 or member.uid != 0 or member.gid != 0:
                    errors.append(f"Non-normalized USTAR numeric header on {name}")
                if member.uname != "" or member.gname != "":
                    errors.append(f"Non-empty USTAR user/group header on {name}")
                handle = tar.extractfile(member)
                if handle is None:
                    errors.append(f"Unable to read archive member: {name}")
                    continue
                extracted[name] = handle.read()
    except (tarfile.TarError, OSError) as exc:
        return False, [f"Archive read failure: {exc}"]

    if errors:
        return False, errors

    if "SHA256SUMS.txt" not in extracted:
        return False, ["Missing SHA256SUMS.txt manifest"]

    manifest_map: Dict[str, str] = {}
    try:
        sums_text = extracted["SHA256SUMS.txt"].decode("utf-8")
    except UnicodeDecodeError:
        return False, ["SHA256SUMS.txt is not valid UTF-8"]

    for line in sums_text.splitlines():
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"Malformed SHA256SUMS line: {line}")
            continue
        manifest_map[parts[1]] = parts[0]

    actual_files = sorted(k for k in extracted.keys() if k != "SHA256SUMS.txt")
    if actual_files != sorted(manifest_map.keys()):
        errors.append("Archive member set does not match SHA256SUMS.txt entries")

    for rel_name, expected_hex in manifest_map.items():
        if rel_name not in extracted:
            errors.append(f"Missing listed file: {rel_name}")
            continue
        actual_hex = hashlib.sha256(extracted[rel_name]).hexdigest()
        if not hmac.compare_digest(actual_hex, expected_hex):
            errors.append(f"SHA-256 mismatch on {rel_name}: expected {expected_hex}, got {actual_hex}")

    for sarif_key in ("artifacts/audit_v12.sarif", "artifacts/fuzz_v12.sarif"):
        if sarif_key not in extracted:
            errors.append(f"Missing SARIF artifact: {sarif_key}")
            continue
        try:
            sarif_doc = json.loads(extracted[sarif_key].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"Corrupt SARIF JSON inside {sarif_key}: {exc}")
            continue
        if not isinstance(sarif_doc, dict) or has_blocking_errors(sarif_doc):
            errors.append(f"Blocking SARIF error detected inside {sarif_key}")

    if "artifacts/fuzz_v12_receipt.json" not in extracted:
        errors.append("Missing artifacts/fuzz_v12_receipt.json")
    else:
        try:
            fuzz_doc = json.loads(extracted["artifacts/fuzz_v12_receipt.json"].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"Corrupt fuzz receipt JSON: {exc}")
            fuzz_doc = {}
        if not isinstance(fuzz_doc, dict) or fuzz_doc.get("status") != "FUZZ_CAMPAIGN_VERIFIED":
            errors.append(f"Unverified fuzz status: {fuzz_doc.get('status') if isinstance(fuzz_doc, dict) else None}")

    if "artifacts/traces_v12.jsonl" not in extracted:
        errors.append("Missing artifacts/traces_v12.jsonl")
    else:
        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "traces_v12.jsonl"
            trace_file.write_bytes(extracted["artifacts/traces_v12.jsonl"])
            ok_trace, trace_v = verify_trace_ledger(trace_file, DEFAULT_SELFTEST_SECRET)
            if not ok_trace or trace_v:
                errors.append(f"RFC-6962 trace verification failed: {trace_v}")

    return len(errors) == 0, errors


def main(argv: List[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 1:
        sys.stderr.write("Usage: python3 scripts/verify_evidence_bundle.py <bundle.tar.gz>\n")
        return 2
    bundle_p = Path(args[0])
    ok, errs = verify_bundle(bundle_p)
    sys.stdout.write(
        json.dumps({"verified": ok, "error_count": len(errs), "errors": errs}, indent=2, sort_keys=True) + "\n"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
