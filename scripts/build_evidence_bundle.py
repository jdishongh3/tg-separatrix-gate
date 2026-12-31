from __future__ import annotations

import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
from typing import Dict, List, Tuple

REQUIRED_REL_PATHS: Tuple[str, ...] = (
    "artifacts/audit_v12.sarif",
    "artifacts/collusion_v12.json",
    "artifacts/fuzz_v12.sarif",
    "artifacts/fuzz_v12_receipt.json",
    "artifacts/otel_v12.jsonl",
    "artifacts/selftest_v12_receipt.json",
    "artifacts/traces_v12.jsonl",
    "docs/TG-FB-2026-03.md",
)


def build_ustar_bytes(payloads: Dict[str, bytes]) -> bytes:
    raw_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw_buf, mtime=0) as gz:
        with tarfile.open(mode="w", fileobj=gz, format=tarfile.USTAR_FORMAT) as tar:
            for rel_name in sorted(payloads.keys()):
                data = payloads[rel_name]
                info = tarfile.TarInfo(name=rel_name)
                info.size = len(data)
                info.mtime = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mode = 0o644
                info.type = tarfile.REGTYPE
                info.pax_headers = {}
                tar.addfile(info, io.BytesIO(data))
    return raw_buf.getvalue()


def create_reproducible_bundle(repo_root: Path, out_bundle: Path) -> Dict[str, object]:
    payloads: Dict[str, bytes] = {}
    sums_lines: List[str] = []

    for rel in sorted(REQUIRED_REL_PATHS):
        full_p = repo_root / rel
        if not full_p.exists():
            raise FileNotFoundError(f"Missing required evidence artifact: {rel}")
        raw = full_p.read_bytes()
        payloads[rel] = raw
        digest = hashlib.sha256(raw).hexdigest()
        sums_lines.append(f"{digest}  {rel}")

    payloads["SHA256SUMS.txt"] = ("\n".join(sums_lines) + "\n").encode("utf-8")

    build_a = build_ustar_bytes(payloads)
    build_b = build_ustar_bytes(payloads)
    sha_a = hashlib.sha256(build_a).hexdigest()
    sha_b = hashlib.sha256(build_b).hexdigest()
    if sha_a != sha_b or build_a != build_b:
        raise RuntimeError(f"Non-deterministic USTAR build detected: {sha_a} != {sha_b}")

    out_bundle.parent.mkdir(parents=True, exist_ok=True)
    out_bundle.write_bytes(build_a)
    return {
        "bundle_path": str(out_bundle),
        "bundle_sha256": sha_a,
        "bundle_size_bytes": len(build_a),
        "member_count": len(payloads),
        "twin_build_identical": True,
    }


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    out_bundle = repo_root / "artifacts" / "tg-separatrix-gate-v1.2.0-evidence.tar.gz"
    receipt = create_reproducible_bundle(repo_root, out_bundle)
    sys.stdout.write(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
