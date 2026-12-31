from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

LEAF_ACTIVE_PREFIX = b"\x00"
NODE_INTERNAL_PREFIX = b"\x01"
LEAF_TOMBSTONE_PREFIX = b"\x02"
GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class LedgerRecord:
    schema: str
    seq: int
    decision: str
    leaf_prefix: str
    u_before: Tuple[int, ...]
    tool: str
    u_after_candidate: Tuple[int, ...]
    u_committed: Tuple[int, ...]
    v_potential: int
    v_crit: int
    table_sha256: str
    tree_size: int
    leaf_index: int
    leaf_hash: str
    merkle_root: str
    inclusion_proof: Tuple[str, ...]
    consistency_proof: Tuple[str, ...]
    prev_entry_hash: str
    cycle_mac: str
    entry_hash: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "schema": self.schema,
            "seq": self.seq,
            "decision": self.decision,
            "leaf_prefix": self.leaf_prefix,
            "u_before": list(self.u_before),
            "tool": self.tool,
            "u_after_candidate": list(self.u_after_candidate),
            "u_committed": list(self.u_committed),
            "v_potential": self.v_potential,
            "v_crit": self.v_crit,
            "table_sha256": self.table_sha256,
            "tree_size": self.tree_size,
            "leaf_index": self.leaf_index,
            "leaf_hash": self.leaf_hash,
            "merkle_root": self.merkle_root,
            "inclusion_proof": list(self.inclusion_proof),
            "consistency_proof": list(self.consistency_proof),
            "prev_entry_hash": self.prev_entry_hash,
            "cycle_mac": self.cycle_mac,
            "entry_hash": self.entry_hash,
        }


def _canonical_bytes(payload: Dict[str, object]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _largest_pow2_lt(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _decode_sha256_hex(hex_str: str) -> Optional[bytes]:
    if not isinstance(hex_str, str) or len(hex_str) != 64:
        return None
    try:
        raw = bytes.fromhex(hex_str)
    except ValueError:
        return None
    return raw if len(raw) == 32 else None


def _hash_internal(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_INTERNAL_PREFIX + left + right).digest()


def compute_leaf_hash(
    prefix_tag: str,
    leaf_payload: Dict[str, object],
) -> str:
    if prefix_tag == "0x00":
        prefix = LEAF_ACTIVE_PREFIX
    elif prefix_tag == "0x02":
        prefix = LEAF_TOMBSTONE_PREFIX
    else:
        raise ValueError(f"Unsupported RFC-6962 leaf prefix: {prefix_tag}")
    return hashlib.sha256(prefix + _canonical_bytes(leaf_payload)).hexdigest()


def merkle_tree_head(leaf_hashes: Sequence[bytes]) -> bytes:
    n = len(leaf_hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_hashes[0]
    k = _largest_pow2_lt(n)
    left = merkle_tree_head(leaf_hashes[:k])
    right = merkle_tree_head(leaf_hashes[k:])
    return _hash_internal(left, right)


def build_inclusion_proof(leaf_index: int, leaf_hashes: Sequence[bytes]) -> List[str]:
    n = len(leaf_hashes)
    if leaf_index < 0 or leaf_index >= n:
        raise IndexError("leaf_index out of bounds for tree_size")
    if n == 1:
        return []
    k = _largest_pow2_lt(n)
    if leaf_index < k:
        sub = build_inclusion_proof(leaf_index, leaf_hashes[:k])
        sub.append(merkle_tree_head(leaf_hashes[k:]).hex())
        return sub
    sub = build_inclusion_proof(leaf_index - k, leaf_hashes[k:])
    sub.append(merkle_tree_head(leaf_hashes[:k]).hex())
    return sub


def verify_inclusion_proof(
    leaf_hash_hex: str,
    leaf_index: int,
    tree_size: int,
    expected_root_hex: str,
    audit_path_hex: Sequence[str],
) -> bool:
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    cur = _decode_sha256_hex(leaf_hash_hex)
    expected_root = _decode_sha256_hex(expected_root_hex)
    if cur is None or expected_root is None:
        return False

    steps: List[str] = []
    sub_m = leaf_index
    sub_n = tree_size
    while sub_n > 1:
        k = _largest_pow2_lt(sub_n)
        if sub_m < k:
            steps.append("RIGHT_SIBLING")
            sub_n = k
        else:
            steps.append("LEFT_SIBLING")
            sub_m -= k
            sub_n -= k

    if len(audit_path_hex) != len(steps):
        return False

    for step_dir, sib_hex in zip(reversed(steps), audit_path_hex):
        sib = _decode_sha256_hex(sib_hex)
        if sib is None:
            return False
        if step_dir == "RIGHT_SIBLING":
            cur = _hash_internal(cur, sib)
        else:
            cur = _hash_internal(sib, cur)

    return hmac.compare_digest(cur, expected_root)


def _subproof(m: int, leaf_hashes: Sequence[bytes], is_start_root: bool) -> List[str]:
    n = len(leaf_hashes)
    if m == n:
        return [] if is_start_root else [merkle_tree_head(leaf_hashes).hex()]
    k = _largest_pow2_lt(n)
    if m <= k:
        sub = _subproof(m, leaf_hashes[:k], is_start_root)
        sub.append(merkle_tree_head(leaf_hashes[k:]).hex())
        return sub
    sub = _subproof(m - k, leaf_hashes[k:], False)
    sub.append(merkle_tree_head(leaf_hashes[:k]).hex())
    return sub


def build_consistency_proof(old_size: int, leaf_hashes: Sequence[bytes]) -> List[str]:
    n = len(leaf_hashes)
    if old_size < 0 or old_size > n:
        raise ValueError("Invalid old_size for consistency proof")
    if old_size == 0 or old_size == n:
        return []
    return _subproof(old_size, leaf_hashes, True)


def verify_consistency_proof(
    old_size: int,
    new_size: int,
    old_root_hex: str,
    new_root_hex: str,
    proof_hex: Sequence[str],
) -> bool:
    if old_size < 0 or new_size < old_size:
        return False
    old_root = _decode_sha256_hex(old_root_hex)
    new_root = _decode_sha256_hex(new_root_hex)
    if old_root is None or new_root is None:
        return False

    if old_size == 0:
        empty_root = hashlib.sha256(b"").digest()
        return len(proof_hex) == 0 and hmac.compare_digest(old_root, empty_root)
    if old_size == new_size:
        return len(proof_hex) == 0 and hmac.compare_digest(old_root, new_root)

    proof_nodes: List[bytes] = []
    for item in proof_hex:
        decoded = _decode_sha256_hex(item)
        if decoded is None:
            return False
        proof_nodes.append(decoded)

    cursor = 0

    def _eval(m: int, n: int, is_start_root: bool) -> Optional[Tuple[bytes, bytes]]:
        nonlocal cursor
        if m == n:
            if is_start_root:
                return old_root, old_root
            if cursor >= len(proof_nodes):
                return None
            node = proof_nodes[cursor]
            cursor += 1
            return node, node
        k = _largest_pow2_lt(n)
        if m <= k:
            sub = _eval(m, k, is_start_root)
            if sub is None or cursor >= len(proof_nodes):
                return None
            right_node = proof_nodes[cursor]
            cursor += 1
            old_l, new_l = sub
            return old_l, _hash_internal(new_l, right_node)
        sub = _eval(m - k, n - k, False)
        if sub is None or cursor >= len(proof_nodes):
            return None
        left_node = proof_nodes[cursor]
        cursor += 1
        old_r, new_r = sub
        return _hash_internal(left_node, old_r), _hash_internal(left_node, new_r)

    evaluated = _eval(old_size, new_size, True)
    if evaluated is None or cursor != len(proof_nodes):
        return False
    calc_old, calc_new = evaluated
    return hmac.compare_digest(calc_old, old_root) and hmac.compare_digest(calc_new, new_root)


def ratchet_step_key(prev_key: bytes, seq: int) -> bytes:
    context = f"tg.sep.ratchet.v1|step|c={seq}".encode("utf-8")
    return hmac.new(prev_key, context, hashlib.sha256).digest()


def recover_torn_tail(ledger_path: Path) -> int:
    if not ledger_path.exists():
        return 0
    raw = ledger_path.read_bytes()
    valid_offset = 0
    pos = 0
    while pos < len(raw):
        nl = raw.find(b"\n", pos)
        if nl == -1:
            break
        line = raw[pos:nl]
        try:
            parsed = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            break
        if not isinstance(parsed, dict) or "entry_hash" not in parsed:
            break
        valid_offset = nl + 1
        pos = valid_offset

    truncated = len(raw) - valid_offset
    if truncated > 0:
        with open(ledger_path, "rb+") as handle:
            os.ftruncate(handle.fileno(), valid_offset)
            os.fsync(handle.fileno())
    return truncated


class RatchetedMerkleLedger:
    def __init__(
        self,
        root_secret: bytes,
        ledger_path: Optional[Path] = None,
    ) -> None:
        if not root_secret:
            raise ValueError("root_secret must be non-empty bytes")
        self._ratchet_key: bytes = bytes(root_secret)
        self._seq: int = 0
        self._prev_entry_hash: str = GENESIS_HASH
        self._leaf_hashes: List[bytes] = []
        self._records: List[LedgerRecord] = []
        self.ledger_path = ledger_path
        if self.ledger_path is not None:
            self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
            recover_torn_tail(self.ledger_path)

    @property
    def records(self) -> Tuple[LedgerRecord, ...]:
        return tuple(self._records)

    @property
    def current_root(self) -> str:
        return merkle_tree_head(self._leaf_hashes).hex()

    def record_transition(
        self,
        u_before: Tuple[int, ...],
        tool: str,
        u_after_candidate: Tuple[int, ...],
        u_committed: Tuple[int, ...],
        v_potential: int,
        v_crit: int,
        decision: str,
        table_sha256: str,
    ) -> LedgerRecord:
        if decision not in ("ADMIT", "QUARANTINE"):
            raise ValueError(f"Invalid decision: {decision}")

        self._seq += 1
        self._ratchet_key = ratchet_step_key(self._ratchet_key, self._seq)

        leaf_prefix = "0x00" if decision == "ADMIT" else "0x02"
        leaf_payload: Dict[str, object] = {
            "seq": self._seq,
            "decision": decision,
            "u_before": list(u_before),
            "tool": tool,
            "u_after_candidate": list(u_after_candidate),
            "u_committed": list(u_committed),
            "v_potential": v_potential,
            "v_crit": v_crit,
            "table_sha256": table_sha256,
        }
        leaf_hash_hex = compute_leaf_hash(leaf_prefix, leaf_payload)
        old_size = len(self._leaf_hashes)
        self._leaf_hashes.append(bytes.fromhex(leaf_hash_hex))

        tree_size = len(self._leaf_hashes)
        leaf_index = tree_size - 1
        merkle_root = merkle_tree_head(self._leaf_hashes).hex()
        inc_proof = tuple(build_inclusion_proof(leaf_index, self._leaf_hashes))
        cons_proof = tuple(build_consistency_proof(old_size, self._leaf_hashes))

        unsigned_entry: Dict[str, object] = {
            "schema": "tg.sep.trace.v1",
            "seq": self._seq,
            "decision": decision,
            "leaf_prefix": leaf_prefix,
            "u_before": list(u_before),
            "tool": tool,
            "u_after_candidate": list(u_after_candidate),
            "u_committed": list(u_committed),
            "v_potential": v_potential,
            "v_crit": v_crit,
            "table_sha256": table_sha256,
            "tree_size": tree_size,
            "leaf_index": leaf_index,
            "leaf_hash": leaf_hash_hex,
            "merkle_root": merkle_root,
            "inclusion_proof": list(inc_proof),
            "consistency_proof": list(cons_proof),
            "prev_entry_hash": self._prev_entry_hash,
        }
        cycle_mac = hmac.new(
            self._ratchet_key,
            _canonical_bytes(unsigned_entry),
            hashlib.sha256,
        ).hexdigest()

        signed_entry = dict(unsigned_entry)
        signed_entry["cycle_mac"] = cycle_mac
        entry_hash = hashlib.sha256(_canonical_bytes(signed_entry)).hexdigest()
        self._prev_entry_hash = entry_hash

        record = LedgerRecord(
            schema="tg.sep.trace.v1",
            seq=self._seq,
            decision=decision,
            leaf_prefix=leaf_prefix,
            u_before=u_before,
            tool=tool,
            u_after_candidate=u_after_candidate,
            u_committed=u_committed,
            v_potential=v_potential,
            v_crit=v_crit,
            table_sha256=table_sha256,
            tree_size=tree_size,
            leaf_index=leaf_index,
            leaf_hash=leaf_hash_hex,
            merkle_root=merkle_root,
            inclusion_proof=inc_proof,
            consistency_proof=cons_proof,
            prev_entry_hash=str(unsigned_entry["prev_entry_hash"]),
            cycle_mac=cycle_mac,
            entry_hash=entry_hash,
        )
        self._records.append(record)

        if self.ledger_path is not None:
            line = json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":")) + "\n"
            with open(self.ledger_path, "ab") as handle:
                handle.write(line.encode("utf-8"))
                os.fsync(handle.fileno())

        return record


def verify_trace_entries(
    entries: Sequence[Dict[str, object]],
    root_secret: bytes,
) -> Tuple[bool, List[Dict[str, object]]]:
    violations: List[Dict[str, object]] = []
    ratchet_key = bytes(root_secret)
    expected_prev_hash = GENESIS_HASH
    prev_tree_size = 0
    prev_merkle_root = hashlib.sha256(b"").hexdigest()

    for idx, entry in enumerate(entries, start=1):
        line_no = idx
        seq = entry.get("seq")
        if seq != idx:
            violations.append(
                {
                    "rule_id": "TG-SEP-003",
                    "line": line_no,
                    "message": f"Non-monotonic sequence index at line {line_no}: got {seq}",
                }
            )
            return False, violations

        ratchet_key = ratchet_step_key(ratchet_key, idx)

        if not hmac.compare_digest(str(entry.get("prev_entry_hash", "")), expected_prev_hash):
            violations.append(
                {
                    "rule_id": "TG-SEP-003",
                    "line": line_no,
                    "message": f"Broken hash chain prev_entry_hash at seq {idx}",
                }
            )

        decision = str(entry.get("decision", ""))
        expected_prefix = "0x00" if decision == "ADMIT" else ("0x02" if decision == "QUARANTINE" else "")
        leaf_prefix = str(entry.get("leaf_prefix", ""))
        if not expected_prefix or leaf_prefix != expected_prefix:
            violations.append(
                {
                    "rule_id": "TG-SEP-004",
                    "line": line_no,
                    "message": f"Decision/prefix domain mismatch at seq {idx}",
                }
            )
            return False, violations

        leaf_payload: Dict[str, object] = {
            "seq": idx,
            "decision": decision,
            "u_before": entry.get("u_before"),
            "tool": entry.get("tool"),
            "u_after_candidate": entry.get("u_after_candidate"),
            "u_committed": entry.get("u_committed"),
            "v_potential": entry.get("v_potential"),
            "v_crit": entry.get("v_crit"),
            "table_sha256": entry.get("table_sha256"),
        }
        recomputed_leaf = compute_leaf_hash(leaf_prefix, leaf_payload)
        claimed_leaf = str(entry.get("leaf_hash", ""))
        if not hmac.compare_digest(recomputed_leaf, claimed_leaf):
            violations.append(
                {
                    "rule_id": "TG-SEP-004",
                    "line": line_no,
                    "message": f"Leaf hash mismatch (prefix or payload tamper) at seq {idx}",
                }
            )

        unsigned_entry = {
            k: v for k, v in entry.items() if k not in ("cycle_mac", "entry_hash")
        }
        expected_mac = hmac.new(
            ratchet_key,
            _canonical_bytes(unsigned_entry),
            hashlib.sha256,
        ).hexdigest()
        claimed_mac = str(entry.get("cycle_mac", ""))
        if not hmac.compare_digest(expected_mac, claimed_mac):
            violations.append(
                {
                    "rule_id": "TG-SEP-003",
                    "line": line_no,
                    "message": f"Cycle HMAC ratchet verification failed at seq {idx}",
                }
            )

        signed_entry = dict(unsigned_entry)
        signed_entry["cycle_mac"] = claimed_mac
        expected_entry_hash = hashlib.sha256(_canonical_bytes(signed_entry)).hexdigest()
        claimed_entry_hash = str(entry.get("entry_hash", ""))
        if not hmac.compare_digest(expected_entry_hash, claimed_entry_hash):
            violations.append(
                {
                    "rule_id": "TG-SEP-003",
                    "line": line_no,
                    "message": f"Entry SHA-256 digest mismatch at seq {idx}",
                }
            )

        tree_size = entry.get("tree_size")
        leaf_index = entry.get("leaf_index")
        merkle_root = str(entry.get("merkle_root", ""))
        inc_proof = entry.get("inclusion_proof")
        cons_proof = entry.get("consistency_proof")

        if (
            not isinstance(tree_size, int)
            or not isinstance(leaf_index, int)
            or tree_size != idx
            or leaf_index != idx - 1
            or not isinstance(inc_proof, list)
            or not isinstance(cons_proof, list)
        ):
            violations.append(
                {
                    "rule_id": "TG-SEP-004",
                    "line": line_no,
                    "message": f"Malformed RFC-6962 tree geometry metadata at seq {idx}",
                }
            )
            return False, violations

        if not verify_inclusion_proof(
            claimed_leaf,
            leaf_index,
            tree_size,
            merkle_root,
            [str(x) for x in inc_proof],
        ):
            violations.append(
                {
                    "rule_id": "TG-SEP-004",
                    "line": line_no,
                    "message": f"RFC-6962 inclusion/tombstone parity proof failed at seq {idx}",
                }
            )

        if not verify_consistency_proof(
            prev_tree_size,
            tree_size,
            prev_merkle_root,
            merkle_root,
            [str(x) for x in cons_proof],
        ):
            violations.append(
                {
                    "rule_id": "TG-SEP-004",
                    "line": line_no,
                    "message": f"RFC-6962 append-only consistency proof failed at seq {idx}",
                }
            )

        expected_prev_hash = claimed_entry_hash
        prev_tree_size = tree_size
        prev_merkle_root = merkle_root

    return len(violations) == 0, violations


def verify_trace_ledger(
    ledger_path: Path,
    root_secret: bytes,
) -> Tuple[bool, List[Dict[str, object]]]:
    if not ledger_path.exists():
        return False, [{"rule_id": "TG-SEP-003", "line": 1, "message": "Trace file missing"}]

    raw_text = ledger_path.read_text(encoding="utf-8")
    if raw_text and not raw_text.endswith("\n"):
        return (
            False,
            [{"rule_id": "TG-SEP-003", "line": 1, "message": "Untruncated torn tail at EOF"}],
        )

    entries: List[Dict[str, object]] = []
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            return (
                False,
                [{"rule_id": "TG-SEP-003", "line": idx, "message": f"Corrupt JSON at line {idx}"}],
            )
        if not isinstance(obj, dict):
            return (
                False,
                [{"rule_id": "TG-SEP-003", "line": idx, "message": f"Non-object entry at line {idx}"}],
            )
        entries.append(obj)

    return verify_trace_entries(entries, root_secret)
