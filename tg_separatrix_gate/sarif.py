from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple


@dataclass(frozen=True)
class SarifFinding:
    rule_id: str
    level: str
    message: str
    artifact_uri: str
    start_line: int = 1


SARIF_RULES: Tuple[Dict[str, object], ...] = (
    {
        "id": "TG-SEP-001",
        "name": "BraessManifestErosion",
        "shortDescription": {
            "text": "MCP tool registration erodes tropical barrier volume or collapses anchor below V_crit."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "TG-SEP-002",
        "name": "SeparatrixThroatCrossing",
        "shortDescription": {
            "text": "Runtime trajectory attempted to cross an iso-potential separatrix throat below V_crit."
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "TG-SEP-003",
        "name": "RatchetChainIntegrityViolation",
        "shortDescription": {
            "text": "Forward HMAC cycle ratchet mismatch, replay splice, or broken JSONL hash chain."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "TG-SEP-004",
        "name": "Rfc6962OddLeafProofViolation",
        "shortDescription": {
            "text": "Invalid RFC-6962 0x00/0x02 leaf prefix, odd-leaf padded audit path, or consistency proof."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "TG-SEP-005",
        "name": "MultiAgentSplitTaintCollusion",
        "shortDescription": {
            "text": "Coupled sub-agent sessions attempted split-taint exfiltration across a shared IPC or scratchpad channel."
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "TG-SEP-006",
        "name": "DifferentialBfsOracleViolation",
        "shortDescription": {
            "text": "State-machine fuzzer found discrepancy between tropical table/proxy and exhaustive forward BFS oracle."
        },
        "defaultConfiguration": {"level": "error"},
    },
)


def build_sarif_report(
    findings: Sequence[SarifFinding],
    tool_version: str = "1.2.0",
) -> Dict[str, object]:
    rule_index = {str(rule["id"]): idx for idx, rule in enumerate(SARIF_RULES)}
    results: List[Dict[str, object]] = []
    for item in findings:
        results.append(
            {
                "ruleId": item.rule_id,
                "ruleIndex": rule_index.get(item.rule_id, 0),
                "level": item.level,
                "message": {"text": item.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item.artifact_uri},
                            "region": {"startLine": max(1, item.start_line)},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "tg_separatrix_gate",
                        "semanticVersion": tool_version,
                        "informationUri": "https://github.com/trajectorygate/tg-separatrix-gate",
                        "rules": list(SARIF_RULES),
                    }
                },
                "results": results,
            }
        ],
    }


def has_blocking_errors(sarif_doc: Dict[str, object]) -> bool:
    runs = sarif_doc.get("runs")
    if not isinstance(runs, list):
        return True
    for run in runs:
        if not isinstance(run, dict):
            return True
        results = run.get("results")
        if not isinstance(results, list):
            return True
        for res in results:
            if isinstance(res, dict) and res.get("level") == "error":
                return True
    return False
