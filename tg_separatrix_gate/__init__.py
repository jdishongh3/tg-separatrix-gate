from __future__ import annotations

from .collusion import (
    CollusionAuditReport,
    CollusionManifestError,
    MultiAgentSeparatrixCoordinator,
    carve_two_agent_joint_manifold,
    compile_two_agent_collusion_assay,
)
from .compiler import (
    V_MAX,
    AnnihilationCertificate,
    CompiledSeparatrixTable,
    RelationalFactor,
    StateCoord,
    ToolTransitionSpec,
    audit_manifest_erosion,
    carve_safe_manifold,
    compile_separatrix_table,
)
from .fuzzer import (
    BfsOracleWitness,
    FuzzCounterexample,
    SplitMix64,
    audit_table_against_bfs_oracle,
    bfs_min_barrier_oracle,
    build_n_agent_ipc_topology,
    run_state_machine_fuzz_campaign,
    shrink_failing_trace,
    verify_oracle_catches_planted_bugs,
)
from .ledger import (
    GENESIS_HASH,
    LedgerRecord,
    RatchetedMerkleLedger,
    build_consistency_proof,
    build_inclusion_proof,
    merkle_tree_head,
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_trace_ledger,
)
from .manifest_otel import (
    SeparatrixSpanProcessor,
    ServerErosionDelta,
    compile_incremental_mcp_manifest,
    compile_mcp_servers_config,
    compute_server_config_digest,
)
from .proxy import ManifestErosionError, SeparatrixMcpProxy
from .sarif import SarifFinding, build_sarif_report, has_blocking_errors
from .selftest import run_four_gate_selftest, run_stage0_ast_gate

__version__ = "1.2.0"

__all__ = [
    "__version__",
    "V_MAX",
    "StateCoord",
    "RelationalFactor",
    "AnnihilationCertificate",
    "ToolTransitionSpec",
    "CompiledSeparatrixTable",
    "carve_safe_manifold",
    "compile_separatrix_table",
    "audit_manifest_erosion",
    "GENESIS_HASH",
    "LedgerRecord",
    "RatchetedMerkleLedger",
    "merkle_tree_head",
    "build_inclusion_proof",
    "verify_inclusion_proof",
    "build_consistency_proof",
    "verify_consistency_proof",
    "verify_trace_ledger",
    "ServerErosionDelta",
    "SeparatrixSpanProcessor",
    "compute_server_config_digest",
    "compile_mcp_servers_config",
    "compile_incremental_mcp_manifest",
    "CollusionManifestError",
    "CollusionAuditReport",
    "carve_two_agent_joint_manifold",
    "compile_two_agent_collusion_assay",
    "MultiAgentSeparatrixCoordinator",
    "SplitMix64",
    "BfsOracleWitness",
    "FuzzCounterexample",
    "bfs_min_barrier_oracle",
    "audit_table_against_bfs_oracle",
    "build_n_agent_ipc_topology",
    "shrink_failing_trace",
    "verify_oracle_catches_planted_bugs",
    "run_state_machine_fuzz_campaign",
    "ManifestErosionError",
    "SeparatrixMcpProxy",
    "SarifFinding",
    "build_sarif_report",
    "has_blocking_errors",
    "run_stage0_ast_gate",
    "run_four_gate_selftest",
]
