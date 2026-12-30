# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Frozen 12-tool allowlist, 7 Resources, 8 MCP App UI Resources, and 9 Prompts for `avd-swarm-mcp` (mcp-server-spec.md section 4).

Invariants:
- Positive frozen allowlist of EXACTLY 12 approved tools enforced at startup AND at `tools/call` dispatch.
- Zero Azure control-/data-plane mutations and zero L1 containment triggers.
- Every Tool, Resource, and Prompt passes through: kill-switch check -> recursive forbidden-key rejection ->
  egress chokepoint (Ghost Trap exclusion, HMAC/secret scrubbing, F4 UX guard, nonce framing) ->
  executable JSON Schema validation (`contracts/artifacts/`).
- `/halt` is intentionally excluded from MCP Prompts.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import copy
import hashlib
import json
import re
import sqlite3
import sys
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from .azure_readonly import ARM_REGION_RE, ARM_SKU_RE, fetch_azure_retail_price
from .benchmark import evaluate_benchmark
from .confinement import (
    read_confined_text,
    validate_relative_path,
    write_confined_exclusive,
)
from .contracts import (
    CAF_SECRET_KEY_SUBSTRINGS,
    ArtifactSchemaRegistry,
    InputValidationError,
    reject_forbidden_input_keys,
    validate_against_schema,
)
from .egress import (
    TABLE_COLUMN_POLICIES,
    EgressChokepoint,
    exclude_ghost_traps,
    exclude_ghost_traps_with_count,
    scrub_operator_args,
    verify_f1_snippet,
    wrap_untrusted_data,
)
from .kill_switch import (
    ASYNC_RUN_MODES,
    check_monitoring_triage_gate,
    enforce_switch,
    is_monitoring_triage_enabled,
    read_local_switch_position,
)
from .kql_validator import (
    KqlValidationError,
    check_table_plan_allowed,
    enforce_query_caps,
    render_catalog_kql,
    validate_kql_params,
    validate_la_rest_request,
)
from .mcp_apps import (
    MCP_APP_MIME_TYPE,
    SAMPLE_APP_SCHEMA_VERSIONS,
    build_sample_mcp_app_envelope,
    render_mcp_app_resource,
)
from .mission_overview import (
    build_demo_mission_overview,
    build_mission_overview_envelope,
    build_plan_state_diff,
    mission_overview_enabled,
    validate_mission_id,
)
from .workload_placement import (
    VALID_CLOUD_ENVIRONMENTS,
    VALID_FOR_PRESETS,
    VALID_PERSONA_IDS,
    VALID_SHIFT_PATTERNS,
    VALID_TARGET_FOCUSES,
    CatalogIntegrityError,
    build_demo_workload_placement,
    build_workload_placement_envelope,
    reject_forbidden_workload_inputs,
    workload_placement_enabled,
)

# Make gate/avd_gate importable from source checkout or installed wheel.
try:
    from avd_gate import apply as gate_apply
    from avd_gate import oversight as gate_oversight
except ImportError:  # pragma: no cover - source checkout fallback
    _repo_guess = Path(__file__).resolve().parents[2]
    if str(_repo_guess / "gate") not in sys.path:
        sys.path.insert(0, str(_repo_guess / "gate"))
    from avd_gate import apply as gate_apply
    from avd_gate import oversight as gate_oversight

PLAN_ID_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
RESOURCE_ID_RE = re.compile(r"\A[A-Za-z0-9-]{1,64}\Z")
PR_ALLOWED_PATH_RE = re.compile(
    r"\A(?!.*(?:\A|/)\.\.?(?:/|\Z))(?!.*//)parameters/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\.parameters\.json\Z"
)
ISO_UTC_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
VALID_HOST_PLACEMENTS = ("azure", "azure-local", "avd-hybrid", "mixed")
SECURE_STRING_KEYS = frozenset(
    {
        "virtualmachineadminusername",
        "virtualmachineadminpassword",
        "domainjoinuserprincipalname",
        "domainjoinuserpassword",
        "runaspassword",
        "registrationtoken",
        "keyvaultsecretvalue",
        "secret",
        "password",
        "token",
    }
)
_STATIC_BYO_CONTRACT_FALLBACK: dict[str, Any] = {
    "learnLinks": [
        "https://learn.microsoft.com/azure/virtual-desktop/azure-local-overview",
        "https://learn.microsoft.com/azure/virtual-desktop/hybrid-overview",
        "https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid",
        "https://learn.microsoft.com/azure/virtual-desktop/licensing",
        "https://learn.microsoft.com/azure/azure-local/concepts/billing",
        "https://learn.microsoft.com/azure/azure-local/manage/disconnected-operations-overview",
        "https://learn.microsoft.com/azure/azure-arc/servers/overview",
    ],
    "billingDisclosures": [
        {
            "id": "azure-local-l1-l2-billing",
            "area": "Azure Local L1/L2",
            "pricingStatus": "unknown",
            "note": "L1/L2 per-physical-core + AVD per-active-vCPU billing; 30d/60d trial cutoffs; verify OEM/SAN eligibility (L3 excluded).",
        },
        {
            "id": "avd-hybrid-dual-entitlement",
            "area": "AVD Hybrid",
            "pricingStatus": "unknown",
            "note": "Requires eligible OS entitlement + per-user AVD Hybrid license; external 24/7 compute risks double-billing.",
        },
        {
            "id": "arc-ws-payg-update-mgr",
            "area": "Arc WS PAYG",
            "pricingStatus": "unknown",
            "note": "Arc WS PAYG bills per physical core/hr after 7d trial; Azure Update Manager carries no per-server license fee on Arc.",
        },
        {
            "id": "ws2016-esu-backbilling",
            "area": "WS 2016 ESU",
            "pricingStatus": "unknown",
            "note": "WS 2016 ESU bills from Jan 12/13 2027 with retroactive back-billing and 5-calendar-day lag.",
        },
        {
            "id": "gov-preview-and-23h2-eos",
            "area": "USGov & 23H2 EOS",
            "pricingStatus": "unknown",
            "note": "Azure Gov AVD on Azure Local is preview-only without Portal provisioning; N-6 / 23H2 reached EOS April 2026.",
        },
    ],
    "teardownDisclosures": [
        {
            "id": "donotdelete-locks",
            "item": "DoNotDelete locks",
            "detail": "Remove DoNotDelete locks before deleting Azure Local or Arc resource groups.",
        },
        {
            "id": "azure-local-31d-residual",
            "item": "31-day residual ARM billing",
            "detail": "v12.2504.1001.20+ Azure Local ARM resource bills per core until deleted or disconnected >31 days.",
        },
        {
            "id": "arc-resource-bridge",
            "item": "Arc resource bridge",
            "detail": "Delete the Arc resource bridge appliance and ARM resource during cluster teardown.",
        },
        {
            "id": "custom-location",
            "item": "Custom location",
            "detail": "Remove the custom location tied to the Arc resource bridge before RG cleanup.",
        },
        {
            "id": "two-storage-accounts",
            "item": "2 storage accounts",
            "detail": "Delete both cluster witness and infrastructure/audit storage accounts explicitly.",
        },
        {
            "id": "storage-paths-local-smb",
            "item": "Storage paths",
            "detail": "Clean up local CSVs, storage paths, and external SMB shares outside Azure ARM teardown.",
        },
        {
            "id": "machine-azure-arc",
            "item": "Machine - Azure Arc",
            "detail": "Deregister and delete projected Microsoft.HybridCompute/machines resources.",
        },
        {
            "id": "dedicated-key-vault-purge",
            "item": "Dedicated Key Vault purge",
            "detail": "Use dedicated-only Key Vaults; soft-delete and purge protection block cleanup until purged.",
        },
        {
            "id": "ws-payg-disenroll-lag",
            "item": "WS PAYG disenroll lag",
            "detail": "Disenrolling Arc Windows Server PAYG carries a 24-48h billing adjustment lag.",
        },
        {
            "id": "esu-5d-billing-lag",
            "item": "ESU 5-day lag",
            "detail": "Windows Server ESU deactivation reflects up to a 5-calendar-day billing lag.",
        },
    ],
    "arcOnboardingChecklist": [
        {
            "id": "azcmagent-connect",
            "plane": "host",
            "step": "Install AzureConnectedMachineAgent (azcmagent) and connect host to dedicated Arc RG.",
            "required": True,
        },
        {
            "id": "cloud-device-extension",
            "plane": "host",
            "step": "Install CloudDeviceExtension with the AVD host pool registration token.",
            "required": True,
        },
        {
            "id": "hostpool-mi-reader",
            "plane": "azure-rbac",
            "step": "Grant host pool Managed Identity Reader on every Arc session-host RG.",
            "required": True,
        },
        {
            "id": "outbound-endpoints",
            "plane": "network",
            "step": "Allow outbound TCP 443 to AVD/Arc endpoints and optional UDP 3478 (block 3389).",
            "required": True,
        },
    ],
}

MAX_ROWS_DEFAULT = 200
MAX_BYTES_DEFAULT = 32768
MAX_SESSION_PROPOSALS = 6
MAX_PLANS_PER_HOUR = 6
FTS_TIMEOUT_S = 1.5
APPROVAL_ROUTE_HOST = "github.com"
APPROVAL_ROUTE_ORG = "avd-ops"
APPROVAL_ROUTE_REPO = "avd-swarm"
_ADR0082_MONITORING_QUERY_IDS = frozenset(
    {
        "wvd-host-input-delay-24h",
        "wvd-host-input-delay-per-process-24h",
        "wvd-host-perf-pressure-24h",
        "wvd-fslogix-rds-events-24h",
        "wvd-host-utilization-autoscale-24h",
        "wvd-ama-heartbeat-coverage-24h",
        "wvd-la-overquota-24h",
        "wvd-la-ingestion-audit-7d",
        "wvd-logon-phases-24h",
        "wvd-session-timeline-24h",
        "wvd-connection-quality-28d",
        "wvd-canary-ghost-trap-check-24h",
    }
)

# Exact frozen allowlist from docs/mcp-server-spec.md section 4.
TOOL_SPECS: dict[str, dict[str, Any]] = {
    "avd_posture_get": {
        "schemaVersion": "estate-posture/v1",
        "uiResourceUri": "ui://avd-workbench/posture",
        "category": "read",
        "sideEffects": "none",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": "Read estate posture (post-exclusion Ghost Trap counts, read-only L1 state, separated LA meters).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "maxRows": {"type": "integer", "minimum": 1, "maximum": 200},
            },
        },
    },
    "avd_blueprint_draft": {
        "schemaVersion": "deploy-blueprint/v1",
        "uiResourceUri": "ui://avd-workbench/deploy",
        "category": "read",
        "sideEffects": "none",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
        "description": "Validate inert ARM JSON .parameters.json for Azure or emit BYO deployer handoff for Azure Local / AVD Hybrid.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": [],
            "properties": {
                "parametersFilePath": {"type": "string", "minLength": 1, "maxLength": 200},
                "parameters": {"type": "object"},
                "hostPlacement": {"type": "string", "enum": ["azure", "azure-local", "avd-hybrid", "mixed"]},
                "connectivity": {"type": "string", "enum": ["connected", "intermittent", "disconnected"]},
                "profileStorageType": {"type": "string", "enum": ["azure-files", "azureFiles", "anf", "local-smb"]},
                "identityConstraints": {"type": "string", "enum": ["entra-only", "hybrid-ad", "entra-ds", "undecided"]},
                "cloudEnvironment": {"type": "string", "enum": ["commercial", "usgov", "ussec", "usnat"]},
                "estate": {"type": "string", "pattern": "^est-[0-9a-z]{4,12}$"},
                "answeredOn": {"type": "string", "pattern": "^\\d{4}-\\d{2}-\\d{2}$"},
                "skuName": {"type": "string", "minLength": 1, "maxLength": 64},
                "region": {"type": "string", "minLength": 1, "maxLength": 64},
                "hoursPerDay": {"type": "number", "minimum": 1, "maximum": 24},
                "vmCount": {"type": "integer", "minimum": 1, "maximum": 500},
                "targetRepo": {"type": "string", "minLength": 1, "maxLength": 128},
            },
        },
    },
    "avd_plan_inspect": {
        "schemaVersion": "plan-gate-inspector/v1",
        "uiResourceUri": "ui://avd-workbench/plan",
        "category": "read",
        "sideEffects": "none",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": "Inspect a change plan through governance gate checks (full 64-hex hash, typed preconditions, server-templated approvalRoute).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["plan"],
            "properties": {
                "plan": {"type": "object"},
            },
        },
    },
    "avd_benchmark_compare": {
        "schemaVersion": "benchmark-optimize/v1",
        "uiResourceUri": "ui://avd-workbench/benchmark",
        "category": "read",
        "sideEffects": "none",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": "Evaluate paired A/B or ramp-to-knee benchmarks under Decision 0041 statistical and censoring rules.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["curveMode", "source", "attemptedSteps", "completedSteps"],
            "properties": {
                "curveMode": {"type": "string", "enum": ["ramp-to-knee", "paired-ab"]},
                "source": {"type": "string", "enum": ["synthetic", "estate"]},
                "environment": {"type": "string", "enum": ["lab", "dev", "prod"]},
                "attemptedSteps": {"type": "integer", "minimum": 0},
                "completedSteps": {"type": "integer", "minimum": 0},
                "timeoutCount": {"type": "integer", "minimum": 0},
                "maxRetries": {"type": "integer", "minimum": 0},
                "costSettled": {"type": "boolean"},
                "existingHostPoolMode": {"type": "boolean"},
                "kAnonymity": {"type": "integer", "minimum": 0},
                "lDiversity": {"type": "integer", "minimum": 0},
                "pilotDiffs": {"type": "array", "items": {"type": "number"}},
                "confirmatoryDiffs": {"type": "array", "items": {"type": "number"}},
                "mde": {"type": "number"},
                "alpha": {"type": "number"},
                "comparisonCount": {"type": "integer", "minimum": 1},
                "budgetMaxPairs": {"type": "integer", "minimum": 1},
                "rampSteps": {"type": "array", "items": {"type": "object"}},
            },
        },
    },
    "avd_brain_query": {
        "schemaVersion": "second-brain-lineage/v1",
        "uiResourceUri": "ui://avd-workbench/lineage",
        "category": "read",
        "sideEffects": "none",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": "Query the pinned read-only SQLite FTS5 Second Brain index with tokenized/quoted escaping, timeout, and row cap.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "minLength": 1, "maxLength": 256},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20},
            },
        },
    },
    "avd_evidence_query": {
        "schemaVersion": "evidence-console/v1",
        "uiResourceUri": "ui://avd-workbench/evidence",
        "category": "read",
        "sideEffects": "none",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": "Run or inspect an Analytics-tier catalog KQL query by ID (inline KQL and runCommand refused; fails closed if metadata missing).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["queryId"],
            "properties": {
                "queryId": {"type": "string", "minLength": 1, "maxLength": 128},
                "maxRows": {"type": "integer", "minimum": 1, "maximum": 200},
                "params": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "UserPrincipalName": {"type": "string", "minLength": 1, "maxLength": 256},
                        "UserAlias": {"type": "string", "minLength": 1, "maxLength": 64},
                        "CorrelationId": {"type": "string", "minLength": 1, "maxLength": 64},
                    },
                },
                "timespan": {"type": "string", "pattern": "^P(?:\\d+D|T\\d+H)$"},
                "workspaces": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 5,
                    "items": {"type": "string", "minLength": 1, "maxLength": 256},
                },
                "snippet": {"type": "string", "maxLength": 1024},
                "templateSha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            },
        },
    },
    "avd_evidence_query_metered": {
        "schemaVersion": "evidence-console/v1",
        "uiResourceUri": "ui://avd-workbench/evidence",
        "category": "propose",
        "sideEffects": "none",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
        "description": "Draft-only L2 proposal for Basic/Auxiliary Log Analytics queries (default 0 GB allowance; never executes inline).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["queryId"],
            "properties": {
                "queryId": {"type": "string", "minLength": 1, "maxLength": 128},
                "approvedPlanHash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "estimatedScanGb": {"type": "number", "minimum": 0, "maximum": 500},
            },
        },
    },
    "avd_propose_change": {
        "schemaVersion": "plan-gate-inspector/v1",
        "uiResourceUri": "ui://avd-workbench/plan",
        "category": "propose",
        "sideEffects": "local-bundle",
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "description": "Gate a change plan and emit a non-approvable local bundle (approvable: false until separate CLI approve-local).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["plan"],
            "properties": {
                "plan": {"type": "object"},
            },
        },
    },
    "avd_propose_playbook_run": {
        "schemaVersion": "plan-gate-inspector/v1",
        "uiResourceUri": "ui://avd-workbench/plan",
        "category": "propose",
        "sideEffects": "local-bundle",
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "description": "Gate a playbook run proposal (C9) and emit a non-approvable local bundle (barred for sre-agent).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["plan"],
            "properties": {
                "plan": {"type": "object"},
            },
        },
    },
    "avd_status_get": {
        "schemaVersion": "status-summary/v1",
        "uiResourceUri": "ui://avd-workbench/posture",
        "category": "read",
        "sideEffects": "none",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": "Read kill-switch position, deterministic Inbox triage queue, read-only L1 holds, and open spend runs.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {},
        },
    },
    "avd_budget_check": {
        "schemaVersion": "budget-summary/v1",
        "uiResourceUri": "ui://avd-workbench/posture",
        "category": "read",
        "sideEffects": "none",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": "Read policy.yml budgetGate caps and local ledger summary (returns unknown cleanly without live ledger access).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {},
        },
    },
    "avd_workload_model": {
        "schemaVersion": "workload-placement/v1",
        "uiResourceUri": "ui://avd-workbench/placement",
        "category": "read",
        "sideEffects": "none",
        "approvable": False,
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": "Model right-sized AVD, Windows 365, and hybrid workload placement and layered TCO (L0 read-only).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["mode"],
            "properties": {
                "mode": {"type": "string", "enum": ["intake", "estate"]},
                "cloudEnvironment": {"type": "string", "enum": list(VALID_CLOUD_ENVIRONMENTS)},
                "region": {"type": "string", "pattern": "^[a-z0-9]{2,32}$"},
                "cohorts": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 10,
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["personaId", "userCount", "peakConcurrencyPct"],
                        "properties": {
                            "personaId": {"type": "string", "enum": list(VALID_PERSONA_IDS)},
                            "userCount": {"type": "integer", "minimum": 10, "maximum": 1000000},
                            "peakConcurrencyPct": {"type": "number", "minimum": 0.05, "maximum": 1.0},
                            "needsLocalAdmin": {"type": "boolean"},
                            "strict1to1": {"type": "boolean"},
                            "gpuRequired": {"type": "boolean"},
                            "remoteAppOnly": {"type": "boolean"},
                            "externalUsers": {"type": "boolean"},
                            "shiftPattern": {"type": "string", "enum": list(VALID_SHIFT_PATTERNS)},
                            "hourlyConcurrency": {
                                "type": "array",
                                "minItems": 24,
                                "maxItems": 24,
                                "items": {"type": "number", "minimum": 0.0, "maximum": 1.0},
                            },
                        },
                    },
                },
                "forPreset": {"type": "string", "enum": list(VALID_FOR_PRESETS)},
                "ahubEligibleAttested": {"type": "boolean"},
                "targetFocus": {"type": "string", "enum": list(VALID_TARGET_FOCUSES)},
            },
        },
    },
}

FROZEN_TOOL_ALLOWLIST: frozenset[str] = frozenset(TOOL_SPECS.keys())
assert len(FROZEN_TOOL_ALLOWLIST) == 12, "Frozen allowlist must contain exactly 12 tools"

RESOURCE_SPECS: list[dict[str, str]] = [
    {"uri": "avd://estate/posture", "name": "Estate Posture", "mimeType": "application/json", "description": "Redacted estate posture artifact."},
    {"uri": "avd://plans/{planId}", "name": "Plan Inspector", "mimeType": "application/json", "description": "Gated plan by full 64-hex hash."},
    {"uri": "avd://brain/decisions/{id}", "name": "Brain Decision", "mimeType": "application/json", "description": "Pinned Second Brain decision by ID."},
    {"uri": "avd://benchmarks/latest", "name": "Latest Benchmark", "mimeType": "application/json", "description": "Latest Decision 0041 benchmark artifact."},
    {"uri": "avd://status/summary", "name": "Status Summary", "mimeType": "application/json", "description": "Kill-switch, triage inbox, and spend status."},
    {"uri": "avd://missions/latest", "name": "Latest Mission Overview", "mimeType": "application/json", "description": "Latest redacted mission overview artifact."},
    {"uri": "avd://missions/{missionId}", "name": "Mission Overview", "mimeType": "application/json", "description": "Redacted mission overview by validated missionId."},
]

UI_RESOURCE_SPECS: list[dict[str, Any]] = [
    {
        "uri": f"ui://avd-workbench/{kind}",
        "name": f"AVD Workbench {kind.title()} Card",
        "mimeType": MCP_APP_MIME_TYPE,
        "description": f"Read-only zero-JS MCP App card for {SAMPLE_APP_SCHEMA_VERSIONS[kind]}.",
        "_meta": {"ui": {"csp": {"connectDomains": [], "resourceDomains": []}}},
    }
    for kind in ("posture", "plan", "evidence", "deploy", "benchmark", "lineage", "mission", "placement")
]

_MISSION_RESOURCE_URIS: frozenset[str] = frozenset(
    {"avd://missions/latest", "avd://missions/{missionId}", "ui://avd-workbench/mission"}
)
_PLACEMENT_RESOURCE_URIS: frozenset[str] = frozenset({"ui://avd-workbench/placement"})

# Exact 9 Prompts (/halt intentionally excluded from MCP Prompts).
_WINDOWS_RESERVED_PROMPT_IDS: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
LEARN_PROMPT_MAX_BYTES = 16384

PROMPT_SPECS: dict[str, dict[str, Any]] = {
    "assess": {
        "description": "Run a read-only estate posture assessment.",
        "arguments": [
            {"name": "scope", "enum": ["estate", "hosts", "storage", "identity"], "required": False},
        ],
    },
    "deploy": {
        "description": "Draft an inert ARM JSON deployment blueprint.",
        "arguments": [
            {"name": "environment", "enum": ["commercial", "usgov", "ussec", "usnat"], "required": False},
        ],
    },
    "triage": {
        "description": "Triage active findings and L1 holds deterministically.",
        "arguments": [
            {"name": "severity", "enum": ["critical", "high", "medium", "low"], "required": False},
        ],
    },
    "benchmark": {
        "description": "Inspect a benchmark comparison under Decision 0041.",
        "arguments": [
            {"name": "curveMode", "enum": ["ramp-to-knee", "paired-ab"], "required": False},
        ],
    },
    "optimize": {
        "description": "Evaluate idle-host and SKU right-sizing evidence.",
        "arguments": [
            {"name": "focus", "enum": ["compute", "storage", "log-analytics"], "required": False},
        ],
    },
    "redteam": {
        "description": "Inspect a plan ID for governance and risk checks.",
        "arguments": [
            {"name": "planId", "pattern": r"^[0-9a-f]{64}$", "required": False},
        ],
    },
    "cost": {
        "description": "Review budget caps and standing meters.",
        "arguments": [
            {"name": "window", "enum": ["run", "month"], "required": False},
        ],
    },
    "why": {
        "description": "Look up rationale for a decision ID in the Second Brain.",
        "arguments": [
            {"name": "decisionId", "pattern": r"^[A-Za-z0-9-]{1,64}$", "required": False},
        ],
    },
    "learn": {
        "description": "Emit a static, manual-operator capture checklist for evidence-learn or swarm-learn (read-only; zero writes).",
        "maxBytes": LEARN_PROMPT_MAX_BYTES,
        "arguments": [
            {"name": "lane", "enum": ["evidence", "swarm", "both"], "required": True},
            {
                "name": "source_kind",
                "enum": ["benchmark-run", "triage-incident", "operator-correction", "lab-finding"],
                "required": True,
            },
            {
                "name": "target_id",
                "pattern": r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z",
                "rejectWindowsReserved": True,
                "required": False,
            },
        ],
    },
}


def _build_learn_checklist(lane: str, source_kind: str, target_id: str | None) -> str:
    """Build a static, bounded manual-operator capture checklist (zero repo/vault reads)."""
    target_arg = f" --target-id {target_id}" if target_id else ""
    lines = [
        f"AVD Workbench prompt /learn (lane={lane}, source_kind={source_kind}"
        + (f", target_id={target_id}" if target_id else "")
        + ").",
        "Manual-operator-only guidance (isPerson: false; zero repo/git/Azure writes performed by MCP).",
        "",
        "Static Capture Checklist:",
        "1. Do not paste secrets, tenant/subscription/object IDs, hostnames, IPs, or emails into public PRs.",
        "2. Confirm scope: public operational KB lessons target avd-ops/docs/knowledge/ via local handoff/ stubs only (never avd-second-brain or avd-ops/brain/knowledge/).",
        "3. Estate-specific notes route only to pinned $AVD_PRIVATE_REPO after private visibility and remote origin checks.",
    ]
    if lane in ("evidence", "both"):
        lines.extend(
            [
                f"4. Evidence lane (avd-assess): run `python3 scripts/preflight_evidence_learn.py --input-kind {source_kind}{target_arg}` in preview mode.",
                "   - Block source: estate/fixture, platform != avd, and Windows 365 ExternalAttach across all targets.",
                "   - Inspect previewSha256 and confirm interactively in a TTY with --confirm-sha256 <nonce> --apply.",
            ]
        )
    if lane in ("swarm", "both"):
        lines.extend(
            [
                f"5. Swarm lane (avd-swarm): run `python3 scripts/preflight_swarm_learn.py --stage <paths...>{target_arg}` in preview mode.",
                "   - Keep evals/ strictly append-only vs merge-base (excluding evals/baselines/** and evals/voice/stance_cases.yml).",
                "   - New runbooks must be manual + read-only under runbooks/<known-agent>/<single-segment>.md (existing runbooks frozen; protected paths escalate to local proposal artifacts).",
                "   - Inspect previewSha256 and confirm interactively in a TTY with --confirm-sha256 <nonce> --apply.",
            ]
        )
    return "\n".join(lines)


class ToolExecutionError(RuntimeError):
    """Structured tool execution error mapped to MCP error/isError responses."""

    def __init__(self, message: str, *, code: int = -32000) -> None:
        super().__init__(message)
        self.code = code


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_prefix(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _clamp_nonneg_int(val: Any) -> int:
    if isinstance(val, bool) or val is None:
        return 0
    try:
        return max(0, int(val))
    except (TypeError, ValueError):
        return 0


def _validate_inert_parameters(obj: Any, *, path: str = "$.parameters", _depth: int = 0) -> None:
    """Reject ARM expressions (`[`), `$schema` overrides, `reference.keyVault`, backticks, `$(...)`, secret keys, and excess bounds."""
    if _depth > 8:
        raise InputValidationError(f"{path}: parametersJson nesting depth {_depth} exceeds maximum depth 8")
    if isinstance(obj, str):
        stripped = obj.lstrip()
        if stripped.startswith("["):
            raise InputValidationError(f"{path}: ARM expression or escaped bracket starting with '[' rejected")
        if "`" in obj or "$(" in obj:
            raise InputValidationError(f"{path}: shell interpolation ('`' or '$(') rejected in .parameters.json")
    elif isinstance(obj, dict):
        if len(obj) > 128:
            raise InputValidationError(f"{path}: object property count {len(obj)} exceeds maxProperties 128")
        for k, v in obj.items():
            kl = str(k).lower()
            if kl == "$schema":
                raise InputValidationError(f"{path}.{k}: $schema override rejected in inert .parameters.json")
            if kl == "reference" and isinstance(v, dict) and any(str(rk).lower() == "keyvault" for rk in v):
                raise InputValidationError(f"{path}.{k}: reference.keyVault rejected in inert .parameters.json")
            if kl in SECURE_STRING_KEYS or any(sub in kl for sub in CAF_SECRET_KEY_SUBSTRINGS):
                raise InputValidationError(f"{path}.{k}: secret or credential key rejected in inert .parameters.json")
            _validate_inert_parameters(v, path=f"{path}.{k}", _depth=_depth + 1)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _validate_inert_parameters(item, path=f"{path}[{idx}]", _depth=_depth + 1)


def _validate_pr_parameters_path(raw_path: str) -> str:
    """Enforce strict `parameters/**/*.parameters.json` allowlist (NFKC + lowercase prefix + traversal-free)."""
    if "\n" in raw_path or "\r" in raw_path:
        raise InputValidationError(
            f"PR bundle path {raw_path!r} refused: newline characters disallowed"
        )
    norm = unicodedata.normalize("NFKC", raw_path).replace("\\", "/")
    if "\n" in norm or "\r" in norm or "//" in norm or "/./" in norm or "/../" in norm or norm.startswith(("./", "../")):
        raise InputValidationError(
            f"PR bundle path {raw_path!r} refused: traversal or empty segment disallowed"
        )
    parts = validate_relative_path(norm, allow_raw_name=True)
    joined = "/".join(parts)
    if not PR_ALLOWED_PATH_RE.match(joined):
        raise InputValidationError(
            f"PR bundle path {joined!r} refused: only parameters/**/*.parameters.json is allowlisted"
        )
    return joined


def _validate_tool_arguments(tool_name: str, args: dict[str, Any]) -> None:
    spec = TOOL_SPECS[tool_name]
    schema = spec["inputSchema"]
    props = schema.get("properties") or {}
    # Explicit inline-KQL rejection message for clarity
    if tool_name in ("avd_evidence_query", "avd_evidence_query_metered") and ("query" in args or "kql" in args):
        raise InputValidationError("Inline KQL ('query'/'kql') is never allowed; pass catalog queryId.")
    if tool_name == "avd_evidence_query" and "runCommand" in args:
        raise InputValidationError("runCommand is L2 and excluded from avd_evidence_query.")
    if tool_name == "avd_workload_model":
        reject_forbidden_workload_inputs(args)
    else:
        reject_forbidden_input_keys(args)
    for req in schema.get("required") or []:
        if req not in args:
            raise InputValidationError(f"{tool_name}: missing required argument {req!r}")
    if schema.get("additionalProperties") is False:
        for key in args:
            if key not in props:
                raise InputValidationError(f"{tool_name}: unexpected argument {key!r}")
    for key, val in args.items():
        prop_schema = props.get(key)
        if (
            isinstance(val, str)
            and isinstance(prop_schema, dict)
            and "pattern" in prop_schema
            and ("\n" in val or "\r" in val)
        ):
            raise InputValidationError(f"{tool_name}: {key!r} must not contain newline characters")
    schema_errors = validate_against_schema(args, schema, path="$")
    if schema_errors:
        raise InputValidationError(f"{tool_name}: " + "; ".join(schema_errors))
    if tool_name == "avd_workload_model":
        mode = args.get("mode")
        if mode == "intake":
            for req_key in ("cloudEnvironment", "region", "cohorts"):
                if req_key not in args:
                    raise InputValidationError(f"avd_workload_model: mode='intake' requires {req_key!r}")
        elif mode == "estate" and "cohorts" in args:
            raise InputValidationError("avd_workload_model: mode='estate' does not accept 'cohorts'")


def _build_approval_route(plan_id: str) -> str:
    """Server-templated https approval route (never accepted from plan content)."""
    safe_id = re.sub(r"[^A-Za-z0-9._-]", "", plan_id)[:64] or "unknown"
    return f"https://{APPROVAL_ROUTE_HOST}/{APPROVAL_ROUTE_ORG}/{APPROVAL_ROUTE_REPO}/actions?plan={safe_id}"


class AvdSwarmMcpCore:
    """Shared Phase A stdio MCP server core (zero Azure writes, frozen 12-tool allowlist)."""

    def __init__(
        self,
        *,
        repo_root: Path,
        vault_dir: Path | None = None,
        bundle_dir: Path | None = None,
        switch_file: Path | None = None,
        egress_mode: str = "redacted",
        caller_id: str = "interactive-harness",
        prepaid_basic_aux_gb: float = 0.0,
        price_opener: Callable[..., Any] | None = None,
        kql_executor: Callable[[str, dict[str, Any]], Any] | None = None,
        workload_clock: Callable[[], datetime] | None = None,
        shield: Any | None = None,
        workspace_tables: Mapping[str, Any] | None = None,
        run_mode: str = "interactive",
        rehydration_collector: Callable[[str, str, str], None] | None = None,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.vault_dir = vault_dir.resolve() if vault_dir else None
        self.bundle_dir = bundle_dir.resolve() if bundle_dir else None
        self.switch_file = switch_file.resolve() if switch_file else None
        self.caller_id = caller_id
        self.is_person = False  # Mode A stdio ALWAYS treats caller as interactive-harness (isPerson: false)
        self.prepaid_basic_aux_gb = float(prepaid_basic_aux_gb)
        self.price_opener = price_opener
        self.kql_executor = kql_executor
        self.workload_clock = workload_clock
        self.shield = shield
        self.workspace_tables = workspace_tables
        self.run_mode = run_mode
        self.rehydration_collector = rehydration_collector
        self._proposal_lock = threading.Lock()

        self.schemas = ArtifactSchemaRegistry(self.repo_root)
        self.egress = EgressChokepoint(egress_mode=egress_mode, repo_root=self.repo_root)
        self._proposal_timestamps: list[float] = []
        self._session_proposals = 0

        # Startup assertion: verify positive frozen 12-tool allowlist.
        if frozenset(TOOL_SPECS.keys()) != FROZEN_TOOL_ALLOWLIST or len(TOOL_SPECS) != 12:
            raise RuntimeError("Startup check failed: tool registry does not match frozen 12-tool allowlist.")

    def _check_switch(self, *, kind: str, name: str, is_person: bool | None = None) -> tuple[str, bool]:
        pos = read_local_switch_position(self.switch_file)
        eff_person = self.is_person if is_person is None else bool(is_person)
        allowed, preview_only, reason = enforce_switch(pos, kind=kind, name=name, is_person=eff_person)
        if not allowed:
            raise ToolExecutionError(reason, code=-32001)
        return pos, preview_only

    def _load_yaml(self, rel_path: str) -> dict[str, Any]:
        p = self.repo_root / rel_path
        if not p.is_file():
            return {}
        return yaml.safe_load(p.read_text(encoding="utf-8")) or {}

    def _load_kql_catalog(self) -> dict[str, dict[str, Any]]:
        raw = self._load_yaml("catalog/kql/catalog.yml")
        out: dict[str, dict[str, Any]] = {}
        for entry in raw.get("queries") or []:
            if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                out[entry["id"]] = entry
        return out

    def _read_vault_json(self, rel_path: str) -> dict[str, Any] | None:
        if self.vault_dir is None:
            return None
        try:
            text = read_confined_text(self.vault_dir, rel_path)
        except FileNotFoundError:
            return None
        return json.loads(text)

    def _wrap_artifact(
        self,
        *,
        schema_version: str,
        artifact_id: str,
        layer: int,
        payload: dict[str, Any],
        provenance: list[dict[str, str]],
        headline: str,
    ) -> dict[str, Any]:
        envelope: dict[str, Any] = {
            "schemaVersion": schema_version,
            "artifactId": artifact_id,
            "layer": layer,
            "runtimeTier": "local",
            "tokenCost": 0,
            "generatedAtUtc": _utc_now(),
            "provenance": provenance,
            "meta": self.egress.envelope_meta(),
            "redacted": self.egress.egress_mode == "redacted",
            "_untrusted": True,
            "payload": payload,
        }
        self.schemas.validate_envelope(envelope)
        framed_text = self.egress.frame_summary(headline)
        return {
            "content": [{"type": "text", "text": framed_text}],
            "structuredContent": envelope,
            "isError": False,
        }

    def list_tools(self) -> list[dict[str, Any]]:
        self._check_switch(kind="tool", name="tools/list")
        wp_enabled = workload_placement_enabled()
        out: list[dict[str, Any]] = []
        for name in sorted(FROZEN_TOOL_ALLOWLIST):
            if name == "avd_workload_model" and not wp_enabled:
                continue
            spec = TOOL_SPECS[name]
            meta: dict[str, Any] = {
                "category": spec["category"],
                "sideEffects": spec["sideEffects"],
                "schemaVersion": spec["schemaVersion"],
                "ui": {"resourceUri": spec["uiResourceUri"]},
            }
            if name == "avd_workload_model":
                meta["approvable"] = False
                meta["io.avd-ops/approvable"] = False
                meta["io.avd-ops/readOnly"] = {"untrusted": True, "hasApproveButton": False}
            out.append(
                {
                    "name": name,
                    "description": spec["description"],
                    "inputSchema": spec["inputSchema"],
                    "annotations": dict(spec["annotations"]),
                    "_meta": meta,
                }
            )
        return out

    def list_resources(self) -> list[dict[str, Any]]:
        mission_enabled = mission_overview_enabled()
        placement_enabled = workload_placement_enabled()
        return [
            copy.deepcopy(r)
            for r in (*RESOURCE_SPECS, *UI_RESOURCE_SPECS)
            if (mission_enabled or r["uri"] not in _MISSION_RESOURCE_URIS)
            and (placement_enabled or r["uri"] not in _PLACEMENT_RESOURCE_URIS)
        ]

    def _pending_plans_count(self) -> int:
        if self.bundle_dir is None or not self.bundle_dir.is_dir():
            return 0
        return sum(1 for p in self.bundle_dir.iterdir() if p.is_file() and p.name.endswith(".bundle.json"))

    def _scrub_mission_doc(
        self,
        raw_doc: dict[str, Any],
        *,
        mission_id: str | None,
        pending: int,
    ) -> dict[str, Any]:
        raw_payload = raw_doc.get("payload") if isinstance(raw_doc.get("payload"), dict) else raw_doc
        if not isinstance(raw_payload, dict):
            raise ToolExecutionError("Mission overview payload is invalid.", code=-32002)
        closeout = raw_payload.get("closeout") if isinstance(raw_payload.get("closeout"), dict) else {}
        raw_pending = closeout.get("pendingPlansCount", pending)
        safe_pending = (
            raw_pending if isinstance(raw_pending, int) and not isinstance(raw_pending, bool) and raw_pending >= 0 else pending
        )
        raw_layer = raw_doc.get("layer", 1)
        safe_layer = raw_layer if isinstance(raw_layer, int) and not isinstance(raw_layer, bool) else 1
        eff_mid = mission_id if mission_id is not None else (
            raw_payload.get("missionId") if isinstance(raw_payload.get("missionId"), str) else None
        )
        # Never trust pre-marked redacted=True; unconditionally re-scrub and validate.
        return build_mission_overview_envelope(
            egress=self.egress,
            schemas=self.schemas,
            mission_id=eff_mid,
            goal=raw_payload.get("goal") if isinstance(raw_payload.get("goal"), dict) else None,
            attention=raw_payload.get("attention") if isinstance(raw_payload.get("attention"), list) else None,
            threads=raw_payload.get("threads") if isinstance(raw_payload.get("threads"), list) else None,
            specialists=raw_payload.get("specialists") if isinstance(raw_payload.get("specialists"), list) else None,
            trace=raw_payload.get("trace") if isinstance(raw_payload.get("trace"), list) else None,
            closeout_status=str(closeout.get("status") or "completed"),
            cost_status=str(closeout.get("costStatus") or "zero_deterministic"),
            token_cost_usd=closeout.get("tokenCostUsd", 0.0),
            binding_remaining_usd=closeout.get("bindingRemainingUsd"),
            pending_plans_count=safe_pending,
            runtime_tier=str(raw_doc.get("runtimeTier") or "local"),
            layer=safe_layer,
            artifact_id=raw_doc.get("artifactId") if isinstance(raw_doc.get("artifactId"), str) else None,
            generated_at_utc=raw_doc.get("generatedAtUtc") if isinstance(raw_doc.get("generatedAtUtc"), str) else None,
            provenance=raw_doc.get("provenance") if isinstance(raw_doc.get("provenance"), list) else None,
            redacted=False,
            fail_closed_raise=True,
        )

    def _load_mission_overview(self, raw_mission_id: str | None = None) -> dict[str, Any]:
        pending = self._pending_plans_count()
        if raw_mission_id is not None:
            try:
                mission_id = validate_mission_id(raw_mission_id)
            except ValueError as exc:
                raise InputValidationError(f"Invalid missionId in URI: {exc}") from exc
            raw_doc = self._read_vault_json(f"missions/{mission_id}.json")
            if raw_doc is None:
                raise ToolExecutionError(f"Mission {mission_id} not found.", code=-32002)
            return self._scrub_mission_doc(raw_doc, mission_id=mission_id, pending=pending)
        raw_latest = self._read_vault_json("missions/latest.json")
        if raw_latest is not None:
            return self._scrub_mission_doc(raw_latest, mission_id=None, pending=pending)
        switch_pos = read_local_switch_position(self.switch_file)
        return build_demo_mission_overview(
            self.egress,
            self.schemas,
            pending_plans_count=pending,
            switch_position=switch_pos,
            runtime_tier="local",
        )

    def list_prompts(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for name, spec in sorted(PROMPT_SPECS.items()):
            out.append(
                {
                    "name": name,
                    "description": spec["description"],
                    "arguments": [
                        {"name": a["name"], "required": bool(a.get("required", False))}
                        for a in spec["arguments"]
                    ],
                }
            )
        return out

    def get_prompt(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        self._check_switch(kind="prompt", name=name)
        if name not in PROMPT_SPECS:
            raise ToolExecutionError(f"Unknown or excluded prompt {name!r} (/halt is excluded from MCP Prompts).", code=-32602)
        args = {} if arguments is None else arguments
        if not isinstance(args, dict):
            raise InputValidationError("Prompt arguments must be an object.")
        reject_forbidden_input_keys(args)

        spec = PROMPT_SPECS[name]
        allowed_defs = {a["name"]: a for a in spec["arguments"]}
        for a_name, adef in allowed_defs.items():
            if adef.get("required") and a_name not in args:
                raise InputValidationError(f"Prompt {name!r}: missing required argument {a_name!r}")

        for k, v in args.items():
            if k not in allowed_defs:
                raise InputValidationError(f"Prompt {name!r}: unexpected argument {k!r}")
            if not isinstance(v, str):
                raise InputValidationError(f"Prompt {name!r}: argument {k!r} must be a string")
            if "\n" in v or "\r" in v or "\x00" in v:
                raise InputValidationError(f"Prompt {name!r}: argument {k!r} contains forbidden control character")
            adef = allowed_defs[k]
            if "enum" in adef and v not in adef["enum"]:
                raise InputValidationError(f"Prompt {name!r}: argument {k!r} must be one of {adef['enum']!r}")
            if "pattern" in adef and not re.fullmatch(adef["pattern"], v):
                raise InputValidationError(f"Prompt {name!r}: argument {k!r} failed validation pattern")
            if adef.get("rejectWindowsReserved"):
                stem = v.strip().upper().split(".", 1)[0]
                if v.strip().upper() in _WINDOWS_RESERVED_PROMPT_IDS or stem in _WINDOWS_RESERVED_PROMPT_IDS:
                    raise InputValidationError(f"Prompt {name!r}: argument {k!r} uses a reserved Windows name")

        if name == "learn":
            body = _build_learn_checklist(args["lane"], args["source_kind"], args.get("target_id"))
        else:
            arg_summary = ", ".join(f"{k}={args[k]}" for k in sorted(args)) or "default"
            body = f"AVD Workbench prompt /{name} ({arg_summary}). Zero writes; use approved tools."

        max_bytes = int(spec.get("maxBytes", LEARN_PROMPT_MAX_BYTES))
        text = self.egress.frame_summary(body)
        if len(text.encode("utf-8")) > max_bytes:
            raise ToolExecutionError(f"Prompt {name!r} output exceeded {max_bytes} byte cap.", code=-32000)
        return {
            "description": spec["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    def _load_workload_placement_for_ui(self) -> dict[str, Any]:
        if self.vault_dir is not None:
            env = build_workload_placement_envelope(
                {"mode": "estate"},
                egress=self.egress,
                schemas=self.schemas,
                vault_dir=self.vault_dir,
                workload_clock=self.workload_clock,
                runtime_tier="local",
            )
            if env["payload"].get("sourceStatus") != "missing-estate-telemetry":
                return env
        return build_demo_workload_placement(
            self.egress,
            self.schemas,
            runtime_tier="local",
            workload_clock=self.workload_clock,
        )

    def read_resource(self, uri: str, *, caller_tid: str = "", caller_oid: str = "") -> dict[str, Any]:
        _ = (caller_tid, caller_oid)
        self._check_switch(kind="resource", name=uri)
        is_mission_uri = (
            uri == "avd://missions/latest"
            or uri.startswith("avd://missions/")
            or uri == "ui://avd-workbench/mission"
        )
        if is_mission_uri and not mission_overview_enabled():
            raise ToolExecutionError("Mission overview is disabled (AVD_MISSION_OVERVIEW=0).", code=-32002)
        if uri in _PLACEMENT_RESOURCE_URIS and not workload_placement_enabled():
            raise ToolExecutionError("Workload placement is disabled (AVD_WORKLOAD_PLACEMENT=0).", code=-32002)
        if uri.startswith("ui://avd-workbench/"):
            kind = uri[len("ui://avd-workbench/"):].strip("/")
            try:
                if kind == "mission":
                    env = self._load_mission_overview(None)
                elif kind == "placement":
                    env = self._load_workload_placement_for_ui()
                else:
                    env = build_sample_mcp_app_envelope(kind)
                app_res = render_mcp_app_resource(kind, env)
            except CatalogIntegrityError as exc:
                raise ToolExecutionError(str(exc), code=-32001) from exc
            except ValueError as exc:
                raise ToolExecutionError(str(exc), code=-32002) from exc
            return {"contents": [app_res]}
        if uri == "avd://missions/latest":
            envelope = self._load_mission_overview(None)
            raw_json = json.dumps(envelope, sort_keys=True)
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": wrap_untrusted_data(raw_json, egress_mode=self.egress.egress_mode),
                    }
                ]
            }
        if uri.startswith("avd://missions/"):
            raw_mid = uri[len("avd://missions/"):]
            envelope = self._load_mission_overview(raw_mid)
            raw_json = json.dumps(envelope, sort_keys=True)
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": wrap_untrusted_data(raw_json, egress_mode=self.egress.egress_mode),
                    }
                ]
            }
        if uri == "avd://estate/posture":
            res = self._tool_posture_get({"maxRows": 200})
        elif uri == "avd://status/summary":
            res = self._tool_status_get({})
        elif uri == "avd://benchmarks/latest":
            latest = self._read_vault_json("benchmarks/latest.json") or {
                "curveMode": "paired-ab",
                "source": "synthetic",
                "attemptedSteps": 0,
                "completedSteps": 0,
                "costSettled": False,
            }
            res = self._tool_benchmark_compare(latest)
        elif uri.startswith("avd://plans/"):
            plan_id = uri[len("avd://plans/"):]
            if not PLAN_ID_HEX_RE.match(plan_id):
                raise InputValidationError(f"Invalid planId in URI {uri!r}: must be 64 lowercase hex chars.")
            plan_doc = self._read_vault_json(f"plans/{plan_id}.json")
            if plan_doc is None:
                raise ToolExecutionError(f"Plan {plan_id} not found in confined vault.", code=-32002)
            res = self._tool_plan_inspect({"plan": plan_doc})
        elif uri.startswith("avd://brain/decisions/"):
            dec_id = uri[len("avd://brain/decisions/"):]
            if not RESOURCE_ID_RE.match(dec_id):
                raise InputValidationError(f"Invalid decision ID in URI {uri!r}: must match ^[A-Za-z0-9-]{{1,64}}$.")
            res = self._tool_brain_query({"query": dec_id, "limit": 3})
        else:
            raise ToolExecutionError(f"Unknown or unallowlisted resource URI {uri!r}", code=-32002)

        envelope = res["structuredContent"]
        raw_json = json.dumps(envelope, sort_keys=True)
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": wrap_untrusted_data(raw_json, egress_mode=self.egress.egress_mode),
                }
            ]
        }

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        requested_by: str | None = None,
        caller_profile: str | None = None,
        force_preview_only: bool = False,
        run_mode: str | None = None,
        is_person: bool | None = None,
        workspace_tables: Mapping[str, Any] | None = None,
        rehydration_collector: Callable[[str, str, str], None] | None = None,
        shield: Any | None = None,
    ) -> dict[str, Any]:
        # 1. Positive frozen allowlist check BEFORE anything else.
        if tool_name not in FROZEN_TOOL_ALLOWLIST:
            raise ToolExecutionError(
                f"Tool {tool_name!r} is not in the frozen 12-tool allowlist (default deny).",
                code=-32002,
            )
        if tool_name == "avd_workload_model" and not workload_placement_enabled():
            raise ToolExecutionError("Workload placement is disabled (AVD_WORKLOAD_PLACEMENT=0).", code=-32002)
        # 2. Kill-switch check (interactive-harness defaults to isPerson: false).
        position, preview_only = self._check_switch(kind="tool", name=tool_name, is_person=is_person)
        eff_preview_only = bool(preview_only or force_preview_only)
        # 3. Argument schema + recursive forbidden-key check.
        args = arguments if arguments is not None else {}
        if not isinstance(args, dict):
            raise InputValidationError("Tool arguments must be a JSON object.")
        _validate_tool_arguments(tool_name, args)

        handlers: dict[str, Callable[..., dict[str, Any]]] = {
            "avd_posture_get": self._tool_posture_get,
            "avd_blueprint_draft": self._tool_blueprint_draft,
            "avd_plan_inspect": self._tool_plan_inspect,
            "avd_benchmark_compare": self._tool_benchmark_compare,
            "avd_brain_query": self._tool_brain_query,
            "avd_evidence_query": lambda a: self._tool_evidence_query(
                a,
                run_mode=run_mode,
                is_person=is_person,
                workspace_tables=workspace_tables,
                rehydration_collector=rehydration_collector,
                shield=shield,
            ),
            "avd_evidence_query_metered": lambda a: self._tool_evidence_query_metered(
                a,
                workspace_tables=workspace_tables,
            ),
            "avd_propose_change": lambda a: self._tool_propose(
                a,
                action_kind="change-proposal",
                preview_only=eff_preview_only,
                position=position,
                requested_by=requested_by,
            ),
            "avd_propose_playbook_run": lambda a: self._tool_propose(
                a,
                action_kind="playbook-run",
                preview_only=eff_preview_only,
                position=position,
                requested_by=requested_by,
            ),
            "avd_status_get": self._tool_status_get,
            "avd_budget_check": self._tool_budget_check,
            "avd_workload_model": self._tool_workload_model,
        }
        result = handlers[tool_name](args)
        if requested_by is not None:
            meta = result.setdefault("_meta", {})
            if isinstance(meta, dict):
                meta["io.avd-ops/caller"] = {
                    "requestedBy": requested_by,
                    "callerProfile": caller_profile or self.caller_id,
                }
        return result

    def kql_catalog_run(
        self,
        query_id: str,
        *,
        params: Mapping[str, Any] | None = None,
        timespan: str | None = None,
        workspaces: list[str] | None = None,
        max_rows: int | None = None,
        run_mode: str | None = None,
        is_person: bool | None = None,
        workspace_tables: Mapping[str, Any] | None = None,
        rehydration_collector: Callable[[str, str, str], None] | None = None,
        shield: Any | None = None,
    ) -> dict[str, Any]:
        """Internal catalog-only KQL execution path (never exposed as a separate MCP tool)."""
        self._check_switch(kind="tool", name="avd_evidence_query", is_person=is_person)
        args: dict[str, Any] = {"queryId": query_id}
        if params is not None:
            args["params"] = dict(params)
        if timespan is not None:
            args["timespan"] = timespan
        if workspaces is not None:
            args["workspaces"] = list(workspaces)
        if max_rows is not None:
            args["maxRows"] = max_rows
        _validate_tool_arguments("avd_evidence_query", args)
        return self._tool_evidence_query(
            args,
            run_mode=run_mode,
            is_person=is_person,
            workspace_tables=workspace_tables,
            rehydration_collector=rehydration_collector,
            shield=shield,
        )

    def _tool_workload_model(self, args: dict[str, Any]) -> dict[str, Any]:
        try:
            envelope = build_workload_placement_envelope(
                args,
                egress=self.egress,
                schemas=self.schemas,
                vault_dir=self.vault_dir,
                workload_clock=self.workload_clock,
                runtime_tier="local",
            )
        except CatalogIntegrityError as exc:
            raise ToolExecutionError(str(exc), code=-32001) from exc
        payload = envelope["payload"]
        plan = payload.get("plan") if isinstance(payload.get("plan"), dict) else {}
        cohorts = plan.get("cohorts") if isinstance(plan.get("cohorts"), list) else []
        headline = (
            f"Workload placement ({payload.get('mode')}, status={payload.get('sourceStatus')}, "
            f"focus={payload.get('targetFocus')}): {len(cohorts)} surviving cohort(s), L0 read-only."
        )
        framed_text = self.egress.frame_summary(headline)
        return {
            "content": [{"type": "text", "text": framed_text}],
            "structuredContent": envelope,
            "isError": False,
            "_meta": {
                "approvable": False,
                "io.avd-ops/approvable": False,
                "io.avd-ops/readOnly": {
                    "untrusted": True,
                    "hasApproveButton": False,
                },
            },
        }

    # ---------- Tool implementations ----------

    def _tool_posture_get(self, args: dict[str, Any]) -> dict[str, Any]:
        max_rows = min(int(args.get("maxRows", MAX_ROWS_DEFAULT)), MAX_ROWS_DEFAULT)
        raw = self._read_vault_json("estate/posture.json") or {}

        raw_pools = exclude_ghost_traps(list(raw.get("poolSummaries") or []))
        raw_quarantines = exclude_ghost_traps(list(raw.get("activeL1Quarantines") or []))
        raw_drift = exclude_ghost_traps(list(raw.get("driftItems") or []))
        raw_gaps = exclude_ghost_traps(list(raw.get("openGaps") or []))

        truncated = len(raw_pools) > max_rows
        pools_sliced = raw_pools[:max_rows]
        pools_out: list[dict[str, Any]] = []
        for p in pools_sliced:
            pool_entry: dict[str, Any] = {
                "poolRef": str(self.egress.scrub_string(str(p.get("poolRef", "pool-unknown")))),
                "hostCount": int(p.get("hostCount", 0)),
                "healthyCount": int(p.get("healthyCount", 0)),
                "activeSessions": int(p.get("activeSessions", 0)),
                "status": p.get("status", "unknown") if p.get("status") in ("healthy", "degraded", "offline", "unknown") else "unknown",
            }
            hp = p.get("hostPlacement")
            if hp in VALID_HOST_PLACEMENTS:
                pool_entry["hostPlacement"] = hp
            pools_out.append(pool_entry)
        quarantines_out = [
            {
                "hostRef": str(self.egress.scrub_string(str(q.get("hostRef", "host-unknown")))),
                "readOnly": True,
                "revertCountdownSeconds": max(0, min(900, int(q.get("revertCountdownSeconds", 0)))),
                "autoscaleDoubleBillingRisk": bool(q.get("autoscaleDoubleBillingRisk", False)),
                "l3ChecklistRef": str(self.egress.scrub_string(str(q.get("l3ChecklistRef", "l3-checklist")))),
            }
            for q in raw_quarantines
        ]
        meters_in = raw.get("logAnalyticsMeters") if isinstance(raw.get("logAnalyticsMeters"), dict) else {}
        payload: dict[str, Any] = {
            "planes": [
                {
                    "id": str(self.egress.scrub_string(str(x.get("id", "unknown")))),
                    "status": x.get("status", "unknown") if x.get("status") in ("ok", "warn", "drift", "unknown") else "unknown",
                    "gapCount": int(x.get("gapCount", 0)),
                }
                for x in (raw.get("planes") or [])
            ],
            "wafPillars": [
                {
                    "pillar": str(self.egress.scrub_string(str(x.get("pillar", "unknown")))),
                    "status": x.get("status", "unknown") if x.get("status") in ("ok", "warn", "gap", "unknown") else "unknown",
                    "openFindings": int(x.get("openFindings", 0)),
                }
                for x in (raw.get("wafPillars") or [])
            ],
            "poolSummaries": pools_out,
            "poolCount": len(pools_out),
            "driftItems": [
                {
                    "id": str(self.egress.scrub_string(str(d.get("id", "drift")))),
                    "severity": d.get("severity", "info") if d.get("severity") in ("critical", "high", "medium", "low", "info") else "info",
                    "summary": str(self.egress.scrub_string(str(d.get("summary", ""))))[:512],
                }
                for d in raw_drift
            ],
            "openGaps": [
                {
                    "factId": str(self.egress.scrub_string(str(g.get("factId", "gap")))),
                    "status": g.get("status", "unknown") if g.get("status") in ("open", "blocked", "unknown") else "unknown",
                    "summary": str(self.egress.scrub_string(str(g.get("summary", ""))))[:512],
                }
                for g in raw_gaps
            ],
            "activeL1Quarantines": quarantines_out,
            "quarantineCount": len(quarantines_out),
            "logAnalyticsMeters": {
                "dailyQuotaGb": float(meters_in.get("dailyQuotaGb", 0.05)),
                "billingAccountPaygGb": meters_in.get("billingAccountPaygGb", "unknown"),
                "estimatedBillableIngestionGb": float(meters_in.get("estimatedBillableIngestionGb", 0.0)),
                "paidScanGb": float(meters_in.get("paidScanGb", 0.0)),
                "retentionCostUsd": meters_in.get("retentionCostUsd", "unknown"),
                "exportCostUsd": meters_in.get("exportCostUsd", "unknown"),
                "alertCostUsd": meters_in.get("alertCostUsd", "unknown"),
                "overQuotaDetected": bool(meters_in.get("overQuotaDetected", False)),
            },
            "truncated": truncated,
        }
        raw_az_local = raw.get("azureLocal")
        if isinstance(raw_az_local, dict):
            payload["azureLocal"] = {
                "clusters": _clamp_nonneg_int(raw_az_local.get("clusters", 0)),
                "clustersRegistered23h2Plus": _clamp_nonneg_int(raw_az_local.get("clustersRegistered23h2Plus", 0)),
                "customLocations": _clamp_nonneg_int(raw_az_local.get("customLocations", 0)),
                "vmInstances": _clamp_nonneg_int(raw_az_local.get("vmInstances", 0)),
                "connectedMachineAgentConnected": _clamp_nonneg_int(raw_az_local.get("connectedMachineAgentConnected", 0)),
            }
        has_hybrid_pool = any(p.get("hostPlacement") == "avd-hybrid" for p in pools_out)
        if raw.get("hybridIdleSpendWarning") is True or has_hybrid_pool:
            payload["hybridIdleSpendWarning"] = True
        elif raw.get("hybridIdleSpendWarning") is False:
            payload["hybridIdleSpendWarning"] = False
        return self._wrap_artifact(
            schema_version="estate-posture/v1",
            artifact_id="art-posture-local",
            layer=0,
            payload=payload,
            provenance=[{"source": "redacted-vault" if self.vault_dir else "empty-local", "ref": "estate/posture.json", "sha256Prefix": _sha256_prefix(json.dumps(payload, sort_keys=True))}],
            headline=f"Estate posture: {len(pools_out)} pool(s), {len(quarantines_out)} read-only L1 quarantine(s), {len(payload['driftItems'])} drift item(s).",
        )

    def _load_byo_contract_data(self) -> dict[str, Any]:
        contract_path = self.repo_root / "buddy" / "app" / "deploy" / "deploy-contract.json"
        if contract_path.is_file():
            try:
                raw_contract = json.loads(contract_path.read_text(encoding="utf-8"))
                handoff = raw_contract.get("byoDeployerHandoff")
                learn_links = raw_contract.get("learnLinks")
                if (
                    isinstance(handoff, dict)
                    and isinstance(learn_links, list)
                    and isinstance(handoff.get("billingDisclosures"), list)
                    and isinstance(handoff.get("teardownDisclosures"), list)
                    and isinstance(handoff.get("arcOnboardingChecklist"), list)
                ):
                    return {
                        "learnLinks": copy.deepcopy(learn_links),
                        "billingDisclosures": copy.deepcopy(handoff["billingDisclosures"]),
                        "teardownDisclosures": copy.deepcopy(handoff["teardownDisclosures"]),
                        "arcOnboardingChecklist": copy.deepcopy(handoff["arcOnboardingChecklist"]),
                    }
            except (OSError, ValueError):
                pass
        return copy.deepcopy(_STATIC_BYO_CONTRACT_FALLBACK)

    def _tool_blueprint_draft(self, args: dict[str, Any]) -> dict[str, Any]:
        explicit_raw = args.get("hostPlacement")
        explicit_placement = str(explicit_raw).strip().lower() if explicit_raw is not None else None
        pst_raw = str(args.get("profileStorageType") or "").strip()
        pst = "azure-files" if pst_raw in ("azureFiles", "azurefiles") else pst_raw

        if explicit_placement == "azure" and pst == "local-smb":
            raise InputValidationError(
                "profileStorageType 'local-smb' is incompatible with hostPlacement 'azure' (FederalAVD v1 requires Azure Files or ANF)."
            )

        is_byo = explicit_placement in ("azure-local", "avd-hybrid", "mixed") or (
            explicit_placement is None and pst == "local-smb"
        )
        if is_byo:
            placement = explicit_placement or "azure-local"
            connectivity = str(args.get("connectivity") or "connected").strip()
            if connectivity == "disconnected":
                raise InputValidationError(
                    "connectivity 'disconnected' (L3 disconnected Azure Local) is unsupported (fail closed)."
                )
            cloud_env = str(args.get("cloudEnvironment") or "commercial").strip()
            if cloud_env not in ("commercial", "usgov"):
                raise InputValidationError(
                    f"cloudEnvironment {cloud_env!r} is unsupported for BYO handoff (allowed: 'commercial', 'usgov')."
                )
            estate = str(args.get("estate") or "est-local0000").strip()
            answered_on = str(args.get("answeredOn") or datetime.now(UTC).strftime("%Y-%m-%d")).strip()
            identity_constraints = str(args.get("identityConstraints") or "undecided").strip()
            effective_pst = pst if pst else ("local-smb" if placement == "azure-local" else "azure-files")
            reason_code = {
                "azure-local": "azure-local-byo-required",
                "avd-hybrid": "avd-hybrid-byo-required",
                "mixed": "mixed-placement-byo-required",
            }[placement]
            reason_map = {
                "azure-local": "Azure Local host placement uses BYO deployer handoff; FederalAVD ARM templates target Azure IaaS only.",
                "avd-hybrid": "AVD Hybrid (Azure Arc) host placement uses BYO deployer handoff; external hypervisor or cloud schedules own 24/7 idle-cost control.",
                "mixed": "Mixed host placement uses BYO deployer handoff until pools are split into homogeneous Azure and non-Azure placements.",
            }
            byo_data = self._load_byo_contract_data()
            byo_payload: dict[str, Any] = {
                "schema": "byo-deployer-handoff/v1",
                "deployerContract": "none",
                "estate": estate,
                "answeredOn": answered_on,
                "hostPlacement": placement,
                "cloud": cloud_env,
                "connectivity": connectivity,
                "identityConstraints": identity_constraints,
                "profileStorageType": effective_pst,
                "reasonCode": reason_code,
                "reason": reason_map[placement],
                "interrogation": {
                    "ruleSetSha256": f"sha256:{'0' * 64}",
                    "designFingerprint": f"sha256:{'0' * 64}",
                    "status": "aligned",
                    "costGuardOutcome": "unknown",
                },
                "learnLinks": byo_data["learnLinks"],
                "billingDisclosures": byo_data["billingDisclosures"],
                "teardownDisclosures": byo_data["teardownDisclosures"],
                "arcOnboardingChecklist": byo_data["arcOnboardingChecklist"],
                "redactionStatus": "public-redacted",
            }
            byo_sha = hashlib.sha256(json.dumps(byo_payload, sort_keys=True).encode("utf-8")).hexdigest()
            return self._wrap_artifact(
                schema_version="byo-blueprint/v1",
                artifact_id=f"art-byo-{byo_sha[:8]}",
                layer=0,
                payload=byo_payload,
                provenance=[{"source": "byo-blueprint-handoff", "ref": f"{placement}:{cloud_env}", "sha256Prefix": byo_sha[:12]}],
                headline=f"BYO deployer handoff ({placement}, {cloud_env}): deployerContract=none, zero automated Bicep/HCL emission.",
            )

        if "parametersFilePath" not in args or "parameters" not in args:
            raise InputValidationError(
                "avd_blueprint_draft: Azure path requires 'parametersFilePath' and 'parameters'."
            )
        target_path = _validate_pr_parameters_path(str(args["parametersFilePath"]))
        raw_params = args["parameters"]
        if not isinstance(raw_params, dict):
            raise InputValidationError("avd_blueprint_draft: 'parameters' must be a JSON object.")
        _validate_inert_parameters(raw_params)

        policy = self._load_yaml("governance/policy.yml")
        budget_gate = policy.get("budgetGate") or {}
        per_run_cap = float(budget_gate.get("perRunCapUsd", 20.0))
        monthly_cap = float(budget_gate.get("monthlyCapUsd", 150.0))
        cloud_env = str(args.get("cloudEnvironment") or "commercial")
        sku = str(args.get("skuName") or "").strip()
        region = str(args.get("region") or "eastus2").strip().lower()
        if sku and not ARM_SKU_RE.match(sku):
            raise InputValidationError(f"avd_blueprint_draft: invalid ARM skuName {sku!r}")
        if not ARM_REGION_RE.match(region):
            raise InputValidationError(f"avd_blueprint_draft: invalid ARM region {region!r}")
        hours_day = float(args.get("hoursPerDay", 8.0))
        vm_count = int(args.get("vmCount", 1))
        target_repo = str(args.get("targetRepo") or "avd-ops/FederalAVD")

        unpriced: list[str] = []
        pricing_basis = "unknown"
        daily_burn = 0.0
        ttl_min = 60
        if sku:
            try:
                price_info = fetch_azure_retail_price(sku, region, opener=self.price_opener)
                if price_info["unitPrice"] is not None:
                    daily_burn = round(float(price_info["unitPrice"]) * hours_day * vm_count, 2)
                    pricing_basis = price_info["pricingBasis"]
                    ttl_min = max(1, min(60, int(price_info["ttlMinutes"] or 60)))
                else:
                    unpriced.append(f"{sku}@{region}")
            except (OSError, ValueError, RuntimeError):
                unpriced.append(f"{sku}@{region}")
        else:
            unpriced.append("skuName-not-supplied")

        clean_params = self.egress.filter_and_scrub(raw_params)
        content_json = json.dumps({"parameters": clean_params}, indent=2, sort_keys=True) + "\n"
        content_sha = hashlib.sha256(content_json.encode("utf-8")).hexdigest()
        cloud_status = "supported" if cloud_env == "commercial" else "unverified"

        payload = {
            "deployerContract": "federalavd-handoff/v1",
            "targetRepo": self.egress.scrub_string(target_repo)[:128],
            "cloudEnvironment": cloud_env,
            "parametersJson": clean_params,
            "parametersFilePath": target_path,
            "pricingBasis": pricing_basis,
            "pricedAtUtc": _utc_now(),
            "priceTtlMinutes": ttl_min,
            "writtenCostEstimateUsd": daily_burn,
            "dailyBurnUsd": daily_burn,
            "perRunCapUsd": per_run_cap,
            "monthlyCapUsd": monthly_cap,
            "unpricedLines": unpriced,
            "standingMetersWarning": [
                "Deallocated OS disks, Private Endpoints, NAT Gateway, and Bastion bill until deleted.",
                "Verify pricing against EA/MCA/sovereign rates before approving go batch.",
            ],
            "cloudCapabilityStatus": cloud_status,
            "exportModes": ["parameters-json", "draft-pr-inline"],
            "prBundle": {
                "draftOnly": True,
                "targetPath": target_path,
                "allowedPrefix": "parameters/**/*.parameters.json",
                "contentSha256": content_sha,
                "contentJson": content_json[:32768],
            },
        }
        return self._wrap_artifact(
            schema_version="deploy-blueprint/v1",
            artifact_id=f"art-bp-{content_sha[:8]}",
            layer=0,
            payload=payload,
            provenance=[{"source": "blueprint-draft", "ref": target_path, "sha256Prefix": content_sha[:12]}],
            headline=f"Blueprint draft validated: {target_path} (basis: {pricing_basis}, daily burn: ${daily_burn:.2f}, draft-only).",
        )

    def _build_plan_payload(
        self,
        plan: dict[str, Any],
        *,
        action_kind: str,
        approvable: bool,
        preview_only: bool,
        persisted: bool,
        bundle_path: str | None = None,
    ) -> dict[str, Any]:
        checked = gate_apply.check_plan(plan, root=self.repo_root)
        full_hash = str(checked["planHash"])
        state = plan.get("preconditionState") if isinstance(plan.get("preconditionState"), dict) else {}
        preconds: list[dict[str, Any]] = []
        if action_kind == "host-action" or checked["action"] in gate_apply.HOST_ACTIONS:
            for key in ("allowNewSession", "heartbeatFresh", "powerLocked", "scalingExcluded", "serviceHealthClear"):
                if key not in state:
                    preconds.append({"name": key, "status": "unknown", "blocking": True})
                else:
                    ok = (state[key] is False) if key in ("powerLocked", "scalingExcluded") else (state[key] is True)
                    preconds.append({"name": key, "status": "pass" if ok else "fail", "blocking": not ok})
        else:
            preconds.append(
                {
                    "name": "governanceGate",
                    "status": "pass" if checked["status"] == "ready" else "fail",
                    "blocking": checked["status"] != "ready",
                }
            )

        status_val = "preview" if preview_only else str(checked["status"])
        return {
            "planId": self.egress.scrub_string(str(checked["planId"]))[:128],
            "fullPlanHash64": full_hash,
            "actionId": self.egress.scrub_string(str(checked["action"]))[:128],
            "actionKind": action_kind,
            "autonomyTier": "L2",
            "gateStatus": status_val,
            "approvable": approvable,
            "previewOnly": preview_only,
            "persisted": persisted,
            "passedCount": int(checked["passedCount"]),
            "failedCount": int(checked["failedCount"]),
            "reasons": [self.egress.scrub_string(str(r))[:512] for r in (checked.get("reasons") or [])],
            "preconditions": preconds,
            "blastRadius": self.egress.scrub_string(str(plan.get("blastRadius") or "single-host"))[:128],
            "writtenCostEstimateUsd": plan.get("writtenCostEstimateUsd", "unknown"),
            "pricedAtUtc": plan.get("pricedAtUtc") if isinstance(plan.get("pricedAtUtc"), str) and ISO_UTC_RE.match(plan["pricedAtUtc"]) else None,
            "priceTtlMinutes": int(plan["priceTtlMinutes"]) if isinstance(plan.get("priceTtlMinutes"), int) else None,
            "approvalRoute": _build_approval_route(str(checked["planId"])),
            "rollback": self.egress.scrub_string(json.dumps(plan.get("rollback") or "explicit-rollback-required"))[:512],
            "why": self.egress.filter_and_scrub(plan.get("why") if isinstance(plan.get("why"), dict) else {}),
            "bundlePath": bundle_path,
        }

    def _build_plan_oversight(self, plan: dict[str, Any]) -> dict[str, Any]:
        try:
            raw = gate_oversight.evaluate_oversight(plan, root=self.repo_root)
            raw_scores = raw.get("scores") if isinstance(raw.get("scores"), dict) else {}
            scores = {
                str(k): int(v)
                for k, v in raw_scores.items()
                if not isinstance(v, bool) and isinstance(v, int) and 0 <= v <= 3
            }
            level = str(raw.get("level") or "L2")
            if level not in ("L0", "L1", "L2", "L3"):
                level = "L2"
            ceiling = str(raw.get("ceilingLevel") or "L2")
            if ceiling not in ("L0", "L2", "L3"):
                ceiling = "L2"
            return {
                "level": level,
                "ceilingLevel": ceiling,
                "promotionEligible": bool(raw.get("promotionEligible", False)),
                "scores": scores,
                "overriddenFactors": [str(f) for f in (raw.get("overriddenFactors") or [])],
                "reasons": [self.egress.scrub_string(str(r))[:256] for r in (raw.get("reasons") or [])],
            }
        except (KeyError, TypeError, ValueError, OSError, RuntimeError, yaml.YAMLError):
            return {
                "level": "L2",
                "ceilingLevel": "L2",
                "promotionEligible": False,
                "scores": {f: 2 for f in gate_oversight.FACTORS},
                "overriddenFactors": [],
                "reasons": ["oversight-eval-fallback"],
            }

    def _tool_plan_inspect(self, args: dict[str, Any]) -> dict[str, Any]:
        plan = args["plan"]
        kind = "host-action" if str(plan.get("action") or "") in gate_apply.HOST_ACTIONS else "change-proposal"
        payload = self._build_plan_payload(
            plan, action_kind=kind, approvable=False, preview_only=False, persisted=False
        )
        full_hash = str(payload["fullPlanHash64"])
        payload["oversight"] = self._build_plan_oversight(plan)
        payload["stateDiff"] = build_plan_state_diff(
            plan, full_hash, self.egress, self.egress.verdict_phrases
        )
        wrapped = self._wrap_artifact(
            schema_version="plan-gate-inspector/v1",
            artifact_id=f"art-plan-{full_hash[:8]}",
            layer=0,
            payload=payload,
            provenance=[{"source": "gate-check", "ref": payload["planId"], "sha256Prefix": full_hash[:12]}],
            headline=f"Plan {payload['planId']} inspected: status={payload['gateStatus']}, hash={full_hash[:12]}..., L2 out-of-band.",
        )
        self.schemas.validate_envelope(wrapped["structuredContent"])
        return wrapped

    def _tool_propose(
        self,
        args: dict[str, Any],
        *,
        action_kind: str,
        preview_only: bool,
        position: str,
        requested_by: str | None = None,
    ) -> dict[str, Any]:
        if action_kind == "playbook-run" and self.caller_id == "sre-agent":
            raise ToolExecutionError("sre-agent is barred from avd_propose_playbook_run (spec.md:124).", code=-32002)

        plan = args["plan"]
        state = (
            plan.get("preconditionState")
            if isinstance(plan, dict) and isinstance(plan.get("preconditionState"), dict)
            else None
        )
        placement_errs = gate_apply.placement_refusals(plan, state=state)
        # Force approvable: false in stdio Mode A; never persisted under halt-actions or placement refusal.
        bundle_path_str: str | None = None
        persisted = False
        payload = self._build_plan_payload(
            plan,
            action_kind=action_kind,
            approvable=False,
            preview_only=preview_only,
            persisted=False,
            bundle_path=None,
        )

        if placement_errs:
            if not preview_only:
                with self._proposal_lock:
                    now = time.monotonic()
                    self._proposal_timestamps = [ts for ts in self._proposal_timestamps if now - ts < 3600.0]
                    if (
                        len(self._proposal_timestamps) >= MAX_PLANS_PER_HOUR
                        or self._session_proposals >= MAX_SESSION_PROPOSALS
                    ):
                        raise ToolExecutionError(
                            f"Proposal rate cap reached (maxPlansPerHour={MAX_PLANS_PER_HOUR}, per-session={MAX_SESSION_PROPOSALS}).",
                            code=-32005,
                        )
            payload["gateStatus"] = "refused"
            payload["persisted"] = False
            payload["approvable"] = False
            payload["bundlePath"] = None
            note = "refused by placement guardrail (not persisted)"
        else:
            if not preview_only and position == "run":
                with self._proposal_lock:
                    now = time.monotonic()
                    self._proposal_timestamps = [ts for ts in self._proposal_timestamps if now - ts < 3600.0]
                    if (
                        len(self._proposal_timestamps) >= MAX_PLANS_PER_HOUR
                        or self._session_proposals >= MAX_SESSION_PROPOSALS
                    ):
                        raise ToolExecutionError(
                            f"Proposal rate cap reached (maxPlansPerHour={MAX_PLANS_PER_HOUR}, per-session={MAX_SESSION_PROPOSALS}).",
                            code=-32005,
                        )
                    if self.bundle_dir is not None:
                        rel = f"{payload['fullPlanHash64']}.bundle.json"
                        bundle_doc: dict[str, Any] = {
                            "schema": "avd-swarm-local-bundle/v1",
                            "planId": str(plan.get("planId") or "unknown"),
                            "fullPlanHash64": payload["fullPlanHash64"],
                            "approvable": False,
                            "approvedByLocalCli": False,
                            "actionKind": action_kind,
                            "createdAtUtc": _utc_now(),
                            "plan": plan,
                        }
                        if requested_by is not None:
                            bundle_doc["requestedBy"] = requested_by
                        try:
                            written = write_confined_exclusive(
                                self.bundle_dir,
                                rel,
                                (json.dumps(bundle_doc, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                            )
                        except FileExistsError as exc:
                            raise ToolExecutionError(
                                f"Proposal bundle already exists for plan {payload['fullPlanHash64']}.",
                                code=-32000,
                            ) from exc
                        persisted = True
                        bundle_path_str = written.name
                        payload["persisted"] = True
                        payload["bundlePath"] = bundle_path_str
                    self._proposal_timestamps.append(now)
                    self._session_proposals += 1

            note = "preview only (halt-actions, not persisted)" if preview_only else "approvable: false until CLI approve-local"
        return self._wrap_artifact(
            schema_version="plan-gate-inspector/v1",
            artifact_id=f"art-prop-{payload['fullPlanHash64'][:8]}",
            layer=2,
            payload=payload,
            provenance=[{"source": "local-bundle" if persisted else "proposal-preview", "ref": payload["planId"], "sha256Prefix": payload["fullPlanHash64"][:12]}],
            headline=f"Proposal {payload['planId']} ({action_kind}): {note}, hash={payload['fullPlanHash64'][:12]}...",
        )

    def _tool_benchmark_compare(self, args: dict[str, Any]) -> dict[str, Any]:
        payload = evaluate_benchmark(args)
        digest = _sha256_prefix(json.dumps(payload, sort_keys=True))
        return self._wrap_artifact(
            schema_version="benchmark-optimize/v1",
            artifact_id=f"art-bench-{digest[:8]}",
            layer=0,
            payload=payload,
            provenance=[{"source": "decision-0041-eval", "ref": payload["curveMode"], "sha256Prefix": digest}],
            headline=f"Benchmark ({payload['curveMode']}): verdict={payload['verdict']}, completion={payload['taskCompletionRatePct']}%, censored={payload['censored']}.",
        )

    def _tool_brain_query(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_query = str(args["query"]).strip()
        limit = max(1, min(20, int(args.get("limit", 5))))
        tokens = [
            t
            for t in re.findall(r"[a-zA-Z0-9_-]{2,}", raw_query.lower())
            if t not in {"the", "and", "for", "how", "why", "what", "is", "are"}
        ]
        db_path = self.repo_root / "buddy" / "brain-index.sqlite"
        pinned_sha = "0000000"
        results: list[dict[str, str]] = []
        total_matches = 0
        truncated = False

        if tokens and db_path.is_file():
            fts_query = " OR ".join(f'"{t}"' for t in tokens[:8])
            conn = sqlite3.connect(f"file:{db_path.resolve().as_posix()}?mode=ro", uri=True)
            deadline = time.monotonic() + FTS_TIMEOUT_S
            conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 1000)
            try:
                try:
                    row = conn.execute("SELECT value FROM meta WHERE key = 'pinned_sha'").fetchone()
                    if row and row[0]:
                        pinned_sha = str(row[0])[:40]
                except sqlite3.Error:
                    pass
                rows = conn.execute(
                    "SELECT doc_id, title, source, summary, learn_url FROM docs_fts WHERE docs_fts MATCH ? ORDER BY rank LIMIT ?",
                    (fts_query, limit + 1),
                ).fetchall()
                total_matches = len(rows)
                if len(rows) > limit:
                    truncated = True
                    rows = rows[:limit]
                total_bytes = 0
                for doc_id, title, source, summary, learn_url in rows:
                    clean_sum = self.egress.scrub_string(str(summary or ""))[:2048]
                    if total_bytes + len(clean_sum.encode("utf-8")) > MAX_BYTES_DEFAULT:
                        truncated = True
                        break
                    total_bytes += len(clean_sum.encode("utf-8"))
                    results.append(
                        {
                            "docId": str(doc_id)[:256],
                            "title": self.egress.scrub_string(str(title or ""))[:256],
                            "source": str(source or "unknown")[:64],
                            "summary": clean_sum,
                            "learnUrl": str(learn_url or "")[:512],
                        }
                    )
            finally:
                conn.close()

        payload = {
            "query": self.egress.scrub_string(raw_query)[:256],
            "pinnedSha": pinned_sha,
            "totalMatches": total_matches,
            "returnedCount": len(results),
            "truncated": truncated,
            "results": results,
        }
        return self._wrap_artifact(
            schema_version="second-brain-lineage/v1",
            artifact_id="art-brain-query",
            layer=0,
            payload=payload,
            provenance=[{"source": "brain-fts5", "ref": f"sha:{pinned_sha[:7]}", "sha256Prefix": _sha256_prefix(raw_query)}],
            headline=f"Second Brain search: {len(results)} result(s) (pinned @{pinned_sha[:7]}).",
        )

    @staticmethod
    def _is_adr0082_monitoring_query(query_id: str, entry: Mapping[str, Any], args: Mapping[str, Any]) -> bool:
        return (
            query_id in _ADR0082_MONITORING_QUERY_IDS
            or "singleUser" in entry
            or "upstreamSha" in entry
            or "allowedParams" in entry
            or "params" in args
            or "timespan" in args
            or "workspaces" in args
        )

    @staticmethod
    def _run_coro_sync(coro: Any) -> Any:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, coro).result()

    def _apply_telemetry_egress(
        self,
        entry: Mapping[str, Any],
        rows: list[dict[str, Any]],
        *,
        rehydration_collector: Callable[[str, str, str], None] | None,
    ) -> list[dict[str, Any]]:
        tables = [str(t) for t in (entry.get("tables") or []) if isinstance(t, str)]
        policy_tables = [t for t in tables if t in TABLE_COLUMN_POLICIES]
        allow_event_fields = entry.get("allowlistedEventFields") if isinstance(entry.get("allowlistedEventFields"), list) else None
        if not policy_tables:
            return [self.egress.filter_and_scrub(r) for r in rows]
        if len(policy_tables) == 1:
            return self.egress.filter_and_pseudonymize_rows(
                policy_tables[0],
                rows,
                allowlisted_event_fields=allow_event_fields,
                rehydration_collector=rehydration_collector,
            )
        out: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            row_keys = set(row.keys())
            best_table = max(
                policy_tables,
                key=lambda tbl: len(row_keys & set(TABLE_COLUMN_POLICIES[tbl].keys())),
            )
            cleaned = self.egress.filter_and_pseudonymize_rows(
                best_table,
                [row],
                allowlisted_event_fields=allow_event_fields,
                rehydration_collector=rehydration_collector,
            )
            out.extend(cleaned)
        return out

    def _tool_evidence_query(
        self,
        args: dict[str, Any],
        *,
        run_mode: str | None = None,
        is_person: bool | None = None,
        workspace_tables: Mapping[str, Any] | None = None,
        rehydration_collector: Callable[[str, str, str], None] | None = None,
        shield: Any | None = None,
    ) -> dict[str, Any]:
        raw_params = args.get("params") if isinstance(args.get("params"), dict) else None
        scrubbed_args = scrub_operator_args(args)
        query_id = str(scrubbed_args["queryId"]).strip()
        catalog = self._load_kql_catalog()
        entry = catalog.get(query_id)
        if entry is None:
            raise ToolExecutionError(f"KQL queryId {query_id!r} is not in catalog/kql/catalog.yml.", code=-32002)
        # Fail closed if metadata is missing.
        for req_meta in ("file", "tablePlan", "maxTimespan", "rowCap", "maxScanGb"):
            if req_meta not in entry:
                raise ToolExecutionError(
                    f"KQL queryId {query_id!r} missing required metadata {req_meta!r} (fail closed).",
                    code=-32002,
                )

        is_monitoring = self._is_adr0082_monitoring_query(query_id, entry, scrubbed_args)
        if is_monitoring and not is_monitoring_triage_enabled():
            raise ToolExecutionError(
                "monitoring-triage-disabled: AVD_MONITORING_TRIAGE is disabled.",
                code=-32002,
            )

        eff_run_mode = str(run_mode if run_mode is not None else self.run_mode).strip().lower() or "interactive"
        eff_is_person = self.is_person if is_person is None else bool(is_person)
        eff_single_user = bool(entry.get("singleUser", False)) or (
            raw_params is not None and ("UserPrincipalName" in raw_params or "UserAlias" in raw_params)
        )
        gate_ok, gate_reason = check_monitoring_triage_gate(
            switch_file=self.switch_file,
            env=None if is_monitoring else {},
            is_person=eff_is_person,
            allow_read_only_card=(not is_monitoring and eff_is_person),
            single_user=eff_single_user,
            run_mode=eff_run_mode,
        )
        if not gate_ok:
            code = -32001 if gate_reason.startswith("kill-switch:") else -32002
            raise ToolExecutionError(gate_reason, code=code)

        eff_workspace_tables = workspace_tables if workspace_tables is not None else self.workspace_tables
        plan_allowed, plan_reason = check_table_plan_allowed(
            entry,
            workspace_tables=eff_workspace_tables,
            metered_explicit=False,
        )
        if not plan_allowed:
            raise ToolExecutionError(
                f"KQL queryId {query_id!r} refused: {plan_reason}",
                code=-32002,
            )

        # Validate KQL parameters and LA REST v1 request payload prior to submission.
        rel_file = str(entry.get("file") or "").strip()
        kql_path = (self.repo_root / "catalog" / "kql" / rel_file).resolve()
        if not kql_path.is_file():
            raise ToolExecutionError(f"Catalog KQL file missing for {query_id!r} (fail closed).", code=-32002)
        kql_text = kql_path.read_text(encoding="utf-8")
        try:
            validated_params = validate_kql_params(raw_params, entry)
            rendered_kql = render_catalog_kql(entry, kql_text, params=validated_params)
            la_request = {
                "query": rendered_kql,
                "timespan": str(scrubbed_args.get("timespan") or entry["maxTimespan"]),
                "workspaces": list(scrubbed_args.get("workspaces") or ["default-workspace"]),
            }
            validate_la_rest_request(la_request, entry, kql_text=kql_text, params=validated_params)
        except KqlValidationError as exc:
            raise InputValidationError(str(exc)) from exc

        row_cap = min(int(scrubbed_args.get("maxRows", entry["rowCap"])), int(entry["rowCap"]))
        timed_out = False
        scan_gb: float | None = None
        rows_raw: list[dict[str, Any]] = []
        if self.kql_executor is not None:
            exec_res = self.kql_executor(query_id, entry)
            if isinstance(exec_res, dict):
                rows_raw = list(exec_res.get("rows") or [])
                timed_out = bool(exec_res.get("timedOut", False))
                raw_scan = exec_res.get("scanGb")
                scan_gb = float(raw_scan) if isinstance(raw_scan, (int, float)) and not isinstance(raw_scan, bool) else None
                exec_ws_tables = exec_res.get("workspaceTables")
                if exec_ws_tables is not None:
                    ws_ok, ws_reason = check_table_plan_allowed(
                        entry,
                        workspace_tables=exec_ws_tables,
                        metered_explicit=False,
                    )
                    if not ws_ok:
                        raise ToolExecutionError(f"KQL queryId {query_id!r} refused: {ws_reason}", code=-32002)
            else:
                rows_raw = list(exec_res or [])

        rows_non_canary, ghost_excluded_count = exclude_ghost_traps_with_count(rows_raw)
        rows_capped, truncated = enforce_query_caps(
            rows_non_canary,
            row_cap=row_cap,
            timed_out=timed_out,
            scan_gb=scan_gb,
            max_scan_gb=float(entry["maxScanGb"]),
        )
        # Only interactive authenticated human callers may populate volatile server-memory re-hydration.
        eff_collector = (
            (rehydration_collector if rehydration_collector is not None else self.rehydration_collector)
            if (eff_is_person and eff_run_mode not in ASYNC_RUN_MODES)
            else None
        )
        rows_final = self._apply_telemetry_egress(entry, rows_capped, rehydration_collector=eff_collector)
        cols = sorted({k for r in rows_final if isinstance(r, dict) for k in r})

        snippets_out: list[dict[str, Any]] = []
        if "snippet" in scrubbed_args and "templateSha256" in scrubbed_args:
            allow_data = self._load_yaml("catalog/snippets/allowlist.yml")
            allow_shas = {str(s.get("sha256", "")).lower() for s in (allow_data.get("snippets") or []) if isinstance(s, dict)}
            snippets_out.append(verify_f1_snippet(str(scrubbed_args["snippet"]), str(scrubbed_args["templateSha256"]), allow_shas))

        query_status = "executed" if self.kql_executor else "dry-run"
        plan_draft: dict[str, Any] | None = None
        shield_meta: dict[str, Any] | None = None
        eff_shield = shield if shield is not None else self.shield
        headline = f"Evidence query {query_id} (analytics): {len(rows_final)} row(s), status={query_status}."

        if eff_shield is not None and hasattr(eff_shield, "scan_with_deterministic_fallback"):
            serialized_rows = json.dumps(rows_final, sort_keys=True)
            shield_res = self._run_coro_sync(
                eff_shield.scan_with_deterministic_fallback(
                    serialized_rows,
                    agent="monitoring",
                    tool="avd_evidence_query",
                    lane="monitoring",
                    mode="enforce",
                )
            )
            shield_meta = {
                "allowed": bool(shield_res.get("allowed")),
                "mode": "enforce",
                "fallbackToDeterministicCard": bool(shield_res.get("fallback_to_deterministic_card")),
                "zeroLlmTokens": bool(shield_res.get("zero_llm_tokens")),
                "reason": str(shield_res.get("reason") or "ok"),
                "recordsBilled": int(shield_res.get("recordsBilled") or 0),
                "ghostTrapExcludedCount": ghost_excluded_count,
            }
            if not shield_res.get("allowed"):
                rows_final = []
                cols = []
                query_status = "refused"
                withheld_stub = str(shield_res.get("withheldStub") or "[withheld: not scanned]")
                plan_draft = {
                    "fallbackToDeterministicCard": True,
                    "zeroLlmTokens": True,
                    "shieldReason": str(shield_res.get("reason") or "shield-fail-closed"),
                    "withheldStub": withheld_stub,
                    "ghostTrapExcludedCount": ghost_excluded_count,
                }
                headline = f"Evidence query {query_id}: {withheld_stub} (deterministic fallback, 0 LLM tokens)."

        payload = {
            "queries": [
                {
                    "kqlId": query_id,
                    "tablePlan": "analytics",
                    "status": query_status,
                    "estimatedScanGb": float(entry["maxScanGb"]),
                    "maxTimespan": str(entry["maxTimespan"]),
                    "rowCap": int(entry["rowCap"]),
                    "columns": cols,
                    "rows": rows_final,
                    "rowCount": len(rows_final),
                    "truncated": truncated,
                    "planDraft": plan_draft,
                }
            ],
            "logAnalyticsCap": {"prepaidBasicAuxGb": self.prepaid_basic_aux_gb, "analyticsDailyQuotaGb": 0.05},
            "probes": [],
            "snippets": snippets_out,
        }
        wrapped = self._wrap_artifact(
            schema_version="evidence-console/v1",
            artifact_id=f"art-kql-{_sha256_prefix(query_id)[:8]}",
            layer=0,
            payload=payload,
            provenance=[{"source": "kql-catalog", "ref": query_id, "sha256Prefix": _sha256_prefix(query_id)}],
            headline=headline,
        )
        if shield_meta is not None:
            wrapped.setdefault("_meta", {})["monitoringShield"] = shield_meta
        return wrapped

    def _tool_evidence_query_metered(
        self,
        args: dict[str, Any],
        *,
        workspace_tables: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        scrubbed_args = scrub_operator_args(args)
        query_id = str(scrubbed_args["queryId"]).strip()
        catalog = self._load_kql_catalog()
        entry = catalog.get(query_id)
        if entry is None:
            raise ToolExecutionError(f"Metered KQL queryId {query_id!r} is not in catalog/kql/catalog.yml.", code=-32002)
        if self._is_adr0082_monitoring_query(query_id, entry, scrubbed_args) and not is_monitoring_triage_enabled():
            raise ToolExecutionError(
                "monitoring-triage-disabled: AVD_MONITORING_TRIAGE is disabled.",
                code=-32002,
            )
        plan_type = str(entry.get("tablePlan") or "").lower()
        if plan_type not in ("basic", "aux"):
            raise ToolExecutionError(
                f"KQL queryId {query_id!r} is tablePlan={plan_type!r}; use avd_evidence_query for Analytics tables.",
                code=-32002,
            )
        eff_workspace_tables = workspace_tables if workspace_tables is not None else self.workspace_tables
        if eff_workspace_tables is not None:
            allowed, reason = check_table_plan_allowed(
                entry,
                workspace_tables=eff_workspace_tables,
                metered_explicit=True,
            )
            if not allowed:
                raise ToolExecutionError(f"Metered KQL queryId {query_id!r} refused: {reason}", code=-32002)

        approved_hash = str(scrubbed_args.get("approvedPlanHash") or "").strip().lower()
        scan_gb = float(scrubbed_args.get("estimatedScanGb", entry.get("maxScanGb", 5.0)))
        if self.prepaid_basic_aux_gb <= 0.0 and not PLAN_ID_HEX_RE.match(approved_hash):
            # NEVER executes inline: default 0 GB allowance refuses without an approved L2 plan hash.
            plan_draft = {
                "queryId": query_id,
                "tablePlan": plan_type,
                "estimatedScanGb": scan_gb,
                "autonomyTier": "L2",
                "approvable": False,
                "reason": "Default 0 GB prepaid Basic/Aux allowance: supply an approved 64-hex L2 plan hash.",
            }
            status = "refused"
        else:
            plan_draft = {
                "queryId": query_id,
                "tablePlan": plan_type,
                "estimatedScanGb": scan_gb,
                "autonomyTier": "L2",
                "approvable": False,
                "approvedPlanHash": approved_hash or None,
                "reason": "Draft-only in Phase A: metered Basic/Aux queries never execute inline.",
            }
            status = "draft-only"

        payload = {
            "queries": [
                {
                    "kqlId": query_id,
                    "tablePlan": plan_type,
                    "status": status,
                    "estimatedScanGb": scan_gb,
                    "maxTimespan": str(entry.get("maxTimespan", "PT24H")),
                    "rowCap": int(entry.get("rowCap", 100)),
                    "columns": [],
                    "rows": [],
                    "rowCount": 0,
                    "truncated": False,
                    "planDraft": plan_draft,
                }
            ],
            "logAnalyticsCap": {"prepaidBasicAuxGb": self.prepaid_basic_aux_gb, "analyticsDailyQuotaGb": 0.05},
            "probes": [],
            "snippets": [],
        }
        return self._wrap_artifact(
            schema_version="evidence-console/v1",
            artifact_id=f"art-metered-{_sha256_prefix(query_id)[:8]}",
            layer=2,
            payload=payload,
            provenance=[{"source": "kql-metered-draft", "ref": query_id, "sha256Prefix": _sha256_prefix(query_id)}],
            headline=f"Metered query {query_id} ({plan_type}): status={status}, est {scan_gb:.2f} GB (never executed inline).",
        )

    def _tool_status_get(self, _args: dict[str, Any]) -> dict[str, Any]:
        pos = read_local_switch_position(self.switch_file)
        triage_cfg = self._load_yaml("governance/assistant-triage.yml")
        raw_status = self._read_vault_json("status/summary.json") or {}
        inbox: list[dict[str, str]] = []
        if pos != "run":
            inbox.append({"kind": "switch-not-run", "title": f"Kill switch is {pos}", "detail": "Actions/agents restricted."})
        holds_raw = exclude_ghost_traps(list(raw_status.get("activeL1Holds") or []))
        for hold in holds_raw:
            inbox.append({"kind": "findings-by-severity", "title": self.egress.scrub_string(str(hold))[:256], "detail": "Read-only L1 hold"})
        # Keep deterministic order metadata reference cleanly loaded.
        _ = triage_cfg.get("triage_order") or []
        open_runs = [self.egress.scrub_string(str(r))[:128] for r in (raw_status.get("openSpendRuns") or [])]
        overdue_runs = [self.egress.scrub_string(str(r))[:128] for r in (raw_status.get("overdueSpendRuns") or [])]
        holds = [self.egress.scrub_string(str(h))[:128] for h in holds_raw]

        payload = {
            "killSwitchPosition": pos,
            "callerProfile": "interactive-harness",
            "isPerson": False,
            "inbox": inbox,
            "inboxCount": len(inbox),
            "activeL1Holds": holds,
            "openSpendRuns": open_runs,
            "overdueSpendRuns": overdue_runs,
        }
        return self._wrap_artifact(
            schema_version="status-summary/v1",
            artifact_id="art-status-local",
            layer=0,
            payload=payload,
            provenance=[{"source": "local-status", "ref": "status/summary.json", "sha256Prefix": _sha256_prefix(pos)}],
            headline=f"Status: switch={pos}, caller=interactive-harness (isPerson=false), inbox={len(inbox)}, openRuns={len(open_runs)}.",
        )

    def _tool_budget_check(self, _args: dict[str, Any]) -> dict[str, Any]:
        policy = self._load_yaml("governance/policy.yml")
        gate = policy.get("budgetGate") or {}
        per_run = float(gate.get("perRunCapUsd", 20.0))
        monthly = float(gate.get("monthlyCapUsd", 150.0))
        ledger = self._read_vault_json("spend/standing-cost-ledger.json")

        if ledger is None:
            payload = {
                "status": "unknown",
                "perRunCapUsd": per_run,
                "monthlyCapUsd": monthly,
                "allowUnpricedResources": bool(gate.get("allowUnpricedResources", False)),
                "requireSingleOpenRun": bool(gate.get("requireSingleOpenRun", True)),
                "monthToDateUsd": "unknown",
                "pendingReservationsUsd": "unknown",
                "remainingCapUsd": "unknown",
                "standingCostIdleUsd": "unknown",
            }
        else:
            mtd = float(ledger.get("monthToDateUsd", 0.0))
            pending = float(ledger.get("pendingReservationsUsd", 0.0))
            remaining = round(monthly - mtd - pending, 2)
            status = "over-cap" if remaining < 0 else ("warning" if remaining < monthly * 0.2 else "ok")
            payload = {
                "status": status,
                "perRunCapUsd": per_run,
                "monthlyCapUsd": monthly,
                "allowUnpricedResources": bool(gate.get("allowUnpricedResources", False)),
                "requireSingleOpenRun": bool(gate.get("requireSingleOpenRun", True)),
                "monthToDateUsd": mtd,
                "pendingReservationsUsd": pending,
                "remainingCapUsd": remaining,
                "standingCostIdleUsd": ledger.get("standingCostIdleUsd", "unknown"),
            }
        return self._wrap_artifact(
            schema_version="budget-summary/v1",
            artifact_id="art-budget-local",
            layer=0,
            payload=payload,
            provenance=[{"source": "policy-budget-gate", "ref": "governance/policy.yml", "sha256Prefix": _sha256_prefix(f"{per_run}:{monthly}")}],
            headline=f"Budget: status={payload['status']}, perRunCap=${per_run:.2f}, monthlyCap=${monthly:.2f}.",
        )
