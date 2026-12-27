# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Closed per-identity RBAC allowlists for avd-swarm's optional Foundry adapter (stdlib only).

Single source of truth synced with scripts/check_adapters.py via unit test parity
(scripts/tests/test_foundry_bootstrap_access.py). Matches spec section 3.4 / FR5.
"""

from __future__ import annotations

ROLE_GUIDS: dict[str, str] = {
    "Reader": "acdd72a7-3385-48ef-bd42-f606fba81ae7",
    "Desktop Virtualization Reader": "49a72310-ab8d-41df-bbb0-79b649203868",
    "Log Analytics Reader": "73c42c96-874c-492b-b04d-ab87d138a893",
    "Cognitive Services User": "a97b65f3-24c7-4388-baec-2e87135dc908",
    "Cognitive Services OpenAI User": "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd",
    "Cost Management Reader": "72fafb9e-0641-4937-9268-a91bfd8191a3",
    "AcrPull": "7f951dda-4ed3-4680-a7ca-43fe172d538d",
    "Monitoring Metrics Publisher": "3913510d-42f4-4e42-8a64-420c390055eb",
}

SPECIALIST_AVD_RG_ROLES: dict[str, tuple[str, ...]] = {
    "hosts": (
        "Reader",
        "Desktop Virtualization Reader",
        "Log Analytics Reader",
    ),
    "cost": (
        "Reader",
        "Desktop Virtualization Reader",
        "Log Analytics Reader",
        "Cost Management Reader",
    ),
}

MODEL_ACCOUNT_ROLES: tuple[str, ...] = (
    "Cognitive Services User",
    "Cognitive Services OpenAI User",
)

PROJECT_MI_ROLES: tuple[str, ...] = (
    "AcrPull",
    "Monitoring Metrics Publisher",
)

ALLOWED_ROLES_BY_IDENTITY: dict[str, frozenset[str]] = {
    "agent": frozenset(SPECIALIST_AVD_RG_ROLES["hosts"] + MODEL_ACCOUNT_ROLES),
    "costAgent": frozenset(SPECIALIST_AVD_RG_ROLES["cost"] + MODEL_ACCOUNT_ROLES),
    "projectManagedIdentity": frozenset(PROJECT_MI_ROLES),
}

ALLOWED_ROLE_GUIDS: frozenset[str] = frozenset(ROLE_GUIDS.values())

# Deny-reference GUIDs for explicit diagnostic messages; enforcement uses the closed allowlist above.
FORBIDDEN_ROLE_GUIDS: dict[str, str] = {
    "53ca6127-db72-4b80-b1b0-d745d6d5456d": "Foundry User",
}

# First-party Microsoft application IDs registered in scripts/public-ids.txt that are never valid MCP targets.
FIRST_PARTY_FORBIDDEN_APP_IDS: frozenset[str] = frozenset(
    {
        "00000003-0000-0000-c000-000000000000",  # Microsoft Graph
        "04b07795-8ddb-461a-bbee-02f9e1bf7b46",  # Microsoft Azure CLI
    }
)

# Must match governance/mcp-callers.yml callers.foundry.appRole.
EXPECTED_MCP_FOUNDRY_APP_ROLE = "mcp.foundry"


def allowed_guids_for_specialist(specialist: str) -> frozenset[str]:
    """Return the closed set of lowercase role definition GUIDs permitted for a specialist."""
    if specialist == "hosts":
        names = ALLOWED_ROLES_BY_IDENTITY["agent"]
    elif specialist == "cost":
        names = ALLOWED_ROLES_BY_IDENTITY["costAgent"]
    else:
        raise ValueError(f"Unsupported specialist {specialist!r}; expected 'hosts' or 'cost'.")
    return frozenset(ROLE_GUIDS[name] for name in names)
