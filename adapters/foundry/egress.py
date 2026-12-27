# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Exact-FQDN egress and sha256 image-digest validators for Foundry hosted agents (stdlib only).

Adopts the exact-hostname and immutable-digest validation pattern from Azure/agent-landing-zone
(ADR-0017 / ADR-0025 / ADR-0026) tightened to HTTPS:443 with explicit GitHub egress denial (FR10).
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

FQDN_RE = re.compile(
    r"\A(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z"
)
REPO_PATH_RE = re.compile(
    r"\A[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*\Z"
)
SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")

DENIED_SUFFIXES: tuple[str, ...] = (
    "github.com",
    "githubusercontent.com",
    "github.io",
)

ALLOWED_EGRESS_KEYS: frozenset[str] = frozenset({"fqdn", "protocol", "port", "purpose"})
MAX_EGRESS_RULES = 100
MAX_FQDN_LENGTH = 253
MAX_PURPOSE_LENGTH = 256
REQUIRED_PROTOCOL = "https"
REQUIRED_PORT = 443


def _is_denied_host(lower_fqdn: str) -> bool:
    return any(lower_fqdn == suffix or lower_fqdn.endswith(f".{suffix}") for suffix in DENIED_SUFFIXES)


def validate_fqdn(fqdn: Any) -> str:
    """Validate an exact DNS hostname (no wildcards, IPs, URLs, trailing newlines, or GitHub hosts)."""
    if not isinstance(fqdn, str):
        raise ValueError("fqdn must be a string.")
    if len(fqdn) == 0 or len(fqdn) > MAX_FQDN_LENGTH:
        raise ValueError(f"fqdn length must be between 1 and {MAX_FQDN_LENGTH}.")
    if not FQDN_RE.fullmatch(fqdn):
        raise ValueError(f"fqdn {fqdn!r} must be an exact DNS hostname (no wildcards, IPs, URLs, or whitespace).")
    lower = fqdn.lower()
    if _is_denied_host(lower):
        raise ValueError(f"FR10: destination {lower!r} is denied for Foundry hosted agents.")
    return lower


def validate_purpose(purpose: Any) -> str:
    """Validate a non-blank human-readable purpose string free of control and Unicode format chars."""
    if not isinstance(purpose, str):
        raise ValueError("purpose must be a string.")
    if len(purpose) == 0 or len(purpose) > MAX_PURPOSE_LENGTH or not purpose.strip():
        raise ValueError(f"purpose must be non-blank and at most {MAX_PURPOSE_LENGTH} characters.")
    for ch in purpose:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F or unicodedata.category(ch) == "Cf":
            raise ValueError("purpose must not contain control, DEL, or Unicode format characters.")
    return purpose.strip()


def validate_egress_rule(rule: Any) -> dict[str, Any]:
    """Validate a single Foundry hosted-agent egress rule (HTTPS port 443 only)."""
    if not isinstance(rule, dict):
        raise ValueError("each egress rule must be a mapping.")
    keys = set(rule.keys())
    if keys != ALLOWED_EGRESS_KEYS:
        missing = sorted(ALLOWED_EGRESS_KEYS - keys)
        extra = sorted(keys - ALLOWED_EGRESS_KEYS)
        parts = []
        if missing:
            parts.append(f"missing {missing}")
        if extra:
            parts.append(f"unexpected {extra}")
        raise ValueError(f"egress rule has invalid keys ({', '.join(parts)}).")

    fqdn = validate_fqdn(rule["fqdn"])
    protocol = rule["protocol"]
    if not isinstance(protocol, str) or protocol != REQUIRED_PROTOCOL:
        raise ValueError(f"egress protocol must be {REQUIRED_PROTOCOL!r}, got {protocol!r}.")
    port = rule["port"]
    if isinstance(port, bool) or not isinstance(port, int) or port != REQUIRED_PORT:
        raise ValueError(f"egress port must be integer {REQUIRED_PORT}, got {port!r}.")
    purpose = validate_purpose(rule["purpose"])
    return {"fqdn": fqdn, "protocol": protocol, "port": port, "purpose": purpose}


def validate_egress_rules(rules: Any) -> list[dict[str, Any]]:
    """Validate and deterministically deduplicate egress rules sorted by (fqdn, port)."""
    if not isinstance(rules, list):
        raise ValueError("egress rules must be a list.")
    if len(rules) > MAX_EGRESS_RULES:
        raise ValueError(f"egress rules cannot exceed {MAX_EGRESS_RULES} entries.")
    deduped: dict[tuple[str, str, int], dict[str, Any]] = {}
    for index, raw in enumerate(rules):
        try:
            validated = validate_egress_rule(raw)
        except ValueError as exc:
            raise ValueError(f"egress[{index}]: {exc}") from exc
        key = (validated["fqdn"], validated["protocol"], validated["port"])
        if key not in deduped:
            deduped[key] = validated
    return [deduped[k] for k in sorted(deduped)]


def validate_image_digest_ref(image: Any) -> str:
    """Validate an immutable container image reference (<registry>/<repo>@sha256:<64-hex>)."""
    if not isinstance(image, str) or not image:
        raise ValueError("image must be a non-empty string.")
    if any(ch.isspace() for ch in image):
        raise ValueError("image must not contain whitespace.")
    lower = image.lower()
    if "://" in image or lower.startswith(("http:", "https:")):
        raise ValueError("image must not include a URL scheme.")
    if ".." in image:
        raise ValueError("image must not contain '..' segments.")
    if image.count("@") != 1:
        raise ValueError("image must contain exactly one '@' digest separator (<registry>/<repo>@sha256:<64-hex>).")
    registry_and_repo, digest = image.split("@", 1)
    if ":" in registry_and_repo:
        raise ValueError("image must not contain mutable tags, ports, or userinfo before '@sha256:'.")
    if "/" not in registry_and_repo:
        raise ValueError("image must include '<registry>/<repo>@sha256:<64-hex>'.")
    registry, repo = registry_and_repo.split("/", 1)
    registry_lower = validate_fqdn(registry)
    if not REPO_PATH_RE.fullmatch(repo):
        raise ValueError(f"image repository path {repo!r} is invalid.")
    if not SHA256_RE.fullmatch(digest):
        raise ValueError("image digest must be lowercase 'sha256:' followed by 64 hex characters.")
    return f"{registry_lower}/{repo}@{digest}"
