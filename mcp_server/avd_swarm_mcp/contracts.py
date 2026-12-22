# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""Executable JSON Schema validator and recursive input sanitizer for avd-swarm-mcp (mcp-server-spec.md sections 4-5)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

# Provenance & secret keys rejected at EVERY nesting level in tool inputs.
FORBIDDEN_INPUT_KEYS = frozenset(
    {
        "requestedBy",
        "proposedByCaller",
        "approvedBy",
        "threadStartedBy",
        "observerVerdict",
        "registrationToken",
        "token",
        "secret",
        "password",
        "keyVaultSecretValue",
    }
)


class InputValidationError(ValueError):
    """Raised when tool arguments carry forbidden keys or violate schema constraints."""


class SchemaValidationError(ValueError):
    """Raised when an Artifact envelope or payload fails its executable JSON Schema."""


def reject_forbidden_input_keys(obj: Any, *, path: str = "$") -> None:
    """Recursively reject provenance-spoofing and secret keys at any nesting depth."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise InputValidationError(f"Non-string key at {path}")
            if key in FORBIDDEN_INPUT_KEYS:
                raise InputValidationError(f"Forbidden key {key!r} at {path}.{key} (server-owned or secret field)")
            reject_forbidden_input_keys(value, path=f"{path}.{key}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            reject_forbidden_input_keys(item, path=f"{path}[{idx}]")


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "null":
        return value is None
    return False


def validate_against_schema(value: Any, schema: dict[str, Any], *, path: str = "$") -> list[str]:
    """Validate `value` against the JSON Schema Draft 2020-12 subset used in `contracts/artifacts/`."""
    errors: list[str] = []

    if "const" in schema and (type(value) is not type(schema["const"]) or value != schema["const"]):
        errors.append(f"{path}: expected const {schema['const']!r}, got {value!r}")
        return errors

    if "enum" in schema and not any(type(value) is type(opt) and value == opt for opt in schema["enum"]):
        errors.append(f"{path}: value {value!r} not in enum {schema['enum']!r}")
        return errors

    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_matches_type(value, t) for t in types):
            errors.append(f"{path}: expected type {types!r}, got {type(value).__name__}")
            return errors

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: length {len(value)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: length {len(value)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: {value!r} does not match pattern {schema['pattern']!r}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: {value} < minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: {value} > maximum {schema['maximum']}")

    if isinstance(value, dict):
        props = schema.get("properties") or {}
        for req in schema.get("required") or []:
            if req not in value:
                errors.append(f"{path}: missing required property {req!r}")
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errors.append(f"{path}: unexpected additional property {key!r}")
        for key, prop_schema in props.items():
            if key in value and isinstance(prop_schema, dict):
                errors.extend(validate_against_schema(value[key], prop_schema, path=f"{path}.{key}"))

    if isinstance(value, list) and isinstance(schema.get("items"), dict):
        for idx, item in enumerate(value):
            errors.extend(validate_against_schema(item, schema["items"], path=f"{path}[{idx}]"))

    return errors


class ArtifactSchemaRegistry:
    """Loads and caches executable JSON Schemas from `contracts/artifacts/`."""

    def __init__(self, repo_root: Path) -> None:
        self.schema_dir = repo_root / "contracts" / "artifacts"
        if not self.schema_dir.is_dir():
            raise FileNotFoundError(f"Schema directory missing: {self.schema_dir}")
        self.envelope_schema = json.loads((self.schema_dir / "envelope.v1.schema.json").read_text(encoding="utf-8"))
        self.payload_schemas: dict[str, dict[str, Any]] = {}
        for path in sorted(self.schema_dir.glob("*.v1.schema.json")):
            if path.name == "envelope.v1.schema.json":
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            title = str(data.get("title") or "")
            if title:
                self.payload_schemas[title] = data

    def validate_envelope(self, envelope: dict[str, Any]) -> None:
        errors = validate_against_schema(envelope, self.envelope_schema)
        schema_version = str(envelope.get("schemaVersion") or "")
        payload_schema = self.payload_schemas.get(schema_version)
        if payload_schema is None:
            errors.append(f"$.schemaVersion: no payload schema registered for {schema_version!r}")
        else:
            errors.extend(validate_against_schema(envelope.get("payload"), payload_schema, path="$.payload"))
        if errors:
            raise SchemaValidationError("; ".join(errors))
