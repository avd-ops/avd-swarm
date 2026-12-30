# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Executable JSON Schema validator and recursive input sanitizer for avd-swarm-mcp (mcp-server-spec.md sections 4-5)."""

from __future__ import annotations

import json
import math
import re
from functools import lru_cache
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
        "registrationInfo.token",
        "token",
        "secret",
        "password",
        "keyVaultSecretValue",
    }
)
_FORBIDDEN_INPUT_KEYS_LOWER = frozenset(k.lower() for k in FORBIDDEN_INPUT_KEYS)

# Case-insensitive substrings rejected at every nesting depth in deploy-blueprint parametersJson.
CAF_SECRET_KEY_SUBSTRINGS: tuple[str, ...] = (
    "virtualmachineadminusername",
    "virtualmachineadminpassword",
    "domainjoinuserprincipalname",
    "domainjoinuserpassword",
    "password",
    "passwd",
    "pwd",
    "clientsecret",
    "client_secret",
    "sastoken",
    "sas_token",
    "apikey",
    "api_key",
    "sharedaccesskey",
    "accountkey",
    "instrumentationkey",
    "connectionstring",
    "connection_string",
    "runaspassword",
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
            key_lower = key.lower()
            if (
                key in FORBIDDEN_INPUT_KEYS
                or key_lower in _FORBIDDEN_INPUT_KEYS_LOWER
                or key_lower.endswith(".registrationinfo.token")
            ):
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


def _canonical_json_value(value: Any, *, _depth: int = 0) -> Any:
    """Normalize JSON values into hashable type-safe tuples (True != 1, 1 == 1.0)."""
    if _depth > 64:
        return ("max-depth", id(value))
    if value is None:
        return ("null", None)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, (int, float)):
        if isinstance(value, float) and math.isnan(value):
            return ("nan", "nan")
        return ("num", value)
    if isinstance(value, str):
        return ("str", value)
    if isinstance(value, list):
        return ("array", tuple(_canonical_json_value(item, _depth=_depth + 1) for item in value))
    if isinstance(value, dict):
        return ("object", tuple(sorted((str(k), _canonical_json_value(v, _depth=_depth + 1)) for k, v in value.items())))
    return ("other", repr(value))


def _resolve_json_pointer(ref: str, root_schema: dict[str, Any]) -> dict[str, Any] | None:
    if not ref.startswith("#"):
        return None
    if ref == "#":
        return root_schema
    if not ref.startswith("#/"):
        return None
    node: Any = root_schema
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return None
    return node if isinstance(node, dict) else None


def _ecma_pattern_to_re(pattern: str) -> str:
    """Convert unescaped `$` outside `[...]` character classes to `\\Z` to match ECMA-262 end-of-string."""
    out: list[str] = []
    escaped = False
    in_char_class = False
    char_class_start = False
    for ch in pattern:
        if escaped:
            out.append(ch)
            escaped = False
            char_class_start = False
            continue
        if ch == "\\":
            out.append(ch)
            escaped = True
            char_class_start = False
            continue
        if in_char_class:
            out.append(ch)
            if ch == "^" and char_class_start:
                continue
            if ch == "]" and not char_class_start:
                in_char_class = False
            char_class_start = False
            continue
        if ch == "[":
            in_char_class = True
            char_class_start = True
            out.append(ch)
            continue
        if ch == "$":
            out.append(r"\Z")
            continue
        out.append(ch)
    return "".join(out)


@lru_cache(maxsize=256)
def _compile_ecma_pattern(pattern: str) -> re.Pattern[str]:
    return re.compile(_ecma_pattern_to_re(pattern))


def _check_container_depth(
    value: Any,
    *,
    path: str,
    max_depth: int,
    _abs_depth: int,
    _rel_depth: int | None,
    _rel_max_depth: int | None,
) -> list[str]:
    if _abs_depth > max_depth:
        return [f"{path}: nesting depth {_abs_depth} exceeds max_depth {max_depth}"]
    if _rel_max_depth is not None and _rel_depth is not None and _rel_depth > _rel_max_depth:
        return [f"{path}: nesting depth {_rel_depth} exceeds x-maxDepth {_rel_max_depth}"]
    next_abs = _abs_depth + 1
    next_rel = (_rel_depth + 1) if _rel_depth is not None else None
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, (dict, list)) or next_abs > max_depth or (_rel_max_depth is not None and next_rel is not None and next_rel > _rel_max_depth):
                errs = _check_container_depth(
                    v,
                    path=f"{path}.{k}",
                    max_depth=max_depth,
                    _abs_depth=next_abs,
                    _rel_depth=next_rel,
                    _rel_max_depth=_rel_max_depth,
                )
                if errs:
                    return errs
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            if isinstance(item, (dict, list)) or next_abs > max_depth or (_rel_max_depth is not None and next_rel is not None and next_rel > _rel_max_depth):
                errs = _check_container_depth(
                    item,
                    path=f"{path}[{idx}]",
                    max_depth=max_depth,
                    _abs_depth=next_abs,
                    _rel_depth=next_rel,
                    _rel_max_depth=_rel_max_depth,
                )
                if errs:
                    return errs
    return []


def validate_against_schema(
    value: Any,
    schema: dict[str, Any],
    *,
    path: str = "$",
    root_schema: dict[str, Any] | None = None,
    max_depth: int = 32,
    _abs_depth: int = 0,
    _rel_depth: int | None = None,
    _rel_max_depth: int | None = None,
    _ref_stack: frozenset[str] = frozenset(),
) -> list[str]:
    """Validate `value` against the JSON Schema Draft 2020-12 subset used in `contracts/artifacts/`."""
    if root_schema is None:
        root_schema = schema

    if _abs_depth > max_depth:
        return [f"{path}: nesting depth {_abs_depth} exceeds max_depth {max_depth}"]
    if _rel_max_depth is not None and _rel_depth is not None and _rel_depth > _rel_max_depth:
        return [f"{path}: nesting depth {_rel_depth} exceeds x-maxDepth {_rel_max_depth}"]

    if "x-maxDepth" in schema:
        local_cap = int(schema["x-maxDepth"])
        _rel_depth = 0
        _rel_max_depth = local_cap if _rel_max_depth is None else min(_rel_max_depth, local_cap)
        if _rel_depth > _rel_max_depth:
            return [f"{path}: nesting depth {_rel_depth} exceeds x-maxDepth {_rel_max_depth}"]

    errors: list[str] = []

    if "$ref" in schema:
        ref = str(schema["$ref"])
        if ref in _ref_stack:
            return [f"{path}: cyclic $ref {ref!r}"]
        target = _resolve_json_pointer(ref, root_schema)
        if target is None:
            return [f"{path}: unresolved $ref {ref!r}"]
        errors.extend(
            validate_against_schema(
                value,
                target,
                path=path,
                root_schema=root_schema,
                max_depth=max_depth,
                _abs_depth=_abs_depth,
                _rel_depth=_rel_depth,
                _rel_max_depth=_rel_max_depth,
                _ref_stack=_ref_stack | {ref},
            )
        )

    if "const" in schema and _canonical_json_value(value) != _canonical_json_value(schema["const"]):
        errors.append(f"{path}: expected const {schema['const']!r}, got {value!r}")
        return errors

    if "enum" in schema:
        canon_val = _canonical_json_value(value)
        if not any(canon_val == _canonical_json_value(opt) for opt in schema["enum"]):
            errors.append(f"{path}: value {value!r} not in enum {schema['enum']!r}")
            return errors

    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_matches_type(value, t) for t in types):
            errors.append(f"{path}: expected type {types!r}, got {type(value).__name__}")
            return errors

    if isinstance(schema.get("allOf"), list):
        for sub in schema["allOf"]:
            if isinstance(sub, dict):
                errors.extend(
                    validate_against_schema(
                        value,
                        sub,
                        path=path,
                        root_schema=root_schema,
                        max_depth=max_depth,
                        _abs_depth=_abs_depth,
                        _rel_depth=_rel_depth,
                        _rel_max_depth=_rel_max_depth,
                        _ref_stack=_ref_stack,
                    )
                )

    if isinstance(schema.get("anyOf"), list):
        any_ok = any(
            not validate_against_schema(
                value,
                sub,
                path=path,
                root_schema=root_schema,
                max_depth=max_depth,
                _abs_depth=_abs_depth,
                _rel_depth=_rel_depth,
                _rel_max_depth=_rel_max_depth,
                _ref_stack=_ref_stack,
            )
            for sub in schema["anyOf"]
            if isinstance(sub, dict)
        )
        if not any_ok:
            errors.append(f"{path}: value did not match anyOf schemas")

    if isinstance(schema.get("oneOf"), list):
        match_count = sum(
            1
            for sub in schema["oneOf"]
            if isinstance(sub, dict)
            and not validate_against_schema(
                value,
                sub,
                path=path,
                root_schema=root_schema,
                max_depth=max_depth,
                _abs_depth=_abs_depth,
                _rel_depth=_rel_depth,
                _rel_max_depth=_rel_max_depth,
                _ref_stack=_ref_stack,
            )
        )
        if match_count != 1:
            errors.append(f"{path}: value matched {match_count} oneOf schemas (expected 1)")

    if isinstance(schema.get("not"), dict):
        not_errs = validate_against_schema(
            value,
            schema["not"],
            path=path,
            root_schema=root_schema,
            max_depth=max_depth,
            _abs_depth=_abs_depth,
            _rel_depth=_rel_depth,
            _rel_max_depth=_rel_max_depth,
            _ref_stack=_ref_stack,
        )
        if not not_errs:
            errors.append(f"{path}: value matched disallowed 'not' schema")

    if isinstance(schema.get("if"), dict):
        if_errs = validate_against_schema(
            value,
            schema["if"],
            path=path,
            root_schema=root_schema,
            max_depth=max_depth,
            _abs_depth=_abs_depth,
            _rel_depth=_rel_depth,
            _rel_max_depth=_rel_max_depth,
            _ref_stack=_ref_stack,
        )
        if not if_errs:
            if isinstance(schema.get("then"), dict):
                errors.extend(
                    validate_against_schema(
                        value,
                        schema["then"],
                        path=path,
                        root_schema=root_schema,
                        max_depth=max_depth,
                        _abs_depth=_abs_depth,
                        _rel_depth=_rel_depth,
                        _rel_max_depth=_rel_max_depth,
                        _ref_stack=_ref_stack,
                    )
                )
        elif isinstance(schema.get("else"), dict):
            errors.extend(
                validate_against_schema(
                    value,
                    schema["else"],
                    path=path,
                    root_schema=root_schema,
                    max_depth=max_depth,
                    _abs_depth=_abs_depth,
                    _rel_depth=_rel_depth,
                    _rel_max_depth=_rel_max_depth,
                    _ref_stack=_ref_stack,
                )
            )

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: length {len(value)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: length {len(value)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and not _compile_ecma_pattern(str(schema["pattern"])).search(value):
            errors.append(f"{path}: {value!r} does not match pattern {schema['pattern']!r}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: {value} < minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: {value} > maximum {schema['maximum']}")
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            errors.append(f"{path}: {value} <= exclusiveMinimum {schema['exclusiveMinimum']}")
        if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]:
            errors.append(f"{path}: {value} >= exclusiveMaximum {schema['exclusiveMaximum']}")

    if isinstance(value, dict):
        if "minProperties" in schema and len(value) < schema["minProperties"]:
            errors.append(f"{path}: property count {len(value)} < minProperties {schema['minProperties']}")
        if "maxProperties" in schema and len(value) > schema["maxProperties"]:
            errors.append(f"{path}: property count {len(value)} > maxProperties {schema['maxProperties']}")
        if isinstance(schema.get("propertyNames"), dict):
            pn_schema = schema["propertyNames"]
            for key in value:
                errors.extend(
                    validate_against_schema(
                        key,
                        pn_schema,
                        path=f"{path}[propertyName:{key!r}]",
                        root_schema=root_schema,
                        max_depth=max_depth,
                        _abs_depth=_abs_depth,
                        _rel_depth=_rel_depth,
                        _rel_max_depth=_rel_max_depth,
                    )
                )
        props = schema.get("properties") or {}
        for req in schema.get("required") or []:
            if req not in value:
                errors.append(f"{path}: missing required property {req!r}")
        addl = schema.get("additionalProperties")
        if addl is False:
            for key in value:
                if key not in props:
                    errors.append(f"{path}: unexpected additional property {key!r}")
        next_abs = _abs_depth + 1
        next_rel = (_rel_depth + 1) if _rel_depth is not None else None
        for key, prop_schema in props.items():
            if key in value and isinstance(prop_schema, dict):
                errors.extend(
                    validate_against_schema(
                        value[key],
                        prop_schema,
                        path=f"{path}.{key}",
                        root_schema=root_schema,
                        max_depth=max_depth,
                        _abs_depth=next_abs,
                        _rel_depth=next_rel,
                        _rel_max_depth=_rel_max_depth,
                    )
                )
        if isinstance(addl, dict):
            for key in value:
                if key not in props:
                    errors.extend(
                        validate_against_schema(
                            value[key],
                            addl,
                            path=f"{path}.{key}",
                            root_schema=root_schema,
                            max_depth=max_depth,
                            _abs_depth=next_abs,
                            _rel_depth=next_rel,
                            _rel_max_depth=_rel_max_depth,
                        )
                    )
        elif addl is None:
            for key in value:
                if key not in props:
                    errors.extend(
                        _check_container_depth(
                            value[key],
                            path=f"{path}.{key}",
                            max_depth=max_depth,
                            _abs_depth=next_abs,
                            _rel_depth=next_rel,
                            _rel_max_depth=_rel_max_depth,
                        )
                    )

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: item count {len(value)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: item count {len(value)} > maxItems {schema['maxItems']}")
        if schema.get("uniqueItems") is True:
            seen: set[Any] = set()
            for idx, item in enumerate(value):
                canon = _canonical_json_value(item)
                if canon in seen:
                    errors.append(f"{path}[{idx}]: duplicate item violates uniqueItems")
                else:
                    seen.add(canon)
        next_abs = _abs_depth + 1
        next_rel = (_rel_depth + 1) if _rel_depth is not None else None
        if isinstance(schema.get("items"), dict):
            for idx, item in enumerate(value):
                errors.extend(
                    validate_against_schema(
                        item,
                        schema["items"],
                        path=f"{path}[{idx}]",
                        root_schema=root_schema,
                        max_depth=max_depth,
                        _abs_depth=next_abs,
                        _rel_depth=next_rel,
                        _rel_max_depth=_rel_max_depth,
                    )
                )
        else:
            for idx, item in enumerate(value):
                errors.extend(
                    _check_container_depth(
                        item,
                        path=f"{path}[{idx}]",
                        max_depth=max_depth,
                        _abs_depth=next_abs,
                        _rel_depth=next_rel,
                        _rel_max_depth=_rel_max_depth,
                    )
                )

    return errors


CONTRACT_SCHEMA_FILES: dict[str, str] = {
    "threat-register": "threat-register.schema.json",
    "threat-triage": "threat-triage.schema.json",
    "session-timeline-card": "session-timeline-card.v1.schema.json",
}

_CONTRACT_SCHEMA_SUBDIRS: dict[str, str] = {
    "threat-register": "schemas",
    "threat-triage": "schemas",
    "session-timeline-card": "artifacts",
}

_STANDALONE_ARTIFACT_SCHEMA_FILES = frozenset({"envelope.v1.schema.json", "session-timeline-card.v1.schema.json"})

_CONTRACT_SCHEMA_ALIASES: dict[str, str] = {
    "threat-register": "threat-register",
    "avd-threat-register/v1": "threat-register",
    "threat-triage": "threat-triage",
    "avd-threat-triage/v1": "threat-triage",
    "session-timeline-card": "session-timeline-card",
    "avd-session-timeline-card/v1": "session-timeline-card",
}


def _normalize_contract_name(name: str) -> str:
    canonical = _CONTRACT_SCHEMA_ALIASES.get(name)
    if canonical is None:
        raise SchemaValidationError(f"Unknown contract schema {name!r}")
    return canonical


def _contract_schema_path(repo_root: Path, canonical: str) -> Path:
    subdir = _CONTRACT_SCHEMA_SUBDIRS.get(canonical, "schemas")
    return repo_root / "contracts" / subdir / CONTRACT_SCHEMA_FILES[canonical]


def load_contract_schema(repo_root: Path, name: str) -> dict[str, Any]:
    """Load a standalone contract schema (`threat-register`/`threat-triage` from `contracts/schemas/`, `session-timeline-card` from `contracts/artifacts/`)."""
    canonical = _normalize_contract_name(name)
    schema_path = _contract_schema_path(repo_root, canonical)
    if not schema_path.is_file():
        raise FileNotFoundError(f"Contract schema missing: {schema_path}")
    return json.loads(schema_path.read_text(encoding="utf-8"))


def validate_threat_register(document: dict[str, Any], repo_root: Path) -> None:
    """Validate a C38 (`avd-threat-register/v1`) payload against its vendored JSON Schema."""
    schema = load_contract_schema(repo_root, "threat-register")
    errors = validate_against_schema(document, schema)
    if errors:
        raise SchemaValidationError("; ".join(errors))


def validate_threat_triage(document: dict[str, Any], repo_root: Path) -> None:
    """Validate a C39 (`avd-threat-triage/v1`) payload against its vendored JSON Schema."""
    schema = load_contract_schema(repo_root, "threat-triage")
    errors = validate_against_schema(document, schema)
    if errors:
        raise SchemaValidationError("; ".join(errors))


def validate_session_timeline_card(document: dict[str, Any], repo_root: Path) -> None:
    """Validate an `avd-session-timeline-card/v1` payload against its avd-swarm-owned schema under `contracts/artifacts/`."""
    schema = load_contract_schema(repo_root, "session-timeline-card")
    errors = validate_against_schema(document, schema)
    if errors:
        raise SchemaValidationError("; ".join(errors))


def load_threat_register(repo_root: Path, *, validate: bool = True) -> dict[str, Any]:
    """Load and optionally schema-validate the vendored C38 `contracts/threat-register.json`."""
    register_path = repo_root / "contracts" / "threat-register.json"
    if not register_path.is_file():
        raise FileNotFoundError(f"Threat register missing: {register_path}")
    document = json.loads(register_path.read_text(encoding="utf-8"))
    if validate:
        validate_threat_register(document, repo_root)
    return document


class ArtifactSchemaRegistry:
    """Loads and caches executable JSON Schemas from `contracts/artifacts/` and `contracts/schemas/`."""

    def __init__(self, repo_root: Path) -> None:
        self.repo_root = repo_root
        self.schema_dir = repo_root / "contracts" / "artifacts"
        if not self.schema_dir.is_dir():
            raise FileNotFoundError(f"Schema directory missing: {self.schema_dir}")
        self.envelope_schema = json.loads((self.schema_dir / "envelope.v1.schema.json").read_text(encoding="utf-8"))
        self.payload_schemas: dict[str, dict[str, Any]] = {}
        for path in sorted(self.schema_dir.glob("*.v1.schema.json")):
            if path.name in _STANDALONE_ARTIFACT_SCHEMA_FILES:
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            title = str(data.get("title") or "")
            if title:
                self.payload_schemas[title] = data

        self.contract_schema_dir = repo_root / "contracts" / "schemas"
        self.contract_schemas: dict[str, dict[str, Any]] = {}
        for name in CONTRACT_SCHEMA_FILES:
            path = _contract_schema_path(repo_root, name)
            if path.is_file():
                self.contract_schemas[name] = json.loads(path.read_text(encoding="utf-8"))

    def get_contract_schema(self, name: str) -> dict[str, Any]:
        """Return a cached standalone contract schema (`threat-register`, `threat-triage`, or `session-timeline-card`)."""
        canonical = _normalize_contract_name(name)
        schema = self.contract_schemas.get(canonical)
        if schema is None:
            schema = load_contract_schema(self.repo_root, canonical)
            self.contract_schemas[canonical] = schema
        return schema

    def validate_contract(self, name: str, document: dict[str, Any]) -> None:
        """Validate `document` against the registered standalone contract schema."""
        schema = self.get_contract_schema(name)
        errors = validate_against_schema(document, schema)
        if errors:
            raise SchemaValidationError("; ".join(errors))

    def validate_threat_register(self, document: dict[str, Any]) -> None:
        """Validate a C38 (`avd-threat-register/v1`) payload using cached schema."""
        self.validate_contract("threat-register", document)

    def validate_threat_triage(self, document: dict[str, Any]) -> None:
        """Validate a C39 (`avd-threat-triage/v1`) payload using cached schema."""
        self.validate_contract("threat-triage", document)

    def validate_session_timeline_card(self, document: dict[str, Any]) -> None:
        """Validate an `avd-session-timeline-card/v1` payload using cached schema."""
        self.validate_contract("session-timeline-card", document)

    def validate_envelope(self, envelope: dict[str, Any]) -> None:
        errors = validate_against_schema(envelope, self.envelope_schema)
        schema_version = str(envelope.get("schemaVersion") or "") if isinstance(envelope, dict) else ""
        payload_schema = self.payload_schemas.get(schema_version)
        if payload_schema is None:
            errors.append(f"$.schemaVersion: no payload schema registered for {schema_version!r}")
        else:
            errors.extend(
                validate_against_schema(
                    envelope.get("payload") if isinstance(envelope, dict) else None,
                    payload_schema,
                    path="$.payload",
                )
            )
        if errors:
            raise SchemaValidationError("; ".join(errors))
