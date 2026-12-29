#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Generates and verifies the JSON sidecar for governance/protected-paths.yml.

Uses yaml.safe_load to parse governance/protected-paths.yml, computes the SHA-256 digest of its raw
bytes, and checks or writes governance/protected-paths.json (`avd-swarm-protected-paths-sidecar/v1`).
Fails closed on missing sidecar, schema mismatch, sourceSha256 mismatch, parsed content mismatch, or
missing mcp_server/** / spikes/** under protected:.

Usage:
  python3 scripts/check_protected_paths.py [--check | --write] [--root PATH]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import yaml

SIDECAR_SCHEMA = "avd-swarm-protected-paths-sidecar/v1"
SOURCE_REL_PATH = "governance/protected-paths.yml"
SIDECAR_REL_PATH = "governance/protected-paths.json"
REQUIRED_PROTECTED = ("mcp_server/**", "spikes/**")
POLICY_KEYS = ("agents", "protected", "append_only")
SIDECAR_KEYS = ("schema", "sourcePath", "sourceSha256", *POLICY_KEYS)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_string_list(value: Any, field_name: str, source_label: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"{source_label}: {field_name} must be a list of non-empty strings")
    return list(value)


def load_source_policy(root: Path) -> tuple[dict[str, list[str]], str]:
    source_path = root / SOURCE_REL_PATH
    if source_path.is_symlink():
        raise ValueError(f"{SOURCE_REL_PATH}: symlinks are not permitted")
    if not source_path.is_file():
        raise FileNotFoundError(f"{SOURCE_REL_PATH}: missing file")

    raw_bytes = source_path.read_bytes()
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"{SOURCE_REL_PATH}: UTF-8 BOM forbidden")
    if b"\r" in raw_bytes:
        raise ValueError(f"{SOURCE_REL_PATH}: CR/CRLF line endings forbidden")

    try:
        parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"{SOURCE_REL_PATH}: failed to parse YAML ({exc})") from exc

    if not isinstance(parsed, dict):
        raise TypeError(f"{SOURCE_REL_PATH}: top-level YAML must be a mapping")

    extra = sorted(set(parsed.keys()) - set(POLICY_KEYS))
    missing = sorted(set(POLICY_KEYS) - set(parsed.keys()))
    if extra or missing:
        raise ValueError(
            f"{SOURCE_REL_PATH}: unexpected keys={extra or 'none'}, missing keys={missing or 'none'}"
        )

    policy = {key: _validate_string_list(parsed[key], key, SOURCE_REL_PATH) for key in POLICY_KEYS}
    for req in REQUIRED_PROTECTED:
        if req not in policy["protected"]:
            raise ValueError(f"{SOURCE_REL_PATH}: protected must include {req!r}")

    return policy, _sha256_bytes(raw_bytes)


def build_sidecar(root: Path) -> dict[str, Any]:
    policy, source_sha256 = load_source_policy(root)
    return {
        "schema": SIDECAR_SCHEMA,
        "sourcePath": SOURCE_REL_PATH,
        "sourceSha256": source_sha256,
        "agents": policy["agents"],
        "protected": policy["protected"],
        "append_only": policy["append_only"],
    }


def write_sidecar(root: Path) -> dict[str, Any]:
    sidecar = build_sidecar(root)
    sidecar_path = root / SIDECAR_REL_PATH
    if sidecar_path.is_symlink():
        raise ValueError(f"{SIDECAR_REL_PATH}: symlinks are not permitted")
    sidecar_path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(sidecar, indent=2) + "\n"
    sidecar_path.write_bytes(text.encode("utf-8"))
    return sidecar


def check(root: Path) -> list[str]:
    findings: list[str] = []
    try:
        policy, expected_sha256 = load_source_policy(root)
    except (OSError, ValueError, TypeError) as exc:
        return [str(exc)]

    sidecar_path = root / SIDECAR_REL_PATH
    if sidecar_path.is_symlink():
        return [f"{SIDECAR_REL_PATH}: symlinks are not permitted"]
    if not sidecar_path.is_file():
        return [f"{SIDECAR_REL_PATH}: missing sidecar (run python3 scripts/check_protected_paths.py --write)"]

    raw_bytes = sidecar_path.read_bytes()
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        findings.append(f"{SIDECAR_REL_PATH}: UTF-8 BOM forbidden")
    if b"\r" in raw_bytes:
        findings.append(f"{SIDECAR_REL_PATH}: CR/CRLF line endings forbidden")

    try:
        sidecar = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        findings.append(f"{SIDECAR_REL_PATH}: invalid JSON ({exc})")
        return findings

    if not isinstance(sidecar, dict):
        return findings + [f"{SIDECAR_REL_PATH}: top-level JSON must be an object"]

    extra = sorted(set(sidecar.keys()) - set(SIDECAR_KEYS))
    missing = sorted(set(SIDECAR_KEYS) - set(sidecar.keys()))
    if extra or missing:
        findings.append(
            f"{SIDECAR_REL_PATH}: unexpected keys={extra or 'none'}, missing keys={missing or 'none'}"
        )
        return findings

    if sidecar.get("schema") != SIDECAR_SCHEMA:
        findings.append(
            f"{SIDECAR_REL_PATH}: schema mismatch (expected {SIDECAR_SCHEMA!r}, got {sidecar.get('schema')!r})"
        )
    if sidecar.get("sourcePath") != SOURCE_REL_PATH:
        findings.append(
            f"{SIDECAR_REL_PATH}: sourcePath mismatch (expected {SOURCE_REL_PATH!r}, got {sidecar.get('sourcePath')!r})"
        )
    if sidecar.get("sourceSha256") != expected_sha256:
        findings.append(
            f"{SIDECAR_REL_PATH}: sourceSha256 mismatch (expected {expected_sha256}, got {sidecar.get('sourceSha256')!r})"
        )

    for key in POLICY_KEYS:
        try:
            sidecar_list = _validate_string_list(sidecar.get(key), key, SIDECAR_REL_PATH)
        except ValueError as exc:
            findings.append(str(exc))
            continue
        if sidecar_list != policy[key]:
            findings.append(f"{SIDECAR_REL_PATH}: {key} does not match {SOURCE_REL_PATH}")

    protected_list = sidecar.get("protected")
    if isinstance(protected_list, list):
        for req in REQUIRED_PROTECTED:
            if req not in protected_list:
                findings.append(f"{SIDECAR_REL_PATH}: protected must include {req!r}")

    return findings


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify the JSON sidecar for governance/protected-paths.yml."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify governance/protected-paths.json (default).")
    mode.add_argument("--write", action="store_true", help="Regenerate governance/protected-paths.json.")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="Repository root directory.",
    )
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    if args.write:
        try:
            sidecar = write_sidecar(root)
        except (OSError, ValueError, TypeError) as exc:
            print(f"::error::{exc}", file=sys.stderr)
            return 1
        print(f"Wrote {SIDECAR_REL_PATH} (sourceSha256={sidecar['sourceSha256']}).")
        return 0

    findings = check(root)
    for finding in findings:
        print(f"::error::{finding}")
    print(f"Protected paths sidecar check: {len(findings)} finding(s).")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
