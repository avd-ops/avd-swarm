#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Deterministic vendoring and verification for avd-ops sizing_cost_engine and retail pricing catalog.

Pure Python standard library only.

Usage:
  python3 scripts/sizing_engine_sync.py --source ../avd-ops --commit <40-char-sha>
  python3 scripts/sizing_engine_sync.py --verify
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TARGET_DIR = ROOT / "mcp_server" / "avd_swarm_mcp" / "vendor" / "sizing_engine"

UPSTREAM_REPO = "avd-ops/avd-ops"
MANIFEST_SCHEMA = "sizing-engine-vendor-manifest/v1"
MANIFEST_NAME = "sizing-engine-manifest.json"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")

SIZING_ENGINE_PY_FILES: tuple[str, ...] = (
    "__init__.py",
    "__main__.py",
    "autoscale.py",
    "canonical.py",
    "handoffs.py",
    "placement.py",
    "pricing.py",
    "sizing.py",
    "tco.py",
    "ux_gate.py",
)

EXPECTED_FILES: dict[str, str] = {
    **{name: f"scripts/sizing_cost_engine/{name}" for name in SIZING_ENGINE_PY_FILES},
    "retail-catalog.snapshot.json": "data/pricing/retail-catalog.snapshot.json",
    "retail-catalog.lock.json": "data/pricing/retail-catalog.lock.json",
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _normalize_lf_bytes(data: bytes) -> bytes:
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def _write_bytes_lf(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_normalize_lf_bytes(data))


def _write_text_lf(path: Path, text: str) -> None:
    _write_bytes_lf(path, text.encode("utf-8"))


def _git_head_sha(source_dir: Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(source_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git rev-parse HEAD failed for {source_dir}: {proc.stderr.strip()}")
    sha = proc.stdout.strip().lower()
    if not SHA_RE.match(sha):
        raise ValueError(f"Invalid HEAD SHA from {source_dir}: {sha!r}")
    return sha


def _git_commit_exists(source_dir: Path, commit_sha: str) -> bool:
    if not (source_dir / ".git").exists():
        return False
    proc = subprocess.run(
        ["git", "-C", str(source_dir), "cat-file", "-e", f"{commit_sha}^{{commit}}"],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def _read_upstream_bytes(source_dir: Path, upstream_path: str, commit_sha: str | None = None) -> bytes:
    resolved = source_dir.resolve()
    if commit_sha and _git_commit_exists(resolved, commit_sha):
        proc = subprocess.run(
            ["git", "-C", str(resolved), "show", f"{commit_sha}:{upstream_path}"],
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise FileNotFoundError(
                f"git show {commit_sha}:{upstream_path} failed: {proc.stderr.decode('utf-8', 'replace').strip()}"
            )
        return _normalize_lf_bytes(proc.stdout)

    candidate = resolved / upstream_path
    if not candidate.is_file():
        raise FileNotFoundError(f"Upstream file not found: {candidate}")
    return _normalize_lf_bytes(candidate.read_bytes())


def _load_pricing_module(target_dir: Path) -> Any:
    """Import pricing.py directly from target_dir without relying on global sys.path."""
    pkg_name = f"_sizing_engine_verify_{abs(hash(str(target_dir.resolve())))}"
    for key in [k for k in sys.modules if k == pkg_name or k.startswith(f"{pkg_name}.")]:
        del sys.modules[key]

    init_path = target_dir / "__init__.py"
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        init_path,
        submodule_search_locations=[str(target_dir)],
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load package spec from {init_path}")
    pkg_mod = importlib.util.module_from_spec(spec)
    sys.modules[pkg_name] = pkg_mod
    spec.loader.exec_module(pkg_mod)
    return importlib.import_module(f"{pkg_name}.pricing")


def sync_from_source(
    source_dir: Path,
    target_dir: Path = DEFAULT_TARGET_DIR,
    commit_sha: str | None = None,
    *,
    verify: bool = True,
) -> dict[str, Any]:
    resolved_src = source_dir.resolve()
    sha = (commit_sha or _git_head_sha(resolved_src)).strip().lower()
    if not SHA_RE.match(sha):
        raise ValueError(f"Commit SHA must be 40 lowercase hex chars, got {sha!r}")

    target_dir.mkdir(parents=True, exist_ok=True)
    entries: dict[str, dict[str, Any]] = {}

    for name, upstream_path in sorted(EXPECTED_FILES.items()):
        raw = _read_upstream_bytes(resolved_src, upstream_path, commit_sha=sha)
        _write_bytes_lf(target_dir / name, raw)
        digest = _sha256_bytes(raw)
        entries[name] = {
            "upstreamPath": upstream_path,
            "upstreamSha256": digest,
            "vendoredSha256": digest,
            "bytes": len(raw),
        }

    manifest = {
        "schemaVersion": MANIFEST_SCHEMA,
        "upstreamRepo": UPSTREAM_REPO,
        "upstreamCommit": sha,
        "sourceCommit": sha,
        "files": entries,
    }
    _write_text_lf(target_dir / MANIFEST_NAME, json.dumps(manifest, indent=2) + "\n")

    if not verify:
        return {"upstreamCommit": sha, "fileCount": len(entries)}
    return verify_vendored_sizing_engine(target_dir, source_dir=resolved_src)


def verify_vendored_sizing_engine(
    target_dir: Path = DEFAULT_TARGET_DIR,
    *,
    source_dir: Path | None = None,
) -> dict[str, Any]:
    resolved_target = target_dir.resolve()
    mpath = resolved_target / MANIFEST_NAME
    if not mpath.is_file():
        raise FileNotFoundError(f"Missing {mpath}")

    manifest_raw = mpath.read_bytes()
    if manifest_raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"{MANIFEST_NAME}: UTF-8 BOM forbidden")
    if b"\r" in manifest_raw:
        raise ValueError(f"{MANIFEST_NAME}: CR/CRLF line endings forbidden")

    manifest = json.loads(manifest_raw.decode("utf-8"))
    errors: list[str] = []

    if manifest.get("schemaVersion") != MANIFEST_SCHEMA:
        errors.append(f"{mpath}: unexpected schemaVersion {manifest.get('schemaVersion')!r}")
    if manifest.get("upstreamRepo") != UPSTREAM_REPO:
        errors.append(f"{mpath}: upstreamRepo must be {UPSTREAM_REPO!r}")

    commit_sha = str(manifest.get("upstreamCommit") or "")
    if not SHA_RE.match(commit_sha):
        errors.append(f"{mpath}: upstreamCommit must be 40 lowercase hex chars, got {commit_sha!r}")
    if manifest.get("sourceCommit") != commit_sha:
        errors.append(f"{mpath}: sourceCommit must match upstreamCommit")

    files = manifest.get("files") or {}
    if set(files.keys()) != set(EXPECTED_FILES.keys()):
        errors.append(
            f"{mpath}: file keys mismatch; expected {sorted(EXPECTED_FILES)}, got {sorted(files.keys())}"
        )

    actual_disk = {
        p.name for p in resolved_target.iterdir() if p.is_file() and p.name != MANIFEST_NAME
    }
    if actual_disk != set(EXPECTED_FILES.keys()):
        errors.append(
            f"{resolved_target}: disk inventory mismatch; expected {sorted(EXPECTED_FILES)}, got {sorted(actual_disk)}"
        )

    unexpected_dirs = [
        p.name for p in resolved_target.iterdir() if p.is_dir() and p.name != "__pycache__"
    ]
    if unexpected_dirs:
        errors.append(f"{resolved_target}: unexpected subdirectories {sorted(unexpected_dirs)}")

    for name, expected_up_path in sorted(EXPECTED_FILES.items()):
        meta = files.get(name)
        if not isinstance(meta, dict):
            errors.append(f"{mpath}: missing manifest entry for {name}")
            continue
        if meta.get("upstreamPath") != expected_up_path:
            errors.append(
                f"{name}: upstreamPath mismatch (expected {expected_up_path!r}, got {meta.get('upstreamPath')!r})"
            )
        fpath = resolved_target / name
        if not fpath.is_file() or fpath.is_symlink():
            errors.append(f"{name}: missing or symlink vendored file at {fpath}")
            continue
        raw = fpath.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{name}: UTF-8 BOM forbidden")
        if b"\r" in raw:
            errors.append(f"{name}: CR/CRLF line endings forbidden")

        actual_sha = _sha256_bytes(raw)
        if actual_sha != meta.get("vendoredSha256"):
            errors.append(
                f"{name}: vendoredSha256 mismatch (expected {meta.get('vendoredSha256')}, got {actual_sha})"
            )
        if len(raw) != meta.get("bytes"):
            errors.append(f"{name}: byte size mismatch (expected {meta.get('bytes')}, got {len(raw)})")
        if meta.get("upstreamSha256") != meta.get("vendoredSha256"):
            errors.append(f"{name}: upstreamSha256 must match vendoredSha256")

        if source_dir is not None:
            try:
                up_raw = _read_upstream_bytes(source_dir, expected_up_path, commit_sha=commit_sha)
            except (FileNotFoundError, RuntimeError) as exc:
                errors.append(f"{name}: {exc}")
            else:
                up_sha = _sha256_bytes(up_raw)
                if up_sha != meta.get("upstreamSha256"):
                    errors.append(f"{name}: upstreamSha256 mismatch against {source_dir}")

    if errors:
        raise ValueError("Sizing engine vendor verification failed:\n- " + "\n- ".join(errors))

    lock_path = resolved_target / "retail-catalog.lock.json"
    snap_path = resolved_target / "retail-catalog.snapshot.json"
    lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    pricing_mod = _load_pricing_module(resolved_target)
    try:
        catalog = pricing_mod.verify_and_load_catalog(
            snap_path,
            lock_path,
            strict_stale=False,
            now_utc=lock_data.get("pricedAtUtc"),
        )
    except (pricing_mod.PricingError, ValueError) as exc:
        raise ValueError(f"Catalog integrity check failed: {exc}") from exc

    return {
        "schemaVersion": MANIFEST_SCHEMA,
        "upstreamRepo": UPSTREAM_REPO,
        "upstreamCommit": commit_sha,
        "fileCount": len(files),
        "catalogSha256": catalog.get("_catalogSha256"),
        "pricedAtUtc": catalog.get("pricedAtUtc"),
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministically vendor and verify avd-ops sizing_cost_engine and retail pricing catalog.",
    )
    parser.add_argument("--source", help="Path to local avd-ops checkout for syncing or upstream verification.")
    parser.add_argument("--commit", help="40-char lowercase hex avd-ops commit SHA.")
    parser.add_argument(
        "--target-dir",
        default=str(DEFAULT_TARGET_DIR),
        help="Target vendored sizing_engine directory.",
    )
    parser.add_argument("--verify", action="store_true", help="Verify manifest, hashes, LF-only, and catalog integrity.")
    args = parser.parse_args(argv)

    target_dir = Path(args.target_dir).resolve()
    source_dir = Path(args.source).resolve() if args.source else None

    try:
        if args.verify:
            report = verify_vendored_sizing_engine(target_dir, source_dir=source_dir)
        elif source_dir is not None:
            report = sync_from_source(source_dir, target_dir, commit_sha=args.commit, verify=True)
        else:
            parser.error("Provide --verify or --source <path>.")
            return 2
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        print(f"sizing_engine_sync: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
