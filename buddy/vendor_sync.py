#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Deterministic vendoring and verification for Zone A Assess, Status & Deploy surfaces.

Pure Python standard library only.

Usage:
  python3 buddy/vendor_sync.py --source ../avd-current-state --commit <40-char-sha>
  python3 buddy/vendor_sync.py --deploy-source ../avd-ops --deploy-commit <40-char-sha>
  python3 buddy/vendor_sync.py --commit <40-char-sha>
  python3 buddy/vendor_sync.py --verify
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_APP_DIR = ROOT / "buddy" / "app"

UPSTREAM_REPO = "avd-ops/avd-current-state"
ASSESS_MANIFEST_SCHEMA = "assess-vendor-manifest/v1"
STATUS_MANIFEST_SCHEMA = "status-vendor-manifest/v1"
ASSESS_TRANSFORM_ID = "assess-html-sri-v1"
STATUS_TRANSFORM_ID = "status-html-workbench-links-v1"

DEPLOY_UPSTREAM_REPO = "avd-ops/avd-ops"
DEPLOY_MANIFEST_SCHEMA = "deploy-vendor-manifest/v1"
DEPLOY_TRANSFORM_ID = "deploy-html-workbench-links-sri-v1"

SHA_RE = re.compile(r"^[0-9a-f]{40}$")

ASSESS_FILES = (
    "index.html",
    "portal.css",
    "portal-config.js",
    "assess-catalog.js",
    "assess-core.js",
    "portal.js",
    "portal-state.schema.json",
)

STATUS_FILES = (
    "index.html",
    "status.css",
    "status.js",
    "status-bundle.schema.json",
)

DEPLOY_FILES = (
    "byo-deployer-handoff.schema.json",
    "caf-binding.lock.json",
    "caf-binding.schema.json",
    "deploy-checkpoint.schema.json",
    "deploy-config.schema.json",
    "deploy-contract.json",
    "deploy-core.js",
    "deploy-data.js",
    "deploy-page.js",
    "deploy-theme.js",
    "deploy.css",
    "federalavd-handoff.lock.json",
    "federalavd-handoff.schema.json",
    "federalavd-naming-snapshot.json",
    "federalavd-schema-snapshot.json",
    "index.html",
    "package.json",
    "retail-prices.snapshot.json",
)

ENGINE_FILES = (
    "core.js",
    "blocks.js",
    "runin.js",
    "statelines.js",
    "redact.js",
)

SHARED_THEME_KEY = "assets/portal-theme.js"

_DEPLOY_SWITCHER_RE = re.compile(
    r'<nav\s+class="switcher"\s+aria-label="avd-ops tools">.*?</nav>',
    flags=re.DOTALL,
)
_DEPLOY_SWITCHER_REPLACEMENT = (
    '<nav class="switcher" aria-label="avd-ops tools">'
    '<a href="https://avd-ops.dev/">Docs</a>'
    '<a href="../">Workbench</a>'
    '<a href="./" aria-current="true">Deploy</a>'
    '<a href="../assess/">Assess</a>'
    '<a href="https://avd-ops.app/benchmark/">Benchmark</a>'
    '<a href="https://avd-ops.dev/blog/index.html">Blog</a>'
    '<a href="../status/">Status</a>'
    "</nav>"
)


class _LocalSriAuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, str, str | None, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs}
        if t == "link" and (attr_map.get("rel") or "").lower() == "stylesheet":
            href = attr_map.get("href") or ""
            if href and not re.match(r"^(?:https?:)?//", href, flags=re.IGNORECASE):
                self.tags.append((t, href, attr_map.get("integrity"), attr_map.get("crossorigin")))
        elif t == "script" and "src" in attr_map:
            src = attr_map.get("src") or ""
            if src and not re.match(r"^(?:https?:)?//", src, flags=re.IGNORECASE):
                self.tags.append((t, src, attr_map.get("integrity"), attr_map.get("crossorigin")))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sri_sha384(data: bytes) -> str:
    digest = hashlib.sha384(data).digest()
    return "sha384-" + base64.b64encode(digest).decode("ascii")


def _normalize_lf_bytes(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def _write_bytes_lf(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_normalize_lf_bytes(data))


def _write_text_lf(path: Path, text: str) -> None:
    _write_bytes_lf(path, text.encode("utf-8"))


def _resolve_local_asset(base_dir: Path, app_dir: Path, ref: str) -> Path:
    clean = ref.split("#", 1)[0].split("?", 1)[0]
    resolved = (base_dir / clean).resolve()
    app_resolved = app_dir.resolve()
    if resolved != app_resolved and app_resolved not in resolved.parents:
        raise ValueError(f"Asset reference escapes buddy/app/: {ref!r}")
    if not resolved.is_file():
        raise FileNotFoundError(f"Referenced local asset missing on disk: {ref!r} -> {resolved}")
    return resolved


def _apply_local_sri(html: str, base_dir: Path, app_dir: Path) -> str:
    def _update_attrs(attrs: str, target: str) -> str:
        resolved = _resolve_local_asset(base_dir, app_dir, target)
        sri = _sri_sha384(resolved.read_bytes())
        cleaned = re.sub(r'\s+integrity\s*=\s*(?:"[^"]*"|\'[^\']*\')', "", attrs, flags=re.IGNORECASE)
        cleaned = re.sub(r'\s+crossorigin(?:\s*=\s*(?:"[^"]*"|\'[^\']*\'|[^\s>]+))?', "", cleaned, flags=re.IGNORECASE)
        cleaned = cleaned.rstrip()
        return f'{cleaned} integrity="{sri}" crossorigin="anonymous"'

    def _replace_link(match: re.Match[str]) -> str:
        attrs = match.group(1)
        rel_m = re.search(r'\brel\s*=\s*(["\'])([^"\']+)\1', attrs, flags=re.IGNORECASE)
        href_m = re.search(r'\bhref\s*=\s*(["\'])([^"\']+)\1', attrs, flags=re.IGNORECASE)
        if not rel_m or not href_m:
            return match.group(0)
        if rel_m.group(2).strip().lower() != "stylesheet":
            return match.group(0)
        href = href_m.group(2)
        if re.match(r"^(?:https?:)?//", href, flags=re.IGNORECASE):
            return match.group(0)
        return f"<link{_update_attrs(attrs, href)}>"

    def _replace_script(match: re.Match[str]) -> str:
        attrs = match.group(1)
        src_m = re.search(r'\bsrc\s*=\s*(["\'])([^"\']+)\1', attrs, flags=re.IGNORECASE)
        if not src_m:
            return match.group(0)
        src = src_m.group(2)
        if re.match(r"^(?:https?:)?//", src, flags=re.IGNORECASE):
            return match.group(0)
        return f"<script{_update_attrs(attrs, src)}>"

    out = re.sub(r"<link\b([^>]*)>", _replace_link, html, flags=re.IGNORECASE)
    out = re.sub(r"<script\b([^>]*)>", _replace_script, out, flags=re.IGNORECASE)
    return out


def _verify_html_sri(html_text: str, base_dir: Path, app_dir: Path, rel_html: str, errors: list[str]) -> None:
    parser = _LocalSriAuditParser()
    parser.feed(html_text)
    if not parser.tags:
        errors.append(f"{rel_html}: no local stylesheet or script tags found")
        return
    for tag, ref, sri, crossorigin in parser.tags:
        try:
            resolved = _resolve_local_asset(base_dir, app_dir, ref)
        except (FileNotFoundError, ValueError) as exc:
            errors.append(f"{rel_html}: {exc}")
            continue
        expected_sri = _sri_sha384(resolved.read_bytes())
        if sri != expected_sri:
            errors.append(f"{rel_html}: <{tag}> {ref!r} integrity mismatch (expected {expected_sri}, got {sri!r})")
        if crossorigin != "anonymous":
            errors.append(f"{rel_html}: <{tag}> {ref!r} must set crossorigin='anonymous'")


def transform_assess_html(upstream_html: str, app_dir: Path) -> str:
    """Deterministic assess-html-sri-v1 transform for buddy/app/assess/index.html."""
    out = upstream_html.replace("\r\n", "\n").replace("\r", "\n")
    out = out.replace('href="https://avd-ops.app/workbench/"', 'href="../"')
    out = out.replace('href="https://avd-ops.app/deploy/"', 'href="../deploy/"')
    out = out.replace('href="https://avd-ops.app/status/"', 'href="../status/"')

    if "avd-assess-offline.zip" not in out:
        anchor = '<button type="button" class="secondary" id="reset">Start over</button>'
        replacement = (
            '<div class="actions">\n'
            '    <a class="btnlink secondary" href="avd-assess-offline.zip" download="avd-assess-offline.zip">Download offline archive (.zip)</a>\n'
            '    <span class="muted">Self-contained classic-script bundle for local <code>file://</code> use.</span>\n'
            '  </div>\n'
            '  <div class="actions">\n'
            '    <button type="button" class="secondary" id="reset">Start over</button>'
        )
        target_block = '  <div class="actions">\n    ' + anchor
        if target_block not in out:
            raise ValueError("Unable to locate Start over anchor in assess/index.html")
        out = out.replace(target_block, "  " + replacement, 1)

    return _apply_local_sri(out, app_dir / "assess", app_dir)


def transform_status_html(upstream_html: str, app_dir: Path) -> str:
    """Deterministic status-html-workbench-links-v1 transform for buddy/app/status/index.html."""
    out = upstream_html.replace("\r\n", "\n").replace("\r", "\n")
    out = out.replace('href="https://avd-ops.app/workbench/"', 'href="../"')
    out = out.replace('href="https://avd-ops.app/deploy/"', 'href="../deploy/"')
    out = out.replace('href="https://avd-ops.app/assess/"', 'href="../assess/"')
    out = out.replace('href="../portal/"', 'href="../assess/"')

    if "avd-status-offline.zip" not in out:
        anchor = "        </div>\n\n        <div class=\"card\">\n          <div class=\"sec-head\">\n            <h3>Private Companion Repo Daily Workflow</h3>"
        replacement = (
            '          <div class="actions">\n'
            '            <a class="btnlink secondary" href="avd-status-offline.zip" download="avd-status-offline.zip">Download offline archive (.zip)</a>\n'
            '          </div>\n'
            + anchor
        )
        if anchor not in out:
            raise ValueError("Unable to locate automation card anchor in status/index.html")
        out = out.replace(anchor, replacement, 1)

    return _apply_local_sri(out, app_dir / "status", app_dir)


def transform_deploy_html(upstream_html: str, app_dir: Path) -> str:
    """Deterministic deploy-html-workbench-links-sri-v1 transform for buddy/app/deploy/index.html."""
    out = upstream_html.replace("\r\n", "\n").replace("\r", "\n")
    out = out.replace(
        '<link rel="canonical" href="https://avd-ops.app/workbench/deploy/">',
        '<link rel="canonical" href="https://avd-ops.app/deploy/">',
    )
    if not _DEPLOY_SWITCHER_RE.search(out):
        raise ValueError("Unable to locate nav.switcher anchor in deploy/index.html")
    out = _DEPLOY_SWITCHER_RE.sub(_DEPLOY_SWITCHER_REPLACEMENT, out, count=1)
    return _apply_local_sri(out, app_dir / "deploy", app_dir)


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


def _build_manifest(
    *,
    schema_version: str,
    commit_sha: str,
    source_paths: list[str],
    entries: dict[str, dict[str, Any]],
    upstream_repo: str = UPSTREAM_REPO,
) -> dict[str, Any]:
    return {
        "schemaVersion": schema_version,
        "upstreamRepo": upstream_repo,
        "upstreamCommit": commit_sha,
        "sourceRepo": upstream_repo,
        "sourceCommit": commit_sha,
        "sourcePaths": source_paths,
        "files": entries,
    }


def sync_from_source(
    source_dir: Path,
    app_dir: Path,
    commit_sha: str,
    *,
    verify: bool = True,
) -> dict[str, Any]:
    if not SHA_RE.match(commit_sha):
        raise ValueError(f"Commit SHA must be 40 lowercase hex chars, got {commit_sha!r}")
    src_site = source_dir.resolve() / "site"
    if not (src_site / "portal").is_dir() or not (src_site / "status").is_dir():
        raise FileNotFoundError(f"Missing site/portal or site/status in {source_dir}")

    # 1. Copy shared portal-theme.js byte-identically
    theme_src = src_site / "assets" / "portal-theme.js"
    if not theme_src.is_file():
        raise FileNotFoundError(f"Missing {theme_src}")
    theme_bytes = _normalize_lf_bytes(theme_src.read_bytes())
    _write_bytes_lf(app_dir / SHARED_THEME_KEY, theme_bytes)
    theme_sha = _sha256_bytes(theme_bytes)
    theme_entry = {
        "upstreamPath": "site/assets/portal-theme.js",
        "upstreamSha256": theme_sha,
        "vendoredSha256": theme_sha,
        "modified": False,
        "transform": "copy",
    }

    # 2. Copy non-HTML assess files first so SRI hashes match exact bytes on disk
    assess_dir = app_dir / "assess"
    assess_dir.mkdir(parents=True, exist_ok=True)
    assess_entries: dict[str, dict[str, Any]] = {}
    for name in ASSESS_FILES:
        if name == "index.html":
            continue
        up_bytes = _normalize_lf_bytes((src_site / "portal" / name).read_bytes())
        _write_bytes_lf(assess_dir / name, up_bytes)
        sha = _sha256_bytes(up_bytes)
        assess_entries[f"assess/{name}"] = {
            "upstreamPath": f"site/portal/{name}",
            "upstreamSha256": sha,
            "vendoredSha256": sha,
            "modified": False,
            "transform": "copy",
        }

    # 3. Copy non-HTML status files first so SRI hashes match exact bytes on disk
    status_dir = app_dir / "status"
    status_dir.mkdir(parents=True, exist_ok=True)
    status_entries: dict[str, dict[str, Any]] = {}
    for name in STATUS_FILES:
        if name == "index.html":
            continue
        up_bytes = _normalize_lf_bytes((src_site / "status" / name).read_bytes())
        _write_bytes_lf(status_dir / name, up_bytes)
        sha = _sha256_bytes(up_bytes)
        status_entries[f"status/{name}"] = {
            "upstreamPath": f"site/status/{name}",
            "upstreamSha256": sha,
            "vendoredSha256": sha,
            "modified": False,
            "transform": "copy",
        }

    # 4. Transform assess/index.html & status/index.html deterministically with SHA-384 SRI
    assess_up_html = _normalize_lf_bytes((src_site / "portal" / "index.html").read_bytes())
    assess_out_bytes = transform_assess_html(assess_up_html.decode("utf-8"), app_dir).encode("utf-8")
    _write_bytes_lf(assess_dir / "index.html", assess_out_bytes)
    assess_entries["assess/index.html"] = {
        "upstreamPath": "site/portal/index.html",
        "upstreamSha256": _sha256_bytes(assess_up_html),
        "vendoredSha256": _sha256_bytes(assess_out_bytes),
        "modified": True,
        "transform": ASSESS_TRANSFORM_ID,
        "localAdaptations": [
            "Switcher Workbench/Deploy/Status links set to relative ../, ../deploy/, ../status/",
            "Exposed avd-assess-offline.zip download link in Settings sheet",
            "Recomputed SHA-384 integrity and crossorigin='anonymous' on all local stylesheets and scripts",
        ],
    }
    assess_entries[SHARED_THEME_KEY] = dict(theme_entry)

    status_up_html = _normalize_lf_bytes((src_site / "status" / "index.html").read_bytes())
    status_out_bytes = transform_status_html(status_up_html.decode("utf-8"), app_dir).encode("utf-8")
    _write_bytes_lf(status_dir / "index.html", status_out_bytes)
    status_entries["status/index.html"] = {
        "upstreamPath": "site/status/index.html",
        "upstreamSha256": _sha256_bytes(status_up_html),
        "vendoredSha256": _sha256_bytes(status_out_bytes),
        "modified": True,
        "transform": STATUS_TRANSFORM_ID,
        "localAdaptations": [
            "Rewrote ../portal/ -> ../assess/ and https://avd-ops.app/workbench/ -> ../ (H11)",
            "Switcher Deploy/Assess links set to relative ../deploy/, ../assess/",
            "Exposed avd-status-offline.zip download link in Lab & companion repo card",
            "Recomputed SHA-384 integrity and crossorigin='anonymous' on all local stylesheets and scripts",
        ],
    }
    status_entries[SHARED_THEME_KEY] = dict(theme_entry)

    assess_manifest = _build_manifest(
        schema_version=ASSESS_MANIFEST_SCHEMA,
        commit_sha=commit_sha,
        source_paths=["site/portal", "site/assets/portal-theme.js"],
        entries=dict(sorted(assess_entries.items())),
        upstream_repo=UPSTREAM_REPO,
    )
    status_manifest = _build_manifest(
        schema_version=STATUS_MANIFEST_SCHEMA,
        commit_sha=commit_sha,
        source_paths=["site/status", "site/assets/portal-theme.js"],
        entries=dict(sorted(status_entries.items())),
        upstream_repo=UPSTREAM_REPO,
    )

    _write_text_lf(assess_dir / "vendor-manifest.json", json.dumps(assess_manifest, indent=2) + "\n")
    _write_text_lf(status_dir / "vendor-manifest.json", json.dumps(status_manifest, indent=2) + "\n")

    if not verify:
        return {"assess": commit_sha, "status": commit_sha}
    return verify_vendored_manifests(app_dir, source_dir=source_dir)


def sync_deploy_from_source(
    deploy_source_dir: Path,
    app_dir: Path,
    commit_sha: str,
    *,
    verify: bool = True,
) -> dict[str, Any]:
    if not SHA_RE.match(commit_sha):
        raise ValueError(f"Deploy commit SHA must be 40 lowercase hex chars, got {commit_sha!r}")
    src_site = deploy_source_dir.resolve() / "site"
    if not (src_site / "deploy").is_dir() or not (src_site / "assets" / "engine").is_dir():
        raise FileNotFoundError(f"Missing site/deploy or site/assets/engine in {deploy_source_dir}")

    deploy_entries: dict[str, dict[str, Any]] = {}

    # 1. Copy the 5 classic-script engine dependencies first so SRI hashes match exact bytes on disk
    engine_dir = app_dir / "assets" / "engine"
    engine_dir.mkdir(parents=True, exist_ok=True)
    for name in ENGINE_FILES:
        up_bytes = _normalize_lf_bytes((src_site / "assets" / "engine" / name).read_bytes())
        _write_bytes_lf(engine_dir / name, up_bytes)
        sha = _sha256_bytes(up_bytes)
        deploy_entries[f"assets/engine/{name}"] = {
            "upstreamPath": f"site/assets/engine/{name}",
            "upstreamSha256": sha,
            "vendoredSha256": sha,
            "modified": False,
            "transform": "copy",
        }

    # 2. Copy non-HTML deploy files first so SRI hashes match exact bytes on disk
    deploy_dir = app_dir / "deploy"
    deploy_dir.mkdir(parents=True, exist_ok=True)
    for name in DEPLOY_FILES:
        if name == "index.html":
            continue
        up_bytes = _normalize_lf_bytes((src_site / "deploy" / name).read_bytes())
        _write_bytes_lf(deploy_dir / name, up_bytes)
        sha = _sha256_bytes(up_bytes)
        deploy_entries[f"deploy/{name}"] = {
            "upstreamPath": f"site/deploy/{name}",
            "upstreamSha256": sha,
            "vendoredSha256": sha,
            "modified": False,
            "transform": "copy",
        }

    # 3. Transform deploy/index.html deterministically with Zone A links + SHA-384 SRI
    deploy_up_html = _normalize_lf_bytes((src_site / "deploy" / "index.html").read_bytes())
    deploy_out_bytes = transform_deploy_html(deploy_up_html.decode("utf-8"), app_dir).encode("utf-8")
    _write_bytes_lf(deploy_dir / "index.html", deploy_out_bytes)
    deploy_entries["deploy/index.html"] = {
        "upstreamPath": "site/deploy/index.html",
        "upstreamSha256": _sha256_bytes(deploy_up_html),
        "vendoredSha256": _sha256_bytes(deploy_out_bytes),
        "modified": True,
        "transform": DEPLOY_TRANSFORM_ID,
        "localAdaptations": [
            "Rewrote canonical href from /workbench/deploy/ -> /deploy/",
            "Switcher Workbench/Deploy/Assess/Status links set to relative ../, ./, ../assess/, ../status/",
            "Computed SHA-384 integrity and crossorigin='anonymous' on all local stylesheets and scripts",
        ],
    }

    deploy_manifest = _build_manifest(
        schema_version=DEPLOY_MANIFEST_SCHEMA,
        commit_sha=commit_sha,
        source_paths=["site/deploy", "site/assets/engine"],
        entries=dict(sorted(deploy_entries.items())),
        upstream_repo=DEPLOY_UPSTREAM_REPO,
    )
    _write_text_lf(deploy_dir / "vendor-manifest.json", json.dumps(deploy_manifest, indent=2) + "\n")

    if not verify:
        return {"deploy": commit_sha}
    return verify_vendored_manifests(app_dir, deploy_source_dir=deploy_source_dir)


def repin_commit(app_dir: Path, commit_sha: str, *, verify: bool = True) -> dict[str, Any]:
    if not SHA_RE.match(commit_sha):
        raise ValueError(f"Commit SHA must be 40 lowercase hex chars, got {commit_sha!r}")
    for sub in ("assess", "status"):
        mpath = app_dir / sub / "vendor-manifest.json"
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        manifest["upstreamCommit"] = commit_sha
        manifest["sourceCommit"] = commit_sha
        _write_text_lf(mpath, json.dumps(manifest, indent=2) + "\n")
    if not verify:
        return {"upstreamCommit": commit_sha}
    return verify_vendored_manifests(app_dir)


def repin_deploy_commit(app_dir: Path, commit_sha: str, *, verify: bool = True) -> dict[str, Any]:
    if not SHA_RE.match(commit_sha):
        raise ValueError(f"Deploy commit SHA must be 40 lowercase hex chars, got {commit_sha!r}")
    mpath = app_dir / "deploy" / "vendor-manifest.json"
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    manifest["upstreamRepo"] = DEPLOY_UPSTREAM_REPO
    manifest["upstreamCommit"] = commit_sha
    manifest["sourceRepo"] = DEPLOY_UPSTREAM_REPO
    manifest["sourceCommit"] = commit_sha
    _write_text_lf(mpath, json.dumps(manifest, indent=2) + "\n")
    if not verify:
        return {"deployCommit": commit_sha}
    return verify_vendored_manifests(app_dir)


def _verify_single_manifest(
    app_dir: Path,
    subdir: str,
    expected_schema: str,
    expected_files: tuple[str, ...],
    html_transform_id: str,
    transform_fn: Any,
    *,
    expected_repo: str = UPSTREAM_REPO,
    extra_keys: set[str] | None = None,
    source_dir: Path | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    target_dir = app_dir / subdir
    mpath = target_dir / "vendor-manifest.json"
    if not mpath.is_file():
        raise FileNotFoundError(f"Missing {mpath}")

    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    if manifest.get("schemaVersion") != expected_schema:
        errors.append(f"{mpath}: unexpected schemaVersion {manifest.get('schemaVersion')!r}")
    if manifest.get("sourceRepo") != expected_repo:
        errors.append(f"{mpath}: sourceRepo must be {expected_repo!r}")
    if "upstreamRepo" in manifest and manifest.get("upstreamRepo") != expected_repo:
        errors.append(f"{mpath}: upstreamRepo must be {expected_repo!r}")

    commit_key = "sourceCommit" if subdir == "deploy" else "upstreamCommit"
    commit_sha = str(manifest.get(commit_key) or "")
    if not SHA_RE.match(commit_sha):
        errors.append(f"{mpath}: {commit_key} must be 40 lowercase hex chars, got {commit_sha!r}")
    if subdir == "deploy":
        if "upstreamCommit" in manifest and manifest.get("upstreamCommit") != commit_sha:
            errors.append(f"{mpath}: upstreamCommit must match sourceCommit")
    elif manifest.get("sourceCommit") != commit_sha:
        errors.append(f"{mpath}: sourceCommit must match upstreamCommit")

    expected_keys = {f"{subdir}/{name}" for name in expected_files} | (extra_keys or set())
    files = manifest.get("files") or {}
    if set(files.keys()) != expected_keys:
        errors.append(f"{mpath}: file keys mismatch; expected {sorted(expected_keys)}, got {sorted(files.keys())}")

    actual_disk = {p.name for p in target_dir.iterdir() if p.is_file() and p.name != "vendor-manifest.json"}
    if actual_disk != set(expected_files):
        errors.append(f"{target_dir}: disk inventory mismatch; expected {sorted(expected_files)}, got {sorted(actual_disk)}")

    if subdir == "deploy":
        engine_dir = app_dir / "assets" / "engine"
        if not engine_dir.is_dir():
            errors.append(f"Missing engine directory: {engine_dir}")
        else:
            actual_engine = {p.name for p in engine_dir.iterdir() if p.is_file()}
            if actual_engine != set(ENGINE_FILES):
                errors.append(
                    f"{engine_dir}: disk inventory mismatch; expected {sorted(ENGINE_FILES)}, got {sorted(actual_engine)}"
                )

    for rel, meta in files.items():
        fpath = app_dir / rel
        if not fpath.is_file():
            errors.append(f"{mpath}: missing vendored file {rel}")
            continue
        raw = fpath.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{rel}: UTF-8 BOM forbidden")
        if b"\r\n" in raw:
            errors.append(f"{rel}: CRLF line endings forbidden")
        actual_sha = _sha256_bytes(raw)
        if actual_sha != meta.get("vendoredSha256"):
            errors.append(f"{rel}: vendoredSha256 mismatch (expected {meta.get('vendoredSha256')}, got {actual_sha})")

        tmode = meta.get("transform")
        if rel == f"{subdir}/index.html":
            if tmode != html_transform_id or meta.get("modified") is not True:
                errors.append(f"{rel}: expected modified=True and transform={html_transform_id!r}")
            html_text = raw.decode("utf-8")
            re_transformed = transform_fn(html_text, app_dir).encode("utf-8")
            if re_transformed != raw:
                errors.append(f"{rel}: deterministic transform {html_transform_id} is not idempotent on disk")
            _verify_html_sri(html_text, target_dir, app_dir, rel, errors)
        else:
            if tmode != "copy" or meta.get("modified") is not False:
                errors.append(f"{rel}: expected modified=False and transform='copy'")
            if meta.get("upstreamSha256") != meta.get("vendoredSha256"):
                errors.append(f"{rel}: unmodified copy must have upstreamSha256 == vendoredSha256")

        if source_dir is not None:
            up_path = source_dir.resolve() / str(meta.get("upstreamPath", ""))
            if not up_path.is_file():
                errors.append(f"{rel}: upstream file not found at {up_path}")
            else:
                up_bytes = _normalize_lf_bytes(up_path.read_bytes())
                up_sha = _sha256_bytes(up_bytes)
                if up_sha != meta.get("upstreamSha256"):
                    errors.append(f"{rel}: upstreamSha256 mismatch vs {up_path}")
                if rel == f"{subdir}/index.html":
                    expected_bytes = transform_fn(up_bytes.decode("utf-8"), app_dir).encode("utf-8")
                    if expected_bytes != raw:
                        errors.append(f"{rel}: transformed upstream HTML does not match vendored file on disk")

    if errors:
        raise ValueError(f"Vendor verification failed for {subdir}:\n- " + "\n- ".join(errors))

    return {
        "subdir": subdir,
        "upstreamCommit": commit_sha,
        "fileCount": len(files),
    }


def verify_vendored_manifests(
    app_dir: Path = DEFAULT_APP_DIR,
    *,
    source_dir: Path | None = None,
    deploy_source_dir: Path | None = None,
) -> dict[str, Any]:
    resolved_app = app_dir.resolve()
    assess_res = _verify_single_manifest(
        resolved_app,
        "assess",
        ASSESS_MANIFEST_SCHEMA,
        ASSESS_FILES,
        ASSESS_TRANSFORM_ID,
        transform_assess_html,
        expected_repo=UPSTREAM_REPO,
        extra_keys={SHARED_THEME_KEY},
        source_dir=source_dir,
    )
    status_res = _verify_single_manifest(
        resolved_app,
        "status",
        STATUS_MANIFEST_SCHEMA,
        STATUS_FILES,
        STATUS_TRANSFORM_ID,
        transform_status_html,
        expected_repo=UPSTREAM_REPO,
        extra_keys={SHARED_THEME_KEY},
        source_dir=source_dir,
    )
    if assess_res["upstreamCommit"] != status_res["upstreamCommit"]:
        raise ValueError(
            f"Assess ({assess_res['upstreamCommit']}) and Status ({status_res['upstreamCommit']}) "
            "upstreamCommit values do not match"
        )
    deploy_res = _verify_single_manifest(
        resolved_app,
        "deploy",
        DEPLOY_MANIFEST_SCHEMA,
        DEPLOY_FILES,
        DEPLOY_TRANSFORM_ID,
        transform_deploy_html,
        expected_repo=DEPLOY_UPSTREAM_REPO,
        extra_keys={f"assets/engine/{name}" for name in ENGINE_FILES},
        source_dir=deploy_source_dir,
    )
    return {
        "upstreamRepo": UPSTREAM_REPO,
        "upstreamCommit": assess_res["upstreamCommit"],
        "deployRepo": DEPLOY_UPSTREAM_REPO,
        "deployCommit": deploy_res["upstreamCommit"],
        "assess": assess_res,
        "status": status_res,
        "deploy": deploy_res,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministically vendor and verify Zone A Assess, Status & Deploy files.",
    )
    parser.add_argument("--source", help="Path to local avd-current-state checkout for syncing or upstream verification.")
    parser.add_argument("--commit", help="40-char lowercase hex avd-current-state commit SHA to record/re-pin.")
    parser.add_argument("--deploy-source", help="Path to local avd-ops checkout for syncing or verifying deploy/ and assets/engine/.")
    parser.add_argument("--deploy-commit", help="40-char lowercase hex avd-ops commit SHA to record/re-pin.")
    parser.add_argument("--app-dir", default=str(DEFAULT_APP_DIR), help="Target buddy/app directory.")
    parser.add_argument("--verify", action="store_true", help="Verify vendored manifests, hashes, and transforms.")
    args = parser.parse_args(argv)

    app_dir = Path(args.app_dir).resolve()
    source_dir = Path(args.source).resolve() if args.source else None
    deploy_source_dir = Path(args.deploy_source).resolve() if args.deploy_source else None

    try:
        if args.verify:
            report = verify_vendored_manifests(
                app_dir,
                source_dir=source_dir,
                deploy_source_dir=deploy_source_dir,
            )
        elif source_dir is not None or deploy_source_dir is not None:
            if source_dir is not None:
                commit_sha = (args.commit or _git_head_sha(source_dir)).strip().lower()
                sync_from_source(source_dir, app_dir, commit_sha, verify=False)
            elif args.commit:
                repin_commit(app_dir, args.commit.strip().lower(), verify=False)

            if deploy_source_dir is not None:
                deploy_commit_sha = (args.deploy_commit or _git_head_sha(deploy_source_dir)).strip().lower()
                sync_deploy_from_source(deploy_source_dir, app_dir, deploy_commit_sha, verify=False)
            elif args.deploy_commit:
                repin_deploy_commit(app_dir, args.deploy_commit.strip().lower(), verify=False)

            report = verify_vendored_manifests(
                app_dir,
                source_dir=source_dir,
                deploy_source_dir=deploy_source_dir,
            )
        elif args.commit or args.deploy_commit:
            if args.commit:
                repin_commit(app_dir, args.commit.strip().lower(), verify=False)
            if args.deploy_commit:
                repin_deploy_commit(app_dir, args.deploy_commit.strip().lower(), verify=False)
            report = verify_vendored_manifests(app_dir)
        else:
            parser.error("Provide --verify, --source <path>, --deploy-source <path>, --commit <sha>, or --deploy-commit <sha>.")
            return 2
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"vendor_sync: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
