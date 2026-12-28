#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Builds the Tier 0 + Zone A static artifacts for AVD Workbench (ADR 0055, ADR 0064).

Pure Python standard library only. Never writes into tracked repo directories by default;
requires --out <output_dir>.

Outputs inside <output_dir>:
1. swa/                          Azure Static Web Apps bundle (Zone A + Zone B) with
                                 staticwebapp.config.json (/.auth/me 403 and Zone A routes before /*),
                                 deploy-manifest.json (SHA-256 inventory), and
                                 {deploy,assess,status}/*-offline.zip.
2. offline/                      Staged classic-script file:// offline copy of /deploy/.
3. offline-assess/               Staged classic-script file:// offline copy of /assess/.
4. offline-status/               Staged classic-script file:// offline copy of /status/.
5. federalavd-deploy-offline.zip Self-contained classic-script ZIP archive of offline/.
6. avd-assess-offline.zip        Self-contained classic-script ZIP archive of offline-assess/.
7. avd-status-offline.zip        Self-contained classic-script ZIP archive of offline-status/.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import posixpath
import re
import shutil
import sys
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_APP_DIR = ROOT / "buddy" / "app"

CSP_HEADER = (
    "default-src 'self'; "
    "connect-src 'self'; "
    "img-src 'self'; "
    "style-src 'self'; "
    "script-src 'self'; "
    "font-src 'self'; "
    "worker-src 'self'; "
    "manifest-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "require-trusted-types-for 'script'; "
    "trusted-types default"
)

DEPLOY_CSP_HEADER = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self'; "
    "font-src 'self'; "
    "connect-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "object-src 'none'"
)

REFERRER_POLICY = "no-referrer"
DEFAULT_PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=()"

MAX_OFFLINE_ZIP_BYTES = 256 * 1024  # 262,144 B
MAX_SWA_UNCOMPRESSED_BYTES = 2621440  # 2.5 MiB
MAX_ROUTE_INITIAL_JS_GZ_BYTES = 80 * 1024  # 81,920 B
MAX_DEPLOY_INITIAL_JS_GZ_BYTES = 96 * 1024  # 98,304 B
MAX_TOTAL_BUNDLE_GZ_BYTES = 400 * 1024  # 409,600 B

CORE_OFFLINE_FONTS = (
    "inter-latin-400-normal.woff2",
    "inter-latin-600-normal.woff2",
    "schibsted-grotesk-latin-600-normal.woff2",
    "ibm-plex-mono-latin-400-normal.woff2",
)
CORE_OFFLINE_FONTS_RAW_BYTES = 88108

DEPLOY_REQUIRED_FILES = (
    "index.html",
    "deploy.css",
    "deploy-theme.js",
    "deploy-data.js",
    "deploy-core.js",
    "deploy-page.js",
    "deploy-contract.json",
    "deploy-config.schema.json",
    "deploy-checkpoint.schema.json",
    "federalavd-schema-snapshot.json",
    "federalavd-naming-snapshot.json",
    "retail-prices.snapshot.json",
    "federalavd-handoff.schema.json",
    "federalavd-handoff.lock.json",
    "byo-deployer-handoff.schema.json",
    "caf-binding.schema.json",
    "caf-binding.lock.json",
    "package.json",
)

ASSESS_REQUIRED_FILES = (
    "index.html",
    "portal.css",
    "portal-config.js",
    "assess-catalog.js",
    "assess-core.js",
    "portal.js",
    "portal-state.schema.json",
)

STATUS_REQUIRED_FILES = (
    "index.html",
    "status.css",
    "status.js",
    "status-bundle.schema.json",
)

ENGINE_FILES = (
    "core.js",
    "blocks.js",
    "runin.js",
    "statelines.js",
    "redact.js",
)

DS_CSS_FILES = (
    "avd-ops.css",
    "avd-ops-portal.css",
    "avd-ops-shell.css",
)

BRAND_FILES = (
    "mark.svg",
    "favicon.svg",
)

SURFACE_ZIPS = {
    "deploy": "federalavd-deploy-offline.zip",
    "assess": "avd-assess-offline.zip",
    "status": "avd-status-offline.zip",
}

FORBIDDEN_ARCHIVE_NAMES = (
    "vendor-manifest.json",
    "sw.js",
    "assets/theme.js",
    "assets/engine/probe.js",
    "probe.js",
)

FORBIDDEN_CDN_TOKENS = (
    "unpkg",
    "jsdelivr",
    "cdnjs",
    "fonts.googleapis.com",
)

FORBIDDEN_REF_TOKENS = (
    "probe.js",
    "assets/theme.js",
    "sw.js",
    "axe-core",
)

BANNED_PUBLIC_TERMS = (
    "ai-" + "brain",
    "me" + "2",
    "avd-" + "sandbox",
)

_ZIP_FIXED_DATE_TIME = (2026, 1, 1, 0, 0, 0)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sri_sha384(data: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def _strip_js_comments(text: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"//.*", "", no_block)


def _strip_html_comments(text: str) -> str:
    return re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)


def _write_text_lf(path: Path, text: str) -> None:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(normalized)


def _ensure_icons(app_dir: Path) -> None:
    if (app_dir / "icons" / "icon-512.png").is_file():
        return
    if app_dir.resolve() != DEFAULT_APP_DIR.resolve():
        return
    scripts_dir = str(ROOT / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import build_buddy_icons

    build_buddy_icons.build_icons(ROOT)


def rewrite_offline_html(html: str) -> str:
    """Rewrite hosted Zone A index.html for self-contained classic-script file:// execution."""
    out = html.replace("\r\n", "\n").replace("\r", "\n")

    # Strip SRI integrity and crossorigin attributes (Chromium/Edge block SRI on file:// null origins).
    def _strip_sri_attrs(match: re.Match[str]) -> str:
        attrs = match.group(2)
        cleaned = re.sub(r'\s+integrity\s*=\s*(?:"[^"]*"|\'[^\']*\')', "", attrs, flags=re.IGNORECASE)
        cleaned = re.sub(r'\s+crossorigin(?:\s*=\s*(?:"[^"]*"|\'[^\']*\'|[^\s>]+))?', "", cleaned, flags=re.IGNORECASE)
        return f"<{match.group(1)}{cleaned}>"

    out = re.sub(r"<(link|script)\b([^>]*)>", _strip_sri_attrs, out, flags=re.IGNORECASE)
    out = out.replace("../assets/", "assets/")

    # Strip self-referential offline archive download links.
    out = out.replace(
        '<a href="federalavd-deploy-offline.zip" download="federalavd-deploy-offline.zip">download the offline archive (.zip)</a>',
        "run this local offline copy",
    )
    out = out.replace(
        '<a class="btnlink secondary" href="federalavd-deploy-offline.zip" download="federalavd-deploy-offline.zip">Download offline archive (.zip)</a>',
        '<span class="muted">You are viewing a local or offline copy.</span>',
    )

    def _replace_zip_anchor(match: re.Match[str]) -> str:
        tag = match.group(0)
        if "btnlink" in tag:
            return '<span class="muted">You are viewing a local or offline copy.</span>'
        return "run this local offline copy"

    out = re.sub(
        r'<a\b[^>]*href=(["\'])[^"\']*(?:federalavd-deploy-offline|avd-assess-offline|avd-status-offline)\.zip\1[^>]*>.*?</a>',
        _replace_zip_anchor,
        out,
        flags=re.DOTALL | re.IGNORECASE,
    )

    # Rewrite relative inter-surface links to canonical public avd-ops.app URLs for file:// use.
    out = re.sub(
        r'href=(["\'])\.\./deploy/(?:index\.html)?\1',
        r'href=\1https://avd-ops.app/deploy/\1',
        out,
    )
    out = re.sub(
        r'href=(["\'])\.\./(?:portal|assess)/(?:index\.html)?\1',
        r'href=\1https://avd-ops.app/assess/\1',
        out,
    )
    out = re.sub(
        r'href=(["\'])\.\./status/(?:index\.html)?\1',
        r'href=\1https://avd-ops.app/status/\1',
        out,
    )
    out = re.sub(
        r'href=(["\'])\.\./interrogate/(?:index\.html)?\1',
        r'href=\1https://avd-ops.app/interrogate/\1',
        out,
    )
    out = re.sub(
        r'href=(["\'])\.\./(?:index\.html)?\1',
        r'href=\1https://avd-ops.app/workbench/\1',
        out,
    )

    # Rewrite self-directory link ./ to index.html so every relative link resolves to a ZIP member.
    out = re.sub(
        r'href=(["\'])\./\1',
        r'href=\1index.html\1',
        out,
    )
    return out


def _copy_offline_surface(app_dir: Path, surface: str, offline_dir: Path) -> None:
    required_by_surface = {
        "deploy": DEPLOY_REQUIRED_FILES,
        "assess": ASSESS_REQUIRED_FILES,
        "status": STATUS_REQUIRED_FILES,
    }
    if surface not in required_by_surface:
        raise ValueError(f"Unsupported offline surface: {surface!r}")

    src_dir = app_dir / surface
    assets_src = app_dir / "assets"
    if not src_dir.is_dir():
        raise FileNotFoundError(f"Missing {surface} directory: {src_dir}")
    for req in required_by_surface[surface]:
        if not (src_dir / req).is_file():
            raise FileNotFoundError(f"Missing required {surface} file: {src_dir / req}")

    if offline_dir.exists():
        shutil.rmtree(offline_dir)
    (offline_dir / "assets" / "brand").mkdir(parents=True, exist_ok=True)
    (offline_dir / "assets" / "fonts").mkdir(parents=True, exist_ok=True)
    if surface in ("deploy", "assess"):
        (offline_dir / "assets" / "engine").mkdir(parents=True, exist_ok=True)

    for src_file in sorted(src_dir.iterdir()):
        if not src_file.is_file():
            continue
        if src_file.name in ("vendor-manifest.json", "index.html") or src_file.suffix.lower() == ".zip":
            continue
        shutil.copy2(src_file, offline_dir / src_file.name)

    rewritten_html = rewrite_offline_html((src_dir / "index.html").read_text(encoding="utf-8"))
    _write_text_lf(offline_dir / "index.html", rewritten_html)

    core_fonts = set(CORE_OFFLINE_FONTS)
    for name in DS_CSS_FILES:
        src = assets_src / name
        if not src.is_file():
            raise FileNotFoundError(f"Missing design-system CSS: {src}")
        if name == "avd-ops.css":
            css_text = src.read_text(encoding="utf-8")

            def _keep_core_font_face(match: re.Match[str]) -> str:
                block = match.group(0)
                url_match = re.search(r'url\(\s*["\']?fonts/([^"\')\s]+)["\']?\s*\)', block)
                if url_match and url_match.group(1) not in core_fonts:
                    return ""
                return block

            css_text = re.sub(r"@font-face\s*\{[^}]*\}\s*\n?", _keep_core_font_face, css_text)
            _write_text_lf(offline_dir / "assets" / name, css_text)
        else:
            shutil.copy2(src, offline_dir / "assets" / name)

    if surface in ("assess", "status"):
        pt_src = assets_src / "portal-theme.js"
        if not pt_src.is_file():
            raise FileNotFoundError(f"Missing portal-theme.js: {pt_src}")
        shutil.copy2(pt_src, offline_dir / "assets" / "portal-theme.js")

    if surface in ("deploy", "assess"):
        for name in ENGINE_FILES:
            src = assets_src / "engine" / name
            if not src.is_file():
                raise FileNotFoundError(f"Missing engine script: {src}")
            shutil.copy2(src, offline_dir / "assets" / "engine" / name)

    for name in BRAND_FILES:
        src = assets_src / "brand" / name
        if not src.is_file():
            raise FileNotFoundError(f"Missing brand asset: {src}")
        shutil.copy2(src, offline_dir / "assets" / "brand" / name)

    fonts_dir = assets_src / "fonts"
    license_file = fonts_dir / "LICENSE"
    if not license_file.is_file():
        raise FileNotFoundError(f"Missing fonts LICENSE: {license_file}")
    shutil.copy2(license_file, offline_dir / "assets" / "fonts" / "LICENSE")

    for font_name in CORE_OFFLINE_FONTS:
        font_src = fonts_dir / font_name
        if not font_src.is_file():
            raise FileNotFoundError(f"Missing core offline font: {font_src}")
        shutil.copy2(font_src, offline_dir / "assets" / "fonts" / font_name)


def _copy_offline_payload(app_dir: Path, offline_dir: Path) -> None:
    _copy_offline_surface(app_dir, "deploy", offline_dir)


def _write_deterministic_zip(source_dir: Path, zip_path: Path) -> None:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in source_dir.rglob("*") if p.is_file())
    with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in files:
            rel = file_path.relative_to(source_dir).as_posix()
            info = zipfile.ZipInfo(filename=rel, date_time=_ZIP_FIXED_DATE_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, file_path.read_bytes())


class _OfflineHtmlInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.inline_style_tags: list[str] = []
        self.inline_event_attrs: list[str] = []
        self.style_elements: int = 0
        self.module_scripts: list[str] = []
        self.inline_scripts: list[str] = []
        self.sri_attrs: list[str] = []
        self.remote_asset_urls: list[str] = []
        self.relative_refs: list[str] = []
        self._in_script = False
        self._current_script_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if "style" in attr_map:
            self.inline_style_tags.append(tag_l)
        for attr_name in attr_map:
            if attr_name.startswith("on"):
                self.inline_event_attrs.append(f"{tag_l}[{attr_name}]")
            if attr_name in ("integrity", "crossorigin"):
                self.sri_attrs.append(f"{tag_l}[{attr_name}]")

        if tag_l == "style":
            self.style_elements += 1

        if tag_l == "script":
            self._in_script = True
            self._current_script_chunks = []
            if attr_map.get("type", "").strip().lower() == "module":
                self.module_scripts.append(attr_map.get("src", "<inline>"))
            if "src" in attr_map:
                src = attr_map["src"]
                if re.match(r"^https?://", src, flags=re.IGNORECASE):
                    self.remote_asset_urls.append(src)
                else:
                    self.relative_refs.append(src)
        elif tag_l in ("link", "img", "a"):
            ref_key = "src" if tag_l == "img" else "href"
            if ref_key in attr_map:
                ref = attr_map[ref_key]
                if tag_l == "link" and re.match(r"^https?://", ref, flags=re.IGNORECASE):
                    if attr_map.get("rel", "").lower() != "canonical":
                        self.remote_asset_urls.append(ref)
                elif not re.match(r"^(?:https?:|mailto:|#|data:|blob:)", ref, flags=re.IGNORECASE):
                    self.relative_refs.append(ref)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            body = "".join(self._current_script_chunks).strip()
            if body:
                self.inline_scripts.append(body[:80])
            self._in_script = False
            self._current_script_chunks = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._current_script_chunks.append(data)


def verify_offline_zip(zip_path: Path, *, surface: str = "deploy") -> dict[str, Any]:
    """Verify classic-script file:// invariants inside an offline Zone A archive ZIP."""
    if not zip_path.is_file():
        raise FileNotFoundError(f"Offline archive ZIP not found: {zip_path}")

    required_by_surface = {
        "deploy": DEPLOY_REQUIRED_FILES,
        "assess": ASSESS_REQUIRED_FILES,
        "status": STATUS_REQUIRED_FILES,
    }
    if surface not in required_by_surface:
        raise ValueError(f"Unsupported offline surface: {surface!r}")

    errors: list[str] = []
    zip_bytes = zip_path.stat().st_size
    if zip_bytes > MAX_OFFLINE_ZIP_BYTES:
        errors.append(f"{zip_path.name} raw size {zip_bytes} B > {MAX_OFFLINE_ZIP_BYTES} B (256 KiB)")

    with zipfile.ZipFile(zip_path, mode="r") as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            errors.append(f"Corrupt ZIP entry: {bad_member}")
        names = set(zf.namelist())

        for forbidden in FORBIDDEN_ARCHIVE_NAMES:
            if forbidden in names:
                errors.append(f"Forbidden file present in offline ZIP: {forbidden}")
        if any("axe-core" in n.lower() for n in names):
            errors.append("axe-core must not be bundled in offline ZIP")

        for req in required_by_surface[surface]:
            if req not in names:
                errors.append(f"Missing {surface} file in offline ZIP: {req}")
        if surface in ("deploy", "assess"):
            for name in ENGINE_FILES:
                if f"assets/engine/{name}" not in names:
                    errors.append(f"Missing engine file in offline ZIP: assets/engine/{name}")
        if surface in ("assess", "status") and "assets/portal-theme.js" not in names:
            errors.append("Missing assets/portal-theme.js in offline ZIP")
        for name in DS_CSS_FILES:
            if f"assets/{name}" not in names:
                errors.append(f"Missing CSS file in offline ZIP: assets/{name}")
        for name in BRAND_FILES:
            if f"assets/brand/{name}" not in names:
                errors.append(f"Missing brand SVG in offline ZIP: assets/brand/{name}")
        if "assets/fonts/LICENSE" not in names:
            errors.append("Missing assets/fonts/LICENSE in offline ZIP")

        woff2_members = sorted(n for n in names if n.startswith("assets/fonts/") and n.endswith(".woff2"))
        expected_woff2 = sorted(f"assets/fonts/{f}" for f in CORE_OFFLINE_FONTS)
        if woff2_members != expected_woff2:
            errors.append(f"Font subset mismatch in offline ZIP: expected {expected_woff2}, got {woff2_members}")
        else:
            font_raw_sum = sum(len(zf.read(m)) for m in woff2_members)
            if font_raw_sum != CORE_OFFLINE_FONTS_RAW_BYTES:
                errors.append(
                    f"Core 4-font raw bytes mismatch: expected {CORE_OFFLINE_FONTS_RAW_BYTES}, got {font_raw_sum}"
                )

        if "index.html" in names:
            html = zf.read("index.html").decode("utf-8")
            inspector = _OfflineHtmlInspector()
            inspector.feed(html)
            if inspector.module_scripts:
                errors.append(f'Forbidden type="module" script(s) in index.html: {inspector.module_scripts}')
            if inspector.inline_scripts:
                errors.append(f"Forbidden inline script body in index.html: {inspector.inline_scripts}")
            if inspector.style_elements:
                errors.append("Forbidden <style> element in index.html")
            if inspector.inline_style_tags:
                errors.append(f"Forbidden inline style attribute on tags: {inspector.inline_style_tags}")
            if inspector.inline_event_attrs:
                errors.append(f"Forbidden inline event handlers: {inspector.inline_event_attrs}")
            if inspector.sri_attrs:
                errors.append(f"Forbidden SRI/crossorigin attributes in file:// offline index.html: {inspector.sri_attrs}")
            if inspector.remote_asset_urls:
                errors.append(f"Forbidden remote asset URL(s) in index.html: {inspector.remote_asset_urls}")

            html_nc = _strip_html_comments(html)
            for cdn in FORBIDDEN_CDN_TOKENS:
                if cdn in html_nc.lower():
                    errors.append(f"Forbidden CDN token {cdn!r} in index.html")
            for tok in FORBIDDEN_REF_TOKENS:
                if tok in html_nc.lower():
                    errors.append(f"Forbidden reference {tok!r} in index.html")
            if 'type="module"' in html_nc.lower() or "type='module'" in html_nc.lower():
                errors.append('Forbidden type="module" in index.html')
            if re.search(
                r'(?:href|src)\s*=\s*["\'][^"\']*(?:federalavd-deploy-offline|avd-assess-offline|avd-status-offline)\.zip',
                html_nc,
                flags=re.IGNORECASE,
            ):
                errors.append("Self-referential offline .zip link survived in offline index.html")

            for ref in inspector.relative_refs:
                clean = ref.split("#", 1)[0].split("?", 1)[0]
                if not clean or clean not in names:
                    errors.append(f"Broken relative reference in offline index.html: {ref!r}")

        for member in sorted(names):
            if member.endswith((".html", ".js", ".css", ".json", ".svg")):
                raw_member = zf.read(member)
                if b"\r\n" in raw_member:
                    errors.append(f"CRLF line endings forbidden in offline ZIP member: {member}")
            if member.endswith(".css"):
                css_text = zf.read(member).decode("utf-8")
                css_dir = posixpath.dirname(member)
                for url_match in re.finditer(r'url\(\s*["\']?([^"\')\s]+)["\']?\s*\)', css_text):
                    ref = url_match.group(1)
                    if re.match(r"^(?:https?:|data:|#)", ref, flags=re.IGNORECASE):
                        continue
                    clean_ref = ref.split("#", 1)[0].split("?", 1)[0]
                    joined = f"{css_dir}/{clean_ref}" if css_dir else clean_ref
                    norm = posixpath.normpath(joined)
                    if norm not in names:
                        errors.append(f"Broken CSS url() reference in {member}: {ref!r} -> {norm}")
            if not member.endswith(".js"):
                continue
            code_nc = _strip_js_comments(zf.read(member).decode("utf-8"))
            lower_nc = code_nc.lower()
            if 'type="module"' in lower_nc or "type='module'" in lower_nc:
                errors.append(f'Forbidden type="module" in {member}')
            for cdn in FORBIDDEN_CDN_TOKENS:
                if cdn in lower_nc:
                    errors.append(f"Forbidden CDN token {cdn!r} in {member}")
            for tok in FORBIDDEN_REF_TOKENS:
                if tok in lower_nc:
                    errors.append(f"Forbidden reference {tok!r} in {member}")

    if errors:
        raise ValueError("Offline ZIP verification failed:\n- " + "\n- ".join(errors))

    return {
        "surface": surface,
        "zipPath": str(zip_path),
        "memberCount": len(names),
        "zipBytes": zip_bytes,
    }


def build_staticwebapp_config() -> dict[str, Any]:
    """Return Azure Static Web Apps config with /.auth/me 403 and Zone A routes strictly before /*."""
    zone_a_headers = {
        "Content-Security-Policy": DEPLOY_CSP_HEADER,
        "X-Frame-Options": "DENY",
        "Referrer-Policy": REFERRER_POLICY,
        "X-Content-Type-Options": "nosniff",
        "Permissions-Policy": DEFAULT_PERMISSIONS_POLICY,
        "Cache-Control": "no-store",
    }
    zone_b_headers = {
        "Content-Security-Policy": CSP_HEADER,
        "Referrer-Policy": REFERRER_POLICY,
        "X-Content-Type-Options": "nosniff",
        "Permissions-Policy": DEFAULT_PERMISSIONS_POLICY,
    }
    return {
        "routes": [
            {
                "route": "/.auth/me",
                "statusCode": 403,
            },
            {
                "route": "/.auth/me/*",
                "statusCode": 403,
            },
            {
                "route": "/deploy",
                "redirect": "/deploy/",
                "statusCode": 302,
                "headers": dict(zone_a_headers),
            },
            {
                "route": "/deploy/*",
                "headers": dict(zone_a_headers),
            },
            {
                "route": "/assess",
                "redirect": "/assess/",
                "statusCode": 302,
                "headers": dict(zone_a_headers),
            },
            {
                "route": "/assess/*",
                "headers": dict(zone_a_headers),
            },
            {
                "route": "/status",
                "redirect": "/status/",
                "statusCode": 302,
                "headers": dict(zone_a_headers),
            },
            {
                "route": "/status/*",
                "headers": dict(zone_a_headers),
            },
            {
                "route": "/*",
                "headers": dict(zone_b_headers),
            },
        ],
        "globalHeaders": dict(zone_b_headers),
        "navigationFallback": {
            "rewrite": "/index.html",
            "exclude": [
                "/deploy",
                "/deploy/*",
                "/assess",
                "/assess/*",
                "/status",
                "/status/*",
                "/api/*",
                "/assets/*",
                "/icons/*",
                "/sw.js",
                "/manifest.webmanifest",
            ],
        },
        "mimeTypes": {
            ".webmanifest": "application/manifest+json",
            ".woff2": "font/woff2",
            ".svg": "image/svg+xml",
            ".zip": "application/zip",
        },
    }


def _copy_swa_bundle(app_dir: Path, swa_dir: Path, zip_paths: dict[str, Path]) -> None:
    if swa_dir.exists():
        shutil.rmtree(swa_dir)

    shutil.copytree(
        app_dir,
        swa_dir,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"),
    )

    for surface, zip_src in zip_paths.items():
        target_dir = swa_dir / surface
        target_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(zip_src, target_dir / SURFACE_ZIPS[surface])

    swa_cfg = build_staticwebapp_config()
    _write_text_lf(swa_dir / "staticwebapp.config.json", json.dumps(swa_cfg, indent=2) + "\n")

    files_inventory: dict[str, dict[str, Any]] = {}
    for file_path in sorted(p for p in swa_dir.rglob("*") if p.is_file()):
        rel = file_path.relative_to(swa_dir).as_posix()
        data = file_path.read_bytes()
        files_inventory[rel] = {
            "sha256": _sha256_bytes(data),
            "bytes": len(data),
        }

    manifest = {
        "schemaVersion": "workbench-deploy-manifest/v1",
        "tier": 0,
        "trustZone": "A+B",
        "cspProfiles": {
            "zoneA": {
                "routes": ["/deploy", "/deploy/*", "/assess", "/assess/*", "/status", "/status/*"],
                "contentSecurityPolicy": DEPLOY_CSP_HEADER,
            },
            "zoneB": {
                "routes": ["/*"],
                "contentSecurityPolicy": CSP_HEADER,
            },
        },
        "artifacts": {
            "offlineZip": {
                "path": "deploy/federalavd-deploy-offline.zip",
                "sha256": files_inventory["deploy/federalavd-deploy-offline.zip"]["sha256"],
                "bytes": files_inventory["deploy/federalavd-deploy-offline.zip"]["bytes"],
            },
            "assessOfflineZip": {
                "path": "assess/avd-assess-offline.zip",
                "sha256": files_inventory["assess/avd-assess-offline.zip"]["sha256"],
                "bytes": files_inventory["assess/avd-assess-offline.zip"]["bytes"],
            },
            "statusOfflineZip": {
                "path": "status/avd-status-offline.zip",
                "sha256": files_inventory["status/avd-status-offline.zip"]["sha256"],
                "bytes": files_inventory["status/avd-status-offline.zip"]["bytes"],
            },
        },
        "files": files_inventory,
    }
    _write_text_lf(swa_dir / "deploy-manifest.json", json.dumps(manifest, indent=2) + "\n")


class _HostedSriParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, str, str | None, str | None, bool]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs}
        if t == "link" and (attr_map.get("rel") or "").lower() == "stylesheet":
            href = attr_map.get("href") or ""
            if not re.match(r"^(?:https?:)?//", href, flags=re.IGNORECASE):
                self.tags.append((t, href, attr_map.get("integrity"), attr_map.get("crossorigin"), True))
        elif t == "script" and "src" in attr_map:
            src = attr_map.get("src") or ""
            if not re.match(r"^(?:https?:)?//", src, flags=re.IGNORECASE):
                self.tags.append((t, src, attr_map.get("integrity"), attr_map.get("crossorigin"), "defer" in attr_map))


def _verify_hosted_sri(swa_dir: Path, surface: str, errors: list[str]) -> None:
    html_path = swa_dir / surface / "index.html"
    if not html_path.is_file():
        errors.append(f"Missing hosted SWA HTML: {html_path}")
        return
    parser = _HostedSriParser()
    parser.feed(html_path.read_text(encoding="utf-8"))
    if not parser.tags:
        errors.append(f"{surface}/index.html has no local script/stylesheet tags")
        return
    for tag, ref, sri, crossorigin, has_defer in parser.tags:
        clean = ref.split("#", 1)[0].split("?", 1)[0]
        resolved = (html_path.parent / clean).resolve()
        if not resolved.is_file():
            errors.append(f"{surface}/index.html: missing SRI target {ref!r}")
            continue
        expected = _sri_sha384(resolved.read_bytes())
        if sri != expected:
            errors.append(f"{surface}/index.html: SRI mismatch for {ref!r} (expected {expected}, got {sri!r})")
        if crossorigin != "anonymous":
            errors.append(f"{surface}/index.html: crossorigin='anonymous' required on {ref!r}")
        if tag == "script" and surface in ("assess", "status") and ref != "../assets/portal-theme.js" and not has_defer:
            errors.append(f"{surface}/index.html: body script {ref!r} missing defer attribute")


def _verify_vendor_manifests(swa_dir: Path, errors: list[str]) -> None:
    for surface in ("deploy", "assess", "status"):
        mpath = swa_dir / surface / "vendor-manifest.json"
        if not mpath.is_file():
            errors.append(f"Missing vendor-manifest.json in swa/{surface}/")
            continue
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        commit_key = "sourceCommit" if surface == "deploy" else "upstreamCommit"
        commit_val = str(manifest.get(commit_key) or "")
        if not re.match(r"^[0-9a-f]{40}$", commit_val):
            errors.append(f"swa/{surface}/vendor-manifest.json: invalid {commit_key} {commit_val!r}")
        for rel, meta in (manifest.get("files") or {}).items():
            fpath = swa_dir / rel
            if not fpath.is_file():
                errors.append(f"swa/{surface}/vendor-manifest.json missing file: {rel}")
                continue
            actual_sha = _sha256_bytes(fpath.read_bytes())
            if actual_sha != meta.get("vendoredSha256"):
                errors.append(f"swa/{surface}/vendor-manifest.json SHA-256 mismatch for {rel}")


def _verify_byte_budgets(swa_dir: Path, errors: list[str]) -> dict[str, int]:
    def _gz_sum(rel_paths: tuple[str, ...]) -> int:
        total = 0
        for rel in rel_paths:
            fpath = swa_dir / rel
            if not fpath.is_file():
                errors.append(f"Byte budget missing file: {rel}")
                continue
            total += len(gzip.compress(fpath.read_bytes(), mtime=0))
        return total

    zone_b_js = _gz_sum(("app.js", "workbench.js", "fixtures.js", "assets/portal-theme.js"))
    deploy_js = _gz_sum(
        (
            "deploy/deploy-theme.js",
            "deploy/deploy-data.js",
            "deploy/deploy-core.js",
            "deploy/deploy-page.js",
            *(f"assets/engine/{name}" for name in ENGINE_FILES),
        )
    )
    assess_js = _gz_sum(
        (
            "assess/portal-config.js",
            "assess/assess-catalog.js",
            "assess/assess-core.js",
            "assess/portal.js",
            "assets/portal-theme.js",
            *(f"assets/engine/{name}" for name in ENGINE_FILES),
        )
    )
    status_js = _gz_sum(("status/status.js", "assets/portal-theme.js"))

    for label, val, limit in (
        ("zone_b_js", zone_b_js, MAX_ROUTE_INITIAL_JS_GZ_BYTES),
        ("deploy_js", deploy_js, MAX_DEPLOY_INITIAL_JS_GZ_BYTES),
        ("assess_js", assess_js, MAX_ROUTE_INITIAL_JS_GZ_BYTES),
        ("status_js", status_js, MAX_ROUTE_INITIAL_JS_GZ_BYTES),
    ):
        if val > limit:
            errors.append(f"{label} gzipped size {val} B > {limit} B")

    total_paths = (
        "index.html",
        "app.css",
        "app.js",
        "workbench.js",
        "fixtures.js",
        "manifest.webmanifest",
        "assets/avd-ops.css",
        "assets/avd-ops-portal.css",
        "assets/avd-ops-shell.css",
        "assets/adopter-palettes.css",
        "assets/portal-theme.js",
        "assets/brand/favicon.svg",
        "assets/brand/mark.svg",
        *(f"assets/fonts/{f}" for f in CORE_OFFLINE_FONTS),
        *(f"deploy/{f}" for f in DEPLOY_REQUIRED_FILES),
        *(f"assess/{f}" for f in ASSESS_REQUIRED_FILES),
        *(f"status/{f}" for f in STATUS_REQUIRED_FILES),
        *(f"assets/engine/{f}" for f in ENGINE_FILES),
    )
    total_gz = _gz_sum(total_paths)
    if total_gz > MAX_TOTAL_BUNDLE_GZ_BYTES:
        errors.append(f"Combined total_paths gzipped size {total_gz} B > {MAX_TOTAL_BUNDLE_GZ_BYTES} B")

    swa_uncompressed = sum(p.stat().st_size for p in swa_dir.rglob("*") if p.is_file())
    if swa_uncompressed > MAX_SWA_UNCOMPRESSED_BYTES:
        errors.append(f"SWA total uncompressed size {swa_uncompressed} B > {MAX_SWA_UNCOMPRESSED_BYTES} B (2.5 MiB)")

    return {
        "zoneBJsGz": zone_b_js,
        "deployJsGz": deploy_js,
        "assessJsGz": assess_js,
        "statusJsGz": status_js,
        "totalPathsGz": total_gz,
        "swaUncompressedBytes": swa_uncompressed,
    }


def _verify_public_safety(swa_dir: Path, errors: list[str]) -> None:
    allow_file = ROOT / "scripts" / "public-ids.txt"
    allowed_guids: set[str] = set()
    if allow_file.is_file():
        allowed_guids = {
            m.lower()
            for m in re.findall(
                r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
                allow_file.read_text(encoding="utf-8"),
                re.MULTILINE,
            )
        }
    guid_re = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

    for p in sorted(swa_dir.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in (".html", ".js", ".css", ".json", ".svg", ".webmanifest"):
            continue
        txt = p.read_text(encoding="utf-8")
        low = txt.lower()
        for banned in BANNED_PUBLIC_TERMS:
            if banned in low:
                errors.append(f"Banned public term {banned!r} in swa/{p.relative_to(swa_dir).as_posix()}")
        if allowed_guids:
            for g in guid_re.findall(txt):
                if g.lower() not in allowed_guids:
                    errors.append(f"Unallowlisted GUID {g} in swa/{p.relative_to(swa_dir).as_posix()}")


def verify_swa_bundle(swa_dir: Path) -> dict[str, Any]:
    """Verify SWA bundle route ordering, CSP headers, navigation exclusions, SRI, manifests, and budgets."""
    errors: list[str] = []
    cfg_path = swa_dir / "staticwebapp.config.json"
    manifest_path = swa_dir / "deploy-manifest.json"

    for surface, zip_name in SURFACE_ZIPS.items():
        swa_zip = swa_dir / surface / zip_name
        if not swa_zip.is_file():
            errors.append(f"Missing SWA offline zip copy: {swa_zip}")
        else:
            verify_offline_zip(swa_zip, surface=surface)

    if not cfg_path.is_file():
        errors.append(f"Missing {cfg_path}")
    if not manifest_path.is_file():
        errors.append(f"Missing {manifest_path}")

    if cfg_path.is_file():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        routes = cfg.get("routes") or []
        route_names = [r.get("route") for r in routes]
        required_routes = ("/.auth/me", "/.auth/me/*", "/deploy", "/deploy/*", "/assess", "/assess/*", "/status", "/status/*", "/*")
        for required_route in required_routes:
            if required_route not in route_names:
                errors.append(f"Missing route {required_route!r} in staticwebapp.config.json")
        if all(r in route_names for r in required_routes):
            idx_root = route_names.index("/*")
            for pre_route in ("/.auth/me", "/.auth/me/*", "/deploy", "/deploy/*", "/assess", "/assess/*", "/status", "/status/*"):
                if route_names.index(pre_route) >= idx_root:
                    errors.append(f"Route {pre_route!r} must precede /* in staticwebapp.config.json")
            if "/.auth/*" in route_names:
                idx_auth_wild = route_names.index("/.auth/*")
                if route_names.index("/.auth/me") >= idx_auth_wild or route_names.index("/.auth/me/*") >= idx_auth_wild:
                    errors.append("/.auth/me and /.auth/me/* must precede /.auth/*")

        by_route = {r.get("route"): r for r in routes}
        for auth_me in ("/.auth/me", "/.auth/me/*"):
            entry = by_route.get(auth_me) or {}
            if entry.get("statusCode") != 403 or type(entry.get("statusCode")) is not int:
                errors.append(f"Route {auth_me!r} must set integer statusCode 403")

        for bare in ("/deploy", "/assess", "/status"):
            entry = by_route.get(bare) or {}
            if entry.get("statusCode") != 302 or entry.get("redirect") != bare + "/":
                errors.append(f"Bare route {bare!r} must 302 redirect to {bare + '/'!r}")

        for za in ("/deploy", "/deploy/*", "/assess", "/assess/*", "/status", "/status/*"):
            hdrs = (by_route.get(za) or {}).get("headers") or {}
            if hdrs.get("Content-Security-Policy") != DEPLOY_CSP_HEADER:
                errors.append(f"Route {za!r} Content-Security-Policy mismatch")
            if hdrs.get("X-Frame-Options") != "DENY":
                errors.append(f"Route {za!r} X-Frame-Options mismatch")
            if hdrs.get("Referrer-Policy") != REFERRER_POLICY:
                errors.append(f"Route {za!r} Referrer-Policy mismatch")
            if hdrs.get("X-Content-Type-Options") != "nosniff":
                errors.append(f"Route {za!r} X-Content-Type-Options mismatch")
            if hdrs.get("Permissions-Policy") != DEFAULT_PERMISSIONS_POLICY:
                errors.append(f"Route {za!r} Permissions-Policy mismatch")
            if hdrs.get("Cache-Control") != "no-store":
                errors.append(f"Route {za!r} Cache-Control mismatch")

        zb_hdrs = (by_route.get("/*") or {}).get("headers") or {}
        if zb_hdrs.get("Content-Security-Policy") != CSP_HEADER:
            errors.append("Route '/*' Content-Security-Policy mismatch")
        if (cfg.get("globalHeaders") or {}).get("Content-Security-Policy") != CSP_HEADER:
            errors.append("globalHeaders Content-Security-Policy mismatch")

        nav_excludes = set(((cfg.get("navigationFallback") or {}).get("exclude")) or [])
        for req_ex in (
            "/deploy",
            "/deploy/*",
            "/assess",
            "/assess/*",
            "/status",
            "/status/*",
            "/api/*",
            "/assets/*",
            "/icons/*",
            "/sw.js",
            "/manifest.webmanifest",
        ):
            if req_ex not in nav_excludes:
                errors.append(f"navigationFallback.exclude missing {req_ex!r}")

    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("tier") != 0 or manifest.get("trustZone") != "A+B":
            errors.append("deploy-manifest.json tier/trustZone mismatch")
        for rel, meta in (manifest.get("files") or {}).items():
            fpath = swa_dir / rel
            if not fpath.is_file():
                errors.append(f"deploy-manifest.json missing file on disk: {rel}")
                continue
            raw = fpath.read_bytes()
            if len(raw) != meta.get("bytes") or _sha256_bytes(raw) != meta.get("sha256"):
                errors.append(f"deploy-manifest.json SHA-256/byte mismatch for {rel}")

    _verify_vendor_manifests(swa_dir, errors)
    _verify_hosted_sri(swa_dir, "deploy", errors)
    _verify_hosted_sri(swa_dir, "assess", errors)
    _verify_hosted_sri(swa_dir, "status", errors)
    budgets = _verify_byte_budgets(swa_dir, errors)
    _verify_public_safety(swa_dir, errors)

    if errors:
        raise ValueError("SWA bundle verification failed:\n- " + "\n- ".join(errors))

    return {
        "swaDir": str(swa_dir),
        "fileCount": len((manifest.get("files") or {}) if manifest_path.is_file() else {}),
        "budgets": budgets,
    }


def build_artifacts(
    out_dir: Path,
    *,
    app_dir: Path = DEFAULT_APP_DIR,
    verify: bool = False,
) -> dict[str, Any]:
    """Build SWA and offline ZIP artifacts into out_dir."""
    resolved_app = app_dir.resolve()
    resolved_out = out_dir.resolve()
    resolved_out.mkdir(parents=True, exist_ok=True)

    _ensure_icons(resolved_app)

    offline_dirs = {
        "deploy": resolved_out / "offline",
        "assess": resolved_out / "offline-assess",
        "status": resolved_out / "offline-status",
    }
    zip_paths = {
        surface: resolved_out / zip_name
        for surface, zip_name in SURFACE_ZIPS.items()
    }
    swa_dir = resolved_out / "swa"

    for surface, off_dir in offline_dirs.items():
        _copy_offline_surface(resolved_app, surface, off_dir)
        _write_deterministic_zip(off_dir, zip_paths[surface])

    _copy_swa_bundle(resolved_app, swa_dir, zip_paths)

    zip_reports = {
        surface: verify_offline_zip(zpath, surface=surface)
        for surface, zpath in zip_paths.items()
    }
    swa_report = verify_swa_bundle(swa_dir) if verify else {"swaDir": str(swa_dir)}

    return {
        "outDir": str(resolved_out),
        "offlineDir": str(offline_dirs["deploy"]),
        "zip": zip_reports["deploy"],
        "zips": zip_reports,
        "swa": swa_report,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Build Tier 0 + Zone A static SWA and classic-script file:// offline ZIP artifacts.",
    )
    parser.add_argument(
        "--out",
        required=True,
        help="Required output directory (outside tracked repo paths).",
    )
    parser.add_argument(
        "--app-dir",
        default=str(DEFAULT_APP_DIR),
        help="Source buddy/app directory (defaults to buddy/app).",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Run strict post-build verification on both SWA and offline ZIP artifacts.",
    )
    args = parser.parse_args(argv)

    try:
        report = build_artifacts(
            Path(args.out),
            app_dir=Path(args.app_dir),
            verify=args.verify,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"build_artifacts: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
