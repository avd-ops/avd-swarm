#!/usr/bin/env python3
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Builds the two Tier 0 + Zone A static artifacts for AVD Workbench (ADR 0055, ADR 0064).

Pure Python standard library only. Never writes into tracked repo directories by default;
requires --out <output_dir>.

Outputs inside <output_dir>:
1. swa/                          Azure Static Web Apps bundle (Zone A + Zone B) with
                                 staticwebapp.config.json (Zone A /deploy* before Zone B /*),
                                 deploy-manifest.json (SHA-256 inventory), and
                                 deploy/federalavd-deploy-offline.zip.
2. offline/                      Staged classic-script file:// offline copy of /deploy/.
3. federalavd-deploy-offline.zip Self-contained classic-script ZIP archive of offline/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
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
    "form-action 'self'; "
    "object-src 'none'"
)

REFERRER_POLICY = "no-referrer"
DEFAULT_PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=()"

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
    "retail-prices.snapshot.json",
    "federalavd-handoff.schema.json",
    "federalavd-handoff.lock.json",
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

_ZIP_FIXED_DATE_TIME = (2026, 1, 1, 0, 0, 0)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
    """Rewrite deployed /deploy/index.html for self-contained classic-script file:// execution."""
    out = html.replace("\r\n", "\n").replace("\r", "\n")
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
        r'<a\b[^>]*href=(["\'])[^"\']*federalavd-deploy-offline\.zip\1[^>]*>.*?</a>',
        _replace_zip_anchor,
        out,
        flags=re.DOTALL | re.IGNORECASE,
    )

    # Rewrite relative Zone B navigation link to the public Workbench URL so file:// has no broken ../.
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


def _copy_offline_payload(app_dir: Path, offline_dir: Path) -> None:
    deploy_src = app_dir / "deploy"
    assets_src = app_dir / "assets"
    if not deploy_src.is_dir():
        raise FileNotFoundError(f"Missing deploy directory: {deploy_src}")
    for req in DEPLOY_REQUIRED_FILES:
        if not (deploy_src / req).is_file():
            raise FileNotFoundError(f"Missing required deploy file: {deploy_src / req}")

    if offline_dir.exists():
        shutil.rmtree(offline_dir)
    (offline_dir / "assets" / "engine").mkdir(parents=True, exist_ok=True)
    (offline_dir / "assets" / "brand").mkdir(parents=True, exist_ok=True)
    (offline_dir / "assets" / "fonts").mkdir(parents=True, exist_ok=True)

    for src_file in sorted(deploy_src.iterdir()):
        if not src_file.is_file():
            continue
        if src_file.name in ("vendor-manifest.json", "index.html") or src_file.suffix.lower() == ".zip":
            continue
        shutil.copy2(src_file, offline_dir / src_file.name)

    rewritten_html = rewrite_offline_html((deploy_src / "index.html").read_text(encoding="utf-8"))
    _write_text_lf(offline_dir / "index.html", rewritten_html)

    for name in DS_CSS_FILES:
        src = assets_src / name
        if not src.is_file():
            raise FileNotFoundError(f"Missing design-system CSS: {src}")
        shutil.copy2(src, offline_dir / "assets" / name)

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
    if not (fonts_dir / "LICENSE").is_file():
        raise FileNotFoundError(f"Missing fonts LICENSE: {fonts_dir / 'LICENSE'}")
    font_count = 0
    for font_file in sorted(fonts_dir.iterdir()):
        if not font_file.is_file():
            continue
        if font_file.suffix.lower() == ".woff2" or font_file.name == "LICENSE":
            shutil.copy2(font_file, offline_dir / "assets" / "fonts" / font_file.name)
            if font_file.suffix.lower() == ".woff2":
                font_count += 1
    if font_count == 0:
        raise FileNotFoundError(f"No .woff2 font files found in {fonts_dir}")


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
        self.remote_asset_urls: list[str] = []
        self.relative_refs: list[str] = []
        self._in_script = False
        self._current_script_src: str | None = None
        self._current_script_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if "style" in attr_map:
            self.inline_style_tags.append(tag_l)
        for attr_name in attr_map:
            if attr_name.startswith("on"):
                self.inline_event_attrs.append(f"{tag_l}[{attr_name}]")

        if tag_l == "style":
            self.style_elements += 1

        if tag_l == "script":
            self._in_script = True
            self._current_script_src = attr_map.get("src") or None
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
            self._current_script_src = None
            self._current_script_chunks = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._current_script_chunks.append(data)


def verify_offline_zip(zip_path: Path) -> dict[str, Any]:
    """Verify classic-script file:// invariants inside federalavd-deploy-offline.zip."""
    if not zip_path.is_file():
        raise FileNotFoundError(f"Offline archive ZIP not found: {zip_path}")

    errors: list[str] = []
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

        for req in DEPLOY_REQUIRED_FILES:
            if req not in names:
                errors.append(f"Missing deploy file in offline ZIP: {req}")
        for name in ENGINE_FILES:
            if f"assets/engine/{name}" not in names:
                errors.append(f"Missing engine file in offline ZIP: assets/engine/{name}")
        for name in DS_CSS_FILES:
            if f"assets/{name}" not in names:
                errors.append(f"Missing CSS file in offline ZIP: assets/{name}")
        for name in BRAND_FILES:
            if f"assets/brand/{name}" not in names:
                errors.append(f"Missing brand SVG in offline ZIP: assets/brand/{name}")
        if "assets/fonts/LICENSE" not in names:
            errors.append("Missing assets/fonts/LICENSE in offline ZIP")
        if not any(n.startswith("assets/fonts/") and n.endswith(".woff2") for n in names):
            errors.append("Missing .woff2 fonts in offline ZIP")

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
                r'(?:href|src)\s*=\s*["\'][^"\']*federalavd-deploy-offline\.zip',
                html_nc,
                flags=re.IGNORECASE,
            ):
                errors.append("Self-referential federalavd-deploy-offline.zip link survived in offline index.html")

            for ref in inspector.relative_refs:
                clean = ref.split("#", 1)[0].split("?", 1)[0]
                if not clean or clean not in names:
                    errors.append(f"Broken relative reference in offline index.html: {ref!r}")

        for member in sorted(names):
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
        "zipPath": str(zip_path),
        "memberCount": len(names),
        "zipBytes": zip_path.stat().st_size,
    }


def build_staticwebapp_config() -> dict[str, Any]:
    """Return Azure Static Web Apps config with Zone A /deploy* ordered strictly before Zone B /*."""
    zone_a_headers = {
        "Content-Security-Policy": DEPLOY_CSP_HEADER,
        "Referrer-Policy": REFERRER_POLICY,
        "X-Content-Type-Options": "nosniff",
        "Permissions-Policy": DEFAULT_PERMISSIONS_POLICY,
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
        },
    }


def _copy_swa_bundle(app_dir: Path, swa_dir: Path, offline_zip_path: Path) -> None:
    if swa_dir.exists():
        shutil.rmtree(swa_dir)

    shutil.copytree(
        app_dir,
        swa_dir,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"),
    )

    swa_deploy_dir = swa_dir / "deploy"
    swa_deploy_dir.mkdir(parents=True, exist_ok=True)
    swa_zip = swa_deploy_dir / "federalavd-deploy-offline.zip"
    shutil.copy2(offline_zip_path, swa_zip)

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
                "routes": ["/deploy", "/deploy/*"],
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
            }
        },
        "files": files_inventory,
    }
    _write_text_lf(swa_dir / "deploy-manifest.json", json.dumps(manifest, indent=2) + "\n")


def verify_swa_bundle(swa_dir: Path) -> dict[str, Any]:
    """Verify SWA bundle route ordering, CSP headers, navigation exclusions, and SHA-256 manifest."""
    errors: list[str] = []
    cfg_path = swa_dir / "staticwebapp.config.json"
    manifest_path = swa_dir / "deploy-manifest.json"
    swa_zip = swa_dir / "deploy" / "federalavd-deploy-offline.zip"

    if not swa_zip.is_file():
        errors.append(f"Missing SWA offline zip copy: {swa_zip}")
    if not cfg_path.is_file():
        errors.append(f"Missing {cfg_path}")
    if not manifest_path.is_file():
        errors.append(f"Missing {manifest_path}")

    if cfg_path.is_file():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        routes = cfg.get("routes") or []
        route_names = [r.get("route") for r in routes]
        for required_route in ("/deploy", "/deploy/*", "/*"):
            if required_route not in route_names:
                errors.append(f"Missing route {required_route!r} in staticwebapp.config.json")
        if all(r in route_names for r in ("/deploy", "/deploy/*", "/*")):
            idx_deploy = route_names.index("/deploy")
            idx_deploy_wild = route_names.index("/deploy/*")
            idx_root = route_names.index("/*")
            if not (idx_deploy < idx_root and idx_deploy_wild < idx_root):
                errors.append(f"Zone A routes must precede /* in staticwebapp.config.json: {route_names}")

        by_route = {r.get("route"): r for r in routes}
        for za in ("/deploy", "/deploy/*"):
            hdrs = (by_route.get(za) or {}).get("headers") or {}
            if hdrs.get("Content-Security-Policy") != DEPLOY_CSP_HEADER:
                errors.append(f"Route {za!r} Content-Security-Policy mismatch")
            if hdrs.get("Referrer-Policy") != REFERRER_POLICY:
                errors.append(f"Route {za!r} Referrer-Policy mismatch")
            if hdrs.get("X-Content-Type-Options") != "nosniff":
                errors.append(f"Route {za!r} X-Content-Type-Options mismatch")
            if hdrs.get("Permissions-Policy") != DEFAULT_PERMISSIONS_POLICY:
                errors.append(f"Route {za!r} Permissions-Policy mismatch")

        zb_hdrs = (by_route.get("/*") or {}).get("headers") or {}
        if zb_hdrs.get("Content-Security-Policy") != CSP_HEADER:
            errors.append("Route '/*' Content-Security-Policy mismatch")
        if (cfg.get("globalHeaders") or {}).get("Content-Security-Policy") != CSP_HEADER:
            errors.append("globalHeaders Content-Security-Policy mismatch")

        nav_excludes = set(((cfg.get("navigationFallback") or {}).get("exclude")) or [])
        for req_ex in ("/deploy/*", "/api/*", "/assets/*", "/icons/*", "/sw.js", "/manifest.webmanifest"):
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

    if errors:
        raise ValueError("SWA bundle verification failed:\n- " + "\n- ".join(errors))

    return {
        "swaDir": str(swa_dir),
        "fileCount": len((manifest.get("files") or {}) if manifest_path.is_file() else {}),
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

    offline_dir = resolved_out / "offline"
    zip_path = resolved_out / "federalavd-deploy-offline.zip"
    swa_dir = resolved_out / "swa"

    _copy_offline_payload(resolved_app, offline_dir)
    _write_deterministic_zip(offline_dir, zip_path)
    _copy_swa_bundle(resolved_app, swa_dir, zip_path)

    zip_report = verify_offline_zip(zip_path)
    swa_report = verify_swa_bundle(swa_dir) if verify else {"swaDir": str(swa_dir)}

    return {
        "outDir": str(resolved_out),
        "offlineDir": str(offline_dir),
        "zip": zip_report,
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
