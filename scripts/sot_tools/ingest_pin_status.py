#!/usr/bin/env python3
"""Attestation-verified ingestion and offline trusted-store reader for pin-status.json (pure stdlib).

Connected acquisition (`ingest`) requires `gh >= 2.50`, runs `gh attestation verify` pinned to
repo `avd-ops/avd-assess`, workflow `.github/workflows/pins.yml`, ref `refs/heads/main`, and
SLSA build-provenance predicate v1, validates freshness/monotonicity/coverage, and atomically
writes the verified payload into a trusted local store.

Offline verification (`load_trusted_pin_status` / `verify-store`) reads EXCLUSIVELY from that
trusted local store -- never accepting caller-supplied digest strings -- and fails closed on
missing, tampered, expired, skewed, unattested, or incomplete coverage.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware, ServiceNow or Microsoft.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

EXPECTED_REPO = "avd-ops/avd-assess"
EXPECTED_WORKFLOW = "avd-ops/avd-assess/.github/workflows/pins.yml"
EXPECTED_REF = "refs/heads/main"
EXPECTED_PREDICATE = "https://slsa.dev/provenance/v1"
MIN_GH_VERSION = (2, 50, 0)
MAX_AGE_DAYS = 14
MAX_FUTURE_SKEW_SECONDS = 300
PIN_STATUS_SCHEMA = "avd-assess-pin-status/v1"
STORE_SCHEMA = "avd-assess-trusted-pin-store/v1"

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
UTC_TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
LEARN_PIN_RE = re.compile(r"^Learn git_commit_id ([0-9a-f]{40}), updated_at \d{4}-\d{2}-\d{2}$")
GITHUB_PIN_RE = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/(blob|tree)/[0-9a-f]{40}(?:/.*)?$")
GH_VERSION_RE = re.compile(r"\bgh version (\d+)\.(\d+)\.(\d+)")

VALID_STATUSES = {"ok", "drifted", "unavailable"}
VALID_FAILURE_CATEGORIES = {"timeout", "rate_limit", "unavailable_source", "invalid_response"}


def parse_utc(ts_str):
    if not isinstance(ts_str, str) or not UTC_TS_RE.fullmatch(ts_str):
        raise ValueError(f"invalid ISO-8601 UTC timestamp: {ts_str!r}")
    return datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def format_utc(dt):
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_gh_version(text):
    m = GH_VERSION_RE.search(text or "")
    if not m:
        raise ValueError(f"unable to parse gh version from {text!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _default_runner(cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"command failed ({' '.join(cmd)}): {proc.stderr.strip()}")
    return proc.stdout


def check_gh_version(runner=None):
    run = runner or _default_runner
    ver = parse_gh_version(run(["gh", "--version"]))
    if ver < MIN_GH_VERSION:
        raise RuntimeError(
            f"gh >= {'.'.join(map(str, MIN_GH_VERSION))} required, found {'.'.join(map(str, ver))}"
        )
    return ver


def eligible_ref_ids(index_doc):
    """Return all eligible pinned reference IDs, INCLUDING usable deprecated refs."""
    ids = set()
    for ref in (index_doc or {}).get("references") or []:
        if not isinstance(ref, dict):
            continue
        rid = ref.get("id")
        pin = str(ref.get("pin", ""))
        if isinstance(rid, str) and (LEARN_PIN_RE.match(pin) or GITHUB_PIN_RE.match(pin)):
            ids.add(rid)
    return ids


def validate_pin_status_coverage(pin_status, index_doc):
    """Validate pin-status schema, counts, statuses, and exact key equality against index_doc."""
    errs = []
    if not isinstance(pin_status, dict):
        return ["pin-status root must be an object"]
    allowed_keys = {"$schema", "schema", "checkedAtUtc", "sourceCommit", "eligibleRefCount", "references"}
    extra = set(pin_status.keys()) - allowed_keys
    if extra:
        errs.append(f"unexpected keys: {sorted(extra)}")
    if pin_status.get("schema") != PIN_STATUS_SCHEMA:
        errs.append(f"schema must be {PIN_STATUS_SCHEMA!r}")
    try:
        parse_utc(pin_status.get("checkedAtUtc"))
    except ValueError as e:
        errs.append(str(e))
    commit = pin_status.get("sourceCommit")
    if not isinstance(commit, str) or not SHA40_RE.fullmatch(commit):
        errs.append("sourceCommit must be a 40-char lowercase hex SHA")
    refs_map = pin_status.get("references")
    if not isinstance(refs_map, dict):
        return errs + ["references must be an object"]
    eligible_count = pin_status.get("eligibleRefCount")
    if not isinstance(eligible_count, int) or isinstance(eligible_count, bool) or eligible_count < 0:
        errs.append("eligibleRefCount must be a non-negative integer")
    elif eligible_count != len(refs_map):
        errs.append(f"eligibleRefCount ({eligible_count}) != len(references) ({len(refs_map)})")

    for slug, entry in refs_map.items():
        if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
            errs.append(f"invalid reference slug {slug!r}")
            continue
        if not isinstance(entry, dict):
            errs.append(f"references.{slug}: must be an object")
            continue
        status = entry.get("status")
        if status not in VALID_STATUSES:
            errs.append(f"references.{slug}: invalid status {status!r}")
            continue
        has_cat = "failureCategory" in entry
        if status == "unavailable":
            if not has_cat or entry.get("failureCategory") not in VALID_FAILURE_CATEGORIES:
                errs.append(f"references.{slug}: unavailable requires valid failureCategory")
            if set(entry.keys()) != {"status", "failureCategory"}:
                errs.append(f"references.{slug}: unexpected keys for unavailable entry")
        else:
            if has_cat:
                errs.append(f"references.{slug}: {status} must not include failureCategory")
            if set(entry.keys()) != {"status"}:
                errs.append(f"references.{slug}: unexpected keys for {status} entry")

    if index_doc is not None:
        expected_ids = eligible_ref_ids(index_doc)
        actual_ids = set(refs_map.keys())
        missing = sorted(expected_ids - actual_ids)
        extra_ids = sorted(actual_ids - expected_ids)
        if missing:
            errs.append(f"missing eligible ref(s) in pin-status: {missing[:10]}")
        if extra_ids:
            errs.append(f"unexpected ref(s) in pin-status: {extra_ids[:10]}")
    return errs


def verify_provenance_payload(attestations):
    """Validate gh attestation verify --format json output matches pinned repo/workflow/ref/predicate."""
    if not isinstance(attestations, list) or not attestations:
        raise ValueError("attestation payload must be a non-empty list")
    for item in attestations:
        if not isinstance(item, dict):
            continue
        vr = item.get("verificationResult") or {}
        stmt = vr.get("statement") or {}
        predicate_type = stmt.get("predicateType") or item.get("predicateType")
        if predicate_type != EXPECTED_PREDICATE:
            continue
        cert = (vr.get("signature") or {}).get("certificate") or {}
        source_repo = cert.get("sourceRepositoryURI") or item.get("sourceRepositoryURI") or ""
        signer_workflow = cert.get("buildSignerURI") or item.get("signerWorkflow") or ""
        source_ref = cert.get("sourceRepositoryRef") or item.get("sourceRef") or ""
        if (
            source_repo.rstrip("/") in (EXPECTED_REPO, f"https://github.com/{EXPECTED_REPO}")
            and signer_workflow.startswith(EXPECTED_WORKFLOW)
            and source_ref == EXPECTED_REF
        ):
            return {
                "repo": EXPECTED_REPO,
                "workflow": EXPECTED_WORKFLOW,
                "ref": EXPECTED_REF,
                "predicateType": EXPECTED_PREDICATE,
            }
    raise ValueError("no attestation matches pinned repo, workflow, ref, and SLSA predicate")


def _check_freshness(checked_at, now_utc, max_age_days=MAX_AGE_DAYS):
    if checked_at > now_utc + timedelta(seconds=MAX_FUTURE_SKEW_SECONDS):
        return f"checkedAtUtc {format_utc(checked_at)} is skewed into the future"
    if now_utc - checked_at > timedelta(days=max_age_days):
        return f"checkedAtUtc {format_utc(checked_at)} exceeds max age of {max_age_days} days"
    return None


def _store_path(store_dir, expected_commit):
    if not SHA40_RE.fullmatch(expected_commit):
        raise ValueError(f"expected_commit must be a 40-char lowercase hex SHA, got {expected_commit!r}")
    return Path(store_dir) / f"{expected_commit}.store.json"


def _atomic_write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-pin-store-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(obj, fh, indent=2, ensure_ascii=True)
            fh.write("\n")
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def ingest_pin_status(pin_status_path, store_dir, expected_commit, index_doc=None, now_utc=None, runner=None):
    """Verify attestation via gh >= 2.50, check freshness/monotonicity/coverage, and store atomically."""
    run = runner or _default_runner
    now = now_utc or datetime.now(UTC)
    check_gh_version(runner=run)
    target_path = _store_path(store_dir, expected_commit)
    raw_bytes = Path(pin_status_path).read_bytes()
    pin_status = json.loads(raw_bytes.decode("utf-8"))

    cov_errs = validate_pin_status_coverage(pin_status, index_doc)
    if cov_errs:
        raise ValueError("pin-status validation failed: " + "; ".join(cov_errs[:5]))
    if pin_status["sourceCommit"] != expected_commit:
        raise ValueError(f"sourceCommit {pin_status['sourceCommit']} != expected {expected_commit}")
    checked_at = parse_utc(pin_status["checkedAtUtc"])
    fresh_err = _check_freshness(checked_at, now)
    if fresh_err:
        raise ValueError(fresh_err)

    if target_path.is_file():
        existing = json.loads(target_path.read_text(encoding="utf-8"))
        prev_checked = parse_utc(existing["checkedAtUtc"])
        if checked_at < prev_checked:
            raise ValueError(
                f"non-monotonic checkedAtUtc {pin_status['checkedAtUtc']} < stored {existing['checkedAtUtc']}"
            )

    verify_cmd = [
        "gh", "attestation", "verify", str(pin_status_path),
        "--repo", EXPECTED_REPO,
        "--signer-workflow", EXPECTED_WORKFLOW,
        "--source-ref", EXPECTED_REF,
        "--predicate-type", EXPECTED_PREDICATE,
        "--format", "json",
    ]
    attestations = json.loads(run(verify_cmd))
    provenance = verify_provenance_payload(attestations)

    record = {
        "schema": STORE_SCHEMA,
        "sourceCommit": expected_commit,
        "checkedAtUtc": pin_status["checkedAtUtc"],
        "verifiedAtUtc": format_utc(now),
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "provenance": provenance,
        "pinStatusBytesB64": base64.b64encode(raw_bytes).decode("ascii"),
    }
    _atomic_write_json(target_path, record)
    return target_path


def _read_store_record(store_dir, expected_commit, index_doc, now_utc=None, max_age_days=MAX_AGE_DAYS):
    """Offline-only reader: loads strictly from trusted store_dir (no caller digest parameter)."""
    now = now_utc or datetime.now(UTC)
    try:
        path = _store_path(store_dir, expected_commit)
    except ValueError as e:
        return None, f"pin-status-unavailable: {e}"
    if not path.is_file():
        return None, "pin-status-unavailable: no trusted store record for commit"
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return None, f"pin-status-unavailable: unreadable store record ({e})"
    if not isinstance(record, dict) or record.get("schema") != STORE_SCHEMA:
        return None, "pin-status-unavailable: invalid store schema"
    if record.get("sourceCommit") != expected_commit:
        return None, "pin-status-unavailable: store sourceCommit mismatch"
    prov = record.get("provenance") or {}
    if (
        prov.get("repo") != EXPECTED_REPO
        or prov.get("workflow") != EXPECTED_WORKFLOW
        or prov.get("ref") != EXPECTED_REF
        or prov.get("predicateType") != EXPECTED_PREDICATE
    ):
        return None, "pin-status-unavailable: unpinned provenance metadata"
    digest = record.get("sha256")
    b64 = record.get("pinStatusBytesB64")
    if not isinstance(digest, str) or not SHA64_RE.fullmatch(digest) or not isinstance(b64, str):
        return None, "pin-status-unavailable: malformed store integrity fields"
    try:
        raw_bytes = base64.b64decode(b64.encode("ascii"), validate=True)
    except ValueError:
        return None, "pin-status-unavailable: corrupt base64 payload"
    if hashlib.sha256(raw_bytes).hexdigest() != digest:
        return None, "pin-status-unavailable: store sha256 mismatch"
    try:
        status_doc = json.loads(raw_bytes.decode("utf-8"))
    except ValueError:
        return None, "pin-status-unavailable: corrupt pin-status JSON"
    if status_doc.get("sourceCommit") != expected_commit:
        return None, "pin-status-unavailable: payload sourceCommit mismatch"
    try:
        checked_at = parse_utc(status_doc.get("checkedAtUtc"))
    except ValueError as e:
        return None, f"pin-status-unavailable: {e}"
    fresh_err = _check_freshness(checked_at, now, max_age_days=max_age_days)
    if fresh_err:
        return None, f"pin-status-unavailable: {fresh_err}"
    cov_errs = validate_pin_status_coverage(status_doc, index_doc)
    if cov_errs:
        return None, f"pin-status-unavailable: {cov_errs[0]}"
    return status_doc, None


def load_trusted_pin_status(store_dir, expected_commit, index_doc, now_utc=None, max_age_days=MAX_AGE_DAYS):
    """Public alias for _read_store_record."""
    return _read_store_record(store_dir, expected_commit, index_doc, now_utc=now_utc, max_age_days=max_age_days)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_in = sub.add_parser("ingest", help="Verify attestation via gh >= 2.50 and write trusted store record.")
    p_in.add_argument("--pin-status", required=True)
    p_in.add_argument("--store-dir", required=True)
    p_in.add_argument("--expected-commit", required=True)
    p_in.add_argument("--index", default="")

    p_vs = sub.add_parser("verify-store", help="Verify and read a trusted store record offline.")
    p_vs.add_argument("--store-dir", required=True)
    p_vs.add_argument("--expected-commit", required=True)
    p_vs.add_argument("--index", required=True)
    args = ap.parse_args(argv)

    if args.cmd == "ingest":
        index_doc = json.loads(Path(args.index).read_text(encoding="utf-8")) if args.index else None
        try:
            out = ingest_pin_status(args.pin_status, args.store_dir, args.expected_commit, index_doc=index_doc)
        except (OSError, RuntimeError, ValueError) as e:
            print(f"RESULT FAIL {e}", file=sys.stderr)
            return 1
        print(f"RESULT PASS ingested trusted pin-status to {out}")
        return 0

    index_doc = json.loads(Path(args.index).read_text(encoding="utf-8"))
    status_doc, err = _read_store_record(args.store_dir, args.expected_commit, index_doc)
    if err is not None:
        print("RESULT FAIL pin-status-unavailable", file=sys.stderr)
        return 1
    ref_count = int(status_doc["eligibleRefCount"])
    print(f"RESULT PASS store record valid ({ref_count} refs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
