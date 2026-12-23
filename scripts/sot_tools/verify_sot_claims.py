#!/usr/bin/env python3
"""Portable pure-stdlib offline SOT citation-integrity verifier & verbatim evidence renderer.

Implements avd-ops/docs/sot-claim-verification-spec.md sections 4.1-4.3:
- Zero third-party dependencies, zero YAML parsing, zero network calls.
- Enforces resource bounds (<= 25 claims, <= 10 citations/claim, <= 64 KB input, depth <= 8,
  <= 32 KB output) and versioned shared sot_citations regex grammar (avd-sot-grammar/v1).
- Verifies vendored bundle SHA-256 hashes (verify_pins), unconditional 3-state C26 polarity and
  canonical (cloud, capability) -> ref_ids[] bindings, cloud-scoped observation auto-discovery
  (disagrees/extends), per-proposition standing, fail-closed clouds scope, and offline freshness
  exclusively from the trusted local ingestion store.
- Drops free-form claim prose from trusted rendered evidence.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware, ServiceNow or Microsoft.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ingest_pin_status

GRAMMAR_VERSION = "avd-sot-grammar/v1"
VERIFIER_SCHEMA = "avd-assess-sot-verification/v1"

REF_CITE_RE = re.compile(r"^ref:[a-z0-9][a-z0-9-]{0,63}#[A-Za-z0-9][A-Za-z0-9.:-]{0,63}$")
OBS_CITE_RE = re.compile(r"^obs:[a-z0-9][a-z0-9-]{0,63}$")
GAP_CITE_RE = re.compile(r"^gap:[a-z0-9][a-z0-9-]{0,63}$")
C26_CITE_RE = re.compile(r"^c26:(commercial|usgov)\.[A-Za-z0-9]{1,64}$")

VALID_CLOUDS = ("commercial", "usgov")
DEFAULT_CLOUDS = ("commercial",)
VALID_CLAIM_TYPES = {"estate_measurement", "sot_citation", "negative_claim", "assumption"}
VALID_CONSEQUENCES = {"advisory", "write_precondition", "blocking"}

MAX_CLAIMS_PER_TURN = 25
MAX_CITATIONS_PER_CLAIM = 10
MAX_INPUT_BYTES = 64 * 1024
MAX_JSON_DEPTH = 8
MAX_OUTPUT_BYTES = 32 * 1024

HARD_REASONS = frozenset({
    "sot-bundle-hash-mismatch",
    "unknown-sot-ref",
    "uncited-sot-claim",
    "multiple-c26-citations",
    "c26-assertion-mismatch",
    "c26-cloud-mismatch",
    "c26-polarity-mismatch",
    "overridden-by-disagrees-obs",
    "standing-violation",
})
UNCHECKED_REASONS = frozenset({
    "c26-unknown",
    "c26-binding-missing",
    "cloud-unverified",
    "pin-status-unavailable",
    "drifted-pin-unverified",
    "pin-check-unavailable",
    "negative-claim-unverified",
})
ADVISORY_REASONS = frozenset({"deprecated-sot-ref"})
ALL_REASON_CODES = HARD_REASONS | UNCHECKED_REASONS | ADVISORY_REASONS


def classify_citation(token):
    """Return ('ref'|'obs'|'gap'|'c26', token) or (None, '<invalid-id>') on syntax mismatch."""
    if not isinstance(token, str):
        return (None, "<invalid-id>")
    if REF_CITE_RE.fullmatch(token):
        return ("ref", token)
    if OBS_CITE_RE.fullmatch(token):
        return ("obs", token)
    if GAP_CITE_RE.fullmatch(token):
        return ("gap", token)
    if C26_CITE_RE.fullmatch(token):
        return ("c26", token)
    return (None, "<invalid-id>")


def sanitize_citation_token(token):
    """Return token verbatim if valid under avd-sot-grammar/v1, else '<invalid-id>'."""
    return classify_citation(token)[1]


def _json_depth(node, depth=1):
    if isinstance(node, dict):
        if not node:
            return depth
        return max(_json_depth(v, depth + 1) for v in node.values())
    if isinstance(node, list):
        if not node:
            return depth
        return max(_json_depth(v, depth + 1) for v in node)
    return depth


def parse_bounded_input(raw_bytes_or_str):
    """Parse JSON turn input while enforcing byte, nesting-depth, claim, and citation limits."""
    if isinstance(raw_bytes_or_str, bytes):
        raw = raw_bytes_or_str
    elif isinstance(raw_bytes_or_str, str):
        raw = raw_bytes_or_str.encode("utf-8")
    else:
        raw = json.dumps(raw_bytes_or_str).encode("utf-8")
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"input payload exceeds {MAX_INPUT_BYTES} byte limit")
    doc = json.loads(raw.decode("utf-8"))
    if _json_depth(doc) > MAX_JSON_DEPTH:
        raise ValueError(f"input JSON exceeds max nesting depth {MAX_JSON_DEPTH}")
    if not isinstance(doc, dict) or not isinstance(doc.get("claims"), list):
        raise TypeError("input must be an object containing a 'claims' list")
    if len(doc["claims"]) > MAX_CLAIMS_PER_TURN:
        raise ValueError(f"claims count {len(doc['claims'])} exceeds max {MAX_CLAIMS_PER_TURN}")
    for i, claim in enumerate(doc["claims"]):
        if not isinstance(claim, dict):
            raise TypeError(f"claims[{i}] must be an object")
        cites = claim.get("sot_citations") or []
        if not isinstance(cites, list):
            raise TypeError(f"claims[{i}].sot_citations must be a list")
        if len(cites) > MAX_CITATIONS_PER_CLAIM:
            raise ValueError(f"claims[{i}].sot_citations exceeds max {MAX_CITATIONS_PER_CLAIM}")
    return doc


def _validate_clouds_list(value):
    if not isinstance(value, list) or len(value) < 1:
        return False
    if any(not isinstance(c, str) or c not in VALID_CLOUDS for c in value):
        return False
    return len(set(value)) == len(value)


def resolve_ref_clouds(ref):
    """Presence-based resolver for a reference (never falls back on truthiness)."""
    if "clouds" in ref:
        if not _validate_clouds_list(ref["clouds"]):
            return ()
        return tuple(ref["clouds"])
    return DEFAULT_CLOUDS


def resolve_claim_clouds(ref, claim):
    """Presence-based resolver for a reference claim."""
    if "clouds" in claim:
        if not _validate_clouds_list(claim["clouds"]):
            return ()
        return tuple(claim["clouds"])
    return resolve_ref_clouds(ref)


def resolve_obs_clouds(obs, ref, claim):
    """Presence-based resolver for an observation enforcing obs.clouds <= parent claim clouds."""
    parent = resolve_claim_clouds(ref, claim)
    if "clouds" in obs:
        if not _validate_clouds_list(obs["clouds"]):
            return ()
        if not set(obs["clouds"]).issubset(set(parent)):
            return ()
        return tuple(obs["clouds"])
    return parent


def _locate_bundle_file(bundle_dir, name):
    base = Path(bundle_dir)
    for rel in (Path(name), Path("contracts") / name):
        candidate = base / rel
        if candidate.is_file():
            return candidate
    return None


def verify_pins(pins_doc, bundle_dir):
    """Pure-stdlib SHA-256 verification for flat-key PINS.json entries against bundle_dir."""
    if not isinstance(pins_doc, dict) or not isinstance(pins_doc.get("files"), dict):
        return False, ["sot-bundle-hash-mismatch"]
    files = pins_doc["files"]
    if not files:
        return False, ["sot-bundle-hash-mismatch"]
    bad = []
    for name, expected in sorted(files.items()):
        if isinstance(expected, dict):
            expected_sha = expected.get("sha256", "")
        else:
            expected_sha = str(expected)
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            bad.append(f"invalid-expected-hash:{name}")
            continue
        target = _locate_bundle_file(bundle_dir, name)
        if target is None:
            bad.append(f"missing-file:{name}")
            continue
        actual_sha = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual_sha != expected_sha:
            bad.append(f"hash-mismatch:{name}")
    return (len(bad) == 0), bad


def _build_indexes(index_doc, cloud_envs_doc):
    refs_by_id = {}
    claims_by_id = {}
    obs_by_id = {}
    obs_by_parent = {}
    gaps_by_id = {}

    for ref in (index_doc or {}).get("references") or []:
        if not isinstance(ref, dict) or "id" not in ref:
            continue
        rid = ref["id"]
        refs_by_id[rid] = ref
        for c in ref.get("claims") or []:
            if isinstance(c, dict) and "id" in c:
                claims_by_id[f"ref:{rid}#{c['id']}"] = (ref, c)

    for obs in (index_doc or {}).get("observations") or []:
        if not isinstance(obs, dict) or "id" not in obs:
            continue
        obs_by_id[f"obs:{obs['id']}"] = obs
        parent_key = obs.get("claim")
        if parent_key:
            obs_by_parent.setdefault(parent_key, []).append(obs)

    for gap in (index_doc or {}).get("gaps") or []:
        if isinstance(gap, dict) and "id" in gap:
            gaps_by_id[f"gap:{gap['id']}"] = gap

    c26_caps = {}
    clouds_obj = (cloud_envs_doc or {}).get("clouds") or {}
    for cid in VALID_CLOUDS:
        c26_caps[cid] = (clouds_obj.get(cid) or {}).get("capabilities") or {}
    return refs_by_id, claims_by_id, obs_by_id, obs_by_parent, gaps_by_id, c26_caps


def _safe_https_url(val):
    if isinstance(val, str) and val.startswith("https://") and not any(ord(ch) < 32 or ord(ch) > 127 for ch in val):
        return val
    return None


def _combine_status(hard, unchecked, has_c26_match, has_sot_evidence, claim_type):
    if hard:
        return "unsupported"
    if unchecked:
        return "unchecked"
    if claim_type == "estate_measurement" and not has_sot_evidence:
        return "supported"
    if has_c26_match and not has_sot_evidence:
        return "supported"
    if has_c26_match:
        return "supported"
    return "citation_verified"


def _check_freshness_for_ref(ref_slug, fresh_status, fresh_err, unchecked, failure_categories):
    if fresh_status is None:
        unchecked.add("pin-status-unavailable")
        return
    entry = (fresh_status.get("references") or {}).get(ref_slug)
    if entry is None:
        unchecked.add("pin-status-unavailable")
        return
    st = entry.get("status")
    if st == "drifted":
        unchecked.add("drifted-pin-unverified")
    elif st == "unavailable":
        unchecked.add("pin-check-unavailable")
        cat = entry.get("failureCategory")
        if cat:
            failure_categories[ref_slug] = cat


def verify_claim(
    claim,
    estate_cloud,
    index_doc,
    cloud_envs_doc,
    c26_bindings_doc,
    fresh_status=None,
    fresh_err=None,
    bundle_hash_ok=True,
):
    """Evaluate one atomic proposition deterministically (free-form claim prose is dropped)."""
    if estate_cloud not in VALID_CLOUDS:
        raise ValueError(f"estate_cloud must be one of {list(VALID_CLOUDS)}, got {estate_cloud!r}")

    hard = set()
    unchecked = set()
    advisory = set()
    deprecated_pointers = {}
    failure_categories = {}
    standing_caveats = []
    evidence_items = []

    if not bundle_hash_ok:
        hard.add("sot-bundle-hash-mismatch")
        return {
            "verdict": "unsupported",
            "reasons": sorted(hard),
            "failureCategories": {},
            "deprecatedPointers": {},
            "standingCaveats": [],
            "renderedEvidence": [],
            "attachedObservations": [],
        }

    claim_type = claim.get("claim_type", "sot_citation")
    consequence = claim.get("consequence", "advisory")
    if claim_type not in VALID_CLAIM_TYPES or consequence not in VALID_CONSEQUENCES:
        hard.add("unknown-sot-ref")
    raw_cites = claim.get("sot_citations") or []
    c26_assertion = claim.get("c26_assertion")

    _refs_by_id, claims_by_id, obs_by_id, obs_by_parent, gaps_by_id, c26_caps = _build_indexes(
        index_doc, cloud_envs_doc
    )
    bindings_by_cloud = ((c26_bindings_doc or {}).get("bindings") or {}).get(estate_cloud) or {}

    if claim_type in ("sot_citation", "negative_claim") and not raw_cites:
        hard.add("uncited-sot-claim")

    parsed_refs = []
    parsed_obs = []
    parsed_gaps = []
    parsed_c26 = []
    cited_obs_ids = set()

    for raw_tok in raw_cites:
        kind, tok = classify_citation(raw_tok)
        if kind is None:
            hard.add("unknown-sot-ref")
        elif kind == "ref":
            parsed_refs.append(tok)
        elif kind == "obs":
            parsed_obs.append(tok)
            cited_obs_ids.add(tok)
        elif kind == "gap":
            parsed_gaps.append(tok)
        elif kind == "c26":
            parsed_c26.append(tok)

    # Deduplicate for order-independent evaluation.
    parsed_refs = sorted(set(parsed_refs))
    parsed_obs = sorted(set(parsed_obs))
    parsed_gaps = sorted(set(parsed_gaps))
    parsed_c26 = sorted(set(parsed_c26))

    parent_ref_claims_to_scan = set()
    ref_slugs_to_check_fresh = set()
    has_c26_match = False
    has_c26_false_match = False
    has_sot_evidence = False
    saw_prior = False
    saw_gap = bool(parsed_gaps)

    # Step 3: Unconditional C26 polarity and canonical binding.
    if len(parsed_c26) > 1:
        hard.add("multiple-c26-citations")
    if (len(parsed_c26) == 1) != (c26_assertion is not None):
        hard.add("c26-assertion-mismatch")
    elif len(parsed_c26) == 1 and isinstance(c26_assertion, dict):
        m = C26_CITE_RE.fullmatch(parsed_c26[0])
        cited_cloud = m.group(1)
        cited_cap = parsed_c26[0].split(".", 1)[1]
        asserted_cloud = c26_assertion.get("cloud")
        asserted_cap = c26_assertion.get("capability")
        asserted_bool = c26_assertion.get("asserted_bool")
        if asserted_cloud != cited_cloud or asserted_cloud != estate_cloud:
            hard.add("c26-cloud-mismatch")
        elif asserted_cap != cited_cap or not isinstance(asserted_bool, bool):
            hard.add("c26-assertion-mismatch")
        else:
            cloud_caps = c26_caps.get(estate_cloud) or {}
            if cited_cap not in cloud_caps:
                hard.add("unknown-sot-ref")
            else:
                canonical_val = cloud_caps[cited_cap]
                if canonical_val == "unknown":
                    unchecked.add("c26-unknown")
                elif not isinstance(canonical_val, bool):
                    hard.add("c26-assertion-mismatch")
                elif canonical_val != asserted_bool:
                    hard.add("c26-polarity-mismatch")
                else:
                    has_c26_match = True
                    if canonical_val is False:
                        has_c26_false_match = True
                evidence_items.append({
                    "kind": "c26",
                    "id": parsed_c26[0],
                    "cloud": estate_cloud,
                    "capability": cited_cap,
                    "value": canonical_val,
                })
                bound_refs = bindings_by_cloud.get(cited_cap) or []
                if not bound_refs:
                    unchecked.add("c26-binding-missing")
                else:
                    for bref in sorted(bound_refs):
                        if bref not in claims_by_id:
                            hard.add("unknown-sot-ref")
                        else:
                            parent_ref_claims_to_scan.add(bref)
                            if bref not in parsed_refs:
                                parsed_refs.append(bref)

    parsed_refs = sorted(set(parsed_refs))

    # Step 2, 5, 6: Resolve direct + bound ref claims, obs, and gaps.
    for rkey in parsed_refs:
        pair = claims_by_id.get(rkey)
        if pair is None:
            hard.add("unknown-sot-ref")
            continue
        ref_doc, c_doc = pair
        has_sot_evidence = True
        parent_ref_claims_to_scan.add(rkey)
        ref_slugs_to_check_fresh.add(ref_doc["id"])

        if ref_doc.get("deprecated"):
            advisory.add("deprecated-sot-ref")
            deprecated_pointers[rkey] = ref_doc["deprecated"].get("replacedBy")
        if c_doc.get("deprecated"):
            advisory.add("deprecated-sot-ref")
            deprecated_pointers[rkey] = c_doc["deprecated"].get("replacedBy")

        resolved_clouds = resolve_claim_clouds(ref_doc, c_doc)
        if estate_cloud not in resolved_clouds:
            unchecked.add("cloud-unverified")

        if c_doc.get("kind") == "prior":
            saw_prior = True
            standing_caveats.append(f"{rkey}: prior estimate")

        evidence_items.append({
            "kind": "ref",
            "id": rkey,
            "says": c_doc.get("says", ""),
            "claimKind": c_doc.get("kind", ""),
            "clouds": list(resolved_clouds),
            "sourceUrl": _safe_https_url(ref_doc.get("url")),
            "sourceType": "published-source" if ref_doc.get("url") else "none",
            "pin": ref_doc.get("pin", ""),
        })

    attached_obs_map = {}
    for okey in parsed_obs:
        obs_doc = obs_by_id.get(okey)
        if obs_doc is None:
            hard.add("unknown-sot-ref")
            continue
        has_sot_evidence = True
        if obs_doc.get("deprecated"):
            advisory.add("deprecated-sot-ref")
            deprecated_pointers[okey] = obs_doc["deprecated"].get("replacedBy")
        parent_key = obs_doc.get("claim", "")
        parent_pair = claims_by_id.get(parent_key)
        if parent_pair is not None:
            p_ref, p_claim = parent_pair
            obs_clouds = resolve_obs_clouds(obs_doc, p_ref, p_claim)
            ref_slugs_to_check_fresh.add(p_ref["id"])
        else:
            obs_clouds = ()
        if estate_cloud not in obs_clouds:
            unchecked.add("cloud-unverified")
        attached_obs_map[okey] = {
            "kind": "obs",
            "id": okey,
            "claim": parent_key,
            "verdict": obs_doc.get("verdict", ""),
            "observed": obs_doc.get("observed", ""),
            "clouds": list(obs_clouds),
        }

    for gkey in parsed_gaps:
        gap_doc = gaps_by_id.get(gkey)
        if gap_doc is None:
            hard.add("unknown-sot-ref")
            continue
        has_sot_evidence = True
        if gap_doc.get("deprecated"):
            advisory.add("deprecated-sot-ref")
            deprecated_pointers[gkey] = gap_doc["deprecated"].get("replacedBy")
        standing_caveats.append(f"{gkey}: method gap (no published source)")
        evidence_items.append({
            "kind": "gap",
            "id": gkey,
            "title": gap_doc.get("title", ""),
        })

    # Step 4: Cloud-scoped observation auto-discovery (disagrees / extends).
    for parent_key in sorted(parent_ref_claims_to_scan):
        parent_pair = claims_by_id.get(parent_key)
        if parent_pair is None:
            continue
        p_ref, p_claim = parent_pair
        for obs_doc in sorted(obs_by_parent.get(parent_key, []), key=lambda o: o.get("id", "")):
            if obs_doc.get("deprecated"):
                continue
            verdict = obs_doc.get("verdict")
            if verdict not in ("disagrees", "extends"):
                continue
            obs_clouds = resolve_obs_clouds(obs_doc, p_ref, p_claim)
            if estate_cloud not in obs_clouds:
                continue
            okey = f"obs:{obs_doc['id']}"
            attached_obs_map[okey] = {
                "kind": "obs",
                "id": okey,
                "claim": parent_key,
                "verdict": verdict,
                "observed": obs_doc.get("observed", ""),
                "clouds": list(obs_clouds),
            }
            if verdict == "disagrees" and okey not in cited_obs_ids:
                hard.add("overridden-by-disagrees-obs")

    # Step 5: Per-proposition standing (unrelated published citation cannot elevate prior/gap/assumption).
    if consequence in ("write_precondition", "blocking") and (claim_type == "assumption" or saw_prior or saw_gap):
        hard.add("standing-violation")

    # Step 7: Offline freshness (never exempts deprecated refs) and negative-claim rule.
    for slug in sorted(ref_slugs_to_check_fresh):
        _check_freshness_for_ref(slug, fresh_status, fresh_err, unchecked, failure_categories)

    if claim_type == "negative_claim" and not has_c26_false_match:
        unchecked.add("negative-claim-unverified")

    attached_obs = [attached_obs_map[k] for k in sorted(attached_obs_map)]
    evidence_items.extend(attached_obs)
    reasons = sorted(hard | unchecked | advisory)
    verdict = _combine_status(hard, unchecked, has_c26_match, has_sot_evidence, claim_type)

    return {
        "verdict": verdict,
        "reasons": reasons,
        "failureCategories": dict(sorted(failure_categories.items())),
        "deprecatedPointers": dict(sorted(deprecated_pointers.items())),
        "standingCaveats": sorted(set(standing_caveats)),
        "renderedEvidence": evidence_items,
        "attachedObservations": [o["id"] for o in attached_obs],
    }


def verify_turn(
    turn_input,
    estate_cloud,
    index_doc,
    cloud_envs_doc,
    c26_bindings_doc,
    bundle_dir=None,
    pins_doc=None,
    store_dir=None,
    expected_commit=None,
    now_utc=None,
):
    """Verify a bounded turn of atomic propositions offline and return deterministic verdicts."""
    if isinstance(turn_input, (bytes, str)):
        parsed = parse_bounded_input(turn_input)
    else:
        parsed = parse_bounded_input(json.dumps(turn_input))

    bundle_ok = True
    if pins_doc is not None and bundle_dir is not None:
        bundle_ok, _ = verify_pins(pins_doc, bundle_dir)

    fresh_status = None
    fresh_err = "pin-status-unavailable"
    if store_dir and expected_commit:
        fresh_status, fresh_err = ingest_pin_status.load_trusted_pin_status(
            store_dir, expected_commit, index_doc, now_utc=now_utc
        )

    verdicts = []
    for idx, claim in enumerate(parsed["claims"], 1):
        res = verify_claim(
            claim,
            estate_cloud=estate_cloud,
            index_doc=index_doc,
            cloud_envs_doc=cloud_envs_doc,
            c26_bindings_doc=c26_bindings_doc,
            fresh_status=fresh_status,
            fresh_err=fresh_err,
            bundle_hash_ok=bundle_ok,
        )
        res["claimId"] = f"c-{idx}"
        verdicts.append(res)

    out = {
        "schema": VERIFIER_SCHEMA,
        "grammarVersion": GRAMMAR_VERSION,
        "estateCloud": estate_cloud,
        "bundleHashOk": bundle_ok,
        "verdicts": verdicts,
    }
    encoded = json.dumps(out, ensure_ascii=True).encode("utf-8")
    if len(encoded) > MAX_OUTPUT_BYTES:
        raise ValueError(f"rendered output exceeds {MAX_OUTPUT_BYTES} byte limit")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bundle-dir", required=True)
    ap.add_argument("--estate-cloud", choices=VALID_CLOUDS, required=True)
    ap.add_argument("--input", dest="inp", required=True)
    ap.add_argument("--pins", default="")
    ap.add_argument("--store-dir", default="")
    ap.add_argument("--expected-commit", default="")
    args = ap.parse_args(argv)

    bundle = Path(args.bundle_dir)
    idx_path = _locate_bundle_file(bundle, "index.json")
    ce_path = _locate_bundle_file(bundle, "cloud-environments.json")
    cb_path = _locate_bundle_file(bundle, "c26-bindings.json")
    if not idx_path or not ce_path or not cb_path:
        print("RESULT FAIL missing required bundle documents", file=sys.stderr)
        return 1

    index_doc = json.loads(idx_path.read_text(encoding="utf-8"))
    ce_doc = json.loads(ce_path.read_text(encoding="utf-8"))
    cb_doc = json.loads(cb_path.read_text(encoding="utf-8"))
    pins_doc = json.loads(Path(args.pins).read_text(encoding="utf-8")) if args.pins else None
    raw_in = Path(args.inp).read_bytes()

    try:
        result = verify_turn(
            raw_in,
            estate_cloud=args.estate_cloud,
            index_doc=index_doc,
            cloud_envs_doc=ce_doc,
            c26_bindings_doc=cb_doc,
            bundle_dir=bundle,
            pins_doc=pins_doc,
            store_dir=args.store_dir or None,
            expected_commit=args.expected_commit or None,
        )
    except (TypeError, ValueError) as e:
        print(f"RESULT FAIL {e}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
