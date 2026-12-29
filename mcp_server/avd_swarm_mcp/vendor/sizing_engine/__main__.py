"""CLI entry point for the unified sizing, cost, and placement engine.

Implements spec §6.1.1:
  py -3 -m scripts.sizing_cost_engine --intake <path> --catalog <path> --lock <path>
      [--overrides <path>] [--c11 <path>] [--c27 <path>]
      [--export-mode local-attach|public-redacted] [--now-utc <iso>] --out <path>

Exit codes:
  0: valid plan emitted
  1: fail-closed / blocked / unverified catalog or clock skew
  2: invalid input / schema / override-egress violation
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .canonical import (
    BoundedJsonError,
    OverrideEgressError,
    assert_no_symlink_ancestors,
    load_bounded_json,
)
from .placement import build_workload_plan
from .pricing import (
    CatalogIntegrityError,
    OverridePathError,
    PricingError,
    StaleCatalogError,
    load_pricing_overrides,
    validate_local_only_path,
    verify_and_load_catalog,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts.sizing_cost_engine",
        description="Unified pure-stdlib AVD sizing, cost, and placement engine (ADR 0074).",
    )
    parser.add_argument("--intake", required=True, help="Path to intake JSON.")
    parser.add_argument("--catalog", required=True, help="Path to avd-pricing-catalog/v1 JSON.")
    parser.add_argument("--lock", required=True, help="Path to avd-pricing-catalog-lock/v1 JSON.")
    parser.add_argument("--overrides", default=None, help="Optional local-only avd-pricing-overrides/v1 JSON.")
    parser.add_argument("--c11", default=None, help="Optional C11 current-state facts JSON.")
    parser.add_argument("--c27", default=None, help="Optional C27 measured usage JSON.")
    parser.add_argument(
        "--export-mode",
        choices=("local-attach", "public-redacted"),
        default="public-redacted",
        help="Export mode governing override-dollar egress and identifier redaction.",
    )
    parser.add_argument(
        "--now-utc",
        default=None,
        help="Optional injectable ISO-8601 UTC timestamp for deterministic age checks.",
    )
    parser.add_argument("--out", required=True, help="Output path for avd-workload-plan/v1 JSON.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        catalog = verify_and_load_catalog(
            args.catalog,
            args.lock,
            now_utc=args.now_utc,
            strict_stale=True,
        )
    except (CatalogIntegrityError, StaleCatalogError) as exc:
        print(f"ERROR: catalog verification failed: {exc}", file=sys.stderr)
        return 1
    except (BoundedJsonError, OSError, ValueError) as exc:
        print(f"ERROR: invalid catalog or lock input: {exc}", file=sys.stderr)
        return 2

    overrides = None
    if args.overrides:
        try:
            overrides = load_pricing_overrides(args.overrides)
        except (OverridePathError, PricingError, BoundedJsonError, OSError, ValueError) as exc:
            print(f"ERROR: invalid overrides input: {exc}", file=sys.stderr)
            return 2

    try:
        intake = load_bounded_json(args.intake)
        if not isinstance(intake, dict):
            raise TypeError("Intake payload must be a JSON object")
        c11 = load_bounded_json(args.c11) if args.c11 else None
        c27 = load_bounded_json(args.c27) if args.c27 else None
    except (BoundedJsonError, OSError, TypeError, ValueError) as exc:
        print(f"ERROR: invalid input JSON: {exc}", file=sys.stderr)
        return 2

    try:
        plan = build_workload_plan(
            intake,
            catalog,
            overrides=overrides,
            c11=c11,
            c27=c27,
            export_mode=args.export_mode,
        )
    except (OverrideEgressError, PricingError, TypeError, ValueError) as exc:
        print(f"ERROR: plan generation failed: {exc}", file=sys.stderr)
        return 2

    out_path = Path(args.out)
    try:
        assert_no_symlink_ancestors(out_path, label="output path")
        if (
            args.overrides
            or args.export_mode == "local-attach"
            or plan.get("exportable") is False
            or plan.get("customOverridesApplied") is True
        ):
            validate_local_only_path(out_path, label="Local-only workload plan output")
    except (BoundedJsonError, OverridePathError) as exc:
        print(f"ERROR: invalid output path: {exc}", file=sys.stderr)
        return 2

    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(plan, indent=2, ensure_ascii=False) + "\n"
    out_path.write_bytes(payload.encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
