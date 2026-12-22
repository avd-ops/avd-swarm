# Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
"""avd-swarm-mcp (Phase A, local stdio): zero Azure writes, frozen 11-tool allowlist, redacted-by-default egress."""

from __future__ import annotations

from pathlib import Path

__version__ = "0.1.0"
SCRUBBER_VERSION = "1.0.0"


def resolve_repo_root(explicit: Path | None = None) -> Path:
    """Resolve the data root: explicit override -> source checkout -> packaged `_data/`."""
    if explicit is not None:
        return explicit.resolve()
    pkg_dir = Path(__file__).resolve().parent
    # Source checkout layout: <repo>/mcp_server/avd_swarm_mcp/
    checkout = pkg_dir.parents[1] if len(pkg_dir.parents) >= 2 else None
    if checkout and (checkout / "contracts" / "artifacts").is_dir() and (checkout / "catalog" / "kql").is_dir():
        return checkout
    packaged = pkg_dir / "_data"
    if (packaged / "contracts" / "artifacts").is_dir():
        return packaged
    raise FileNotFoundError("Could not locate avd-swarm contracts/artifacts and catalog/kql data directory.")
