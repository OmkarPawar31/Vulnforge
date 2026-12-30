from __future__ import annotations

from typing import Any

from vulnforge.analysis.findings import (
    MAX_CVES_PER_SERVICE,
    build_cve_candidates,
)
from vulnforge.analysis.nvd import cpe22_to_23


def candidate_key(host_address: str, port: dict[str, Any]) -> tuple[str, int, str, str] | None:
    if port.get("state") != "open":
        return None
    product = str(port.get("product") or "").strip()
    version = str(port.get("version") or "").strip()
    cpes = port.get("cpe") or []
    if not isinstance(cpes, list) or not (product and version):
        return None
    cpe23 = next((c for c in (cpe22_to_23(str(c)) for c in cpes) for c in [c] if c), None)
    if not cpe23:
        return None
    return (host_address, int(port.get("port") or 0), str(port.get("proto") or "tcp"), cpe23)


__all__ = [
    "MAX_CVES_PER_SERVICE",
    "build_cve_candidates",
    "candidate_key",
]
