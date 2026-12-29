"""Which tenant owns a claim. Unknown claims have no owner, and callers must deny them.

Set CONTAINMENT_CLAIMS_FILE to a YAML or JSON map of claim id to tenant id to replace the fixture.
"""

from __future__ import annotations

import os
from pathlib import Path

import yaml

from containment_gate.mcp_fixtures import CLAIMS


def _directory() -> dict[str, str]:
    path = os.environ.get("CONTAINMENT_CLAIMS_FILE", "").strip()
    if path:
        raw = yaml.safe_load(Path(path).read_text()) or {}
        if not isinstance(raw, dict):
            raise ValueError("CONTAINMENT_CLAIMS_FILE must map claim ids to tenant ids")
        return {str(k): str(v) for k, v in raw.items()}
    return {claim_id: str(row["tenant_id"]) for claim_id, row in CLAIMS.items()}


def claim_tenant(claim_id: str) -> str | None:
    return _directory().get(claim_id)


def claims_for(tenant_id: str) -> list[str]:
    return sorted(cid for cid, owner in _directory().items() if owner == tenant_id)
