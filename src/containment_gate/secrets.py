"""Load secrets from the environment or a mounted file. No hardcoded runtime secrets."""

from __future__ import annotations

import os
from pathlib import Path


def read_secret(name: str, *, required: bool = True) -> str:
    file_var = os.environ.get(f"{name}_FILE")
    if file_var:
        value = Path(file_var).read_text().strip()
    else:
        value = os.environ.get(name, "").strip()
    if required and not value:
        raise RuntimeError(f"{name} must be set, or {name}_FILE must point at a secret file")
    return value
