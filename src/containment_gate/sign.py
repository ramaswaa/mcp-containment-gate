"""Ed25519 policy signatures. HMAC dev-key fallback is gone."""

from __future__ import annotations

from pathlib import Path

from containment_gate.kms import load_private, load_public


def sign_file(path: Path) -> str:
    signature = load_private().sign(path.read_bytes()).hex()
    path.with_suffix(path.suffix + ".sig").write_text(signature + "\n")
    return signature


def verify_file(path: Path) -> None:
    sig_path = path.with_suffix(path.suffix + ".sig")
    if not sig_path.exists():
        raise ValueError(f"missing policy signature {sig_path}")
    signature = bytes.fromhex(sig_path.read_text().strip())
    load_public().verify(signature, path.read_bytes())
