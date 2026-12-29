"""Ed25519 policy keys. Runtime verifies; signing stays off the request path."""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

DATA = Path(__file__).parent / "data"


def pub_path() -> Path:
    return Path(os.environ.get("CONTAINMENT_POLICY_PUBKEY", DATA / "policy.pub"))


def priv_path() -> Path:
    return Path(os.environ.get("CONTAINMENT_POLICY_PRIVKEY", DATA / "policy.key"))


def generate(directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or DATA
    directory.mkdir(parents=True, exist_ok=True)
    private = Ed25519PrivateKey.generate()
    priv = directory / "policy.key"
    pub = directory / "policy.pub"
    priv.touch(mode=0o600)
    priv.write_bytes(private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    pub.write_bytes(private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    priv.chmod(0o600)
    return priv, pub


def load_private() -> Ed25519PrivateKey:
    path = priv_path()
    if not path.exists():
        raise FileNotFoundError(f"missing policy private key {path}")
    key = load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("policy private key is not Ed25519")
    return key


def load_public() -> Ed25519PublicKey:
    path = pub_path()
    if not path.exists():
        raise FileNotFoundError(f"missing policy public key {path}")
    key = load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("policy public key is not Ed25519")
    return key


def audit_key_path() -> Path:
    from containment_gate.store import home

    return Path(os.environ.get("CONTAINMENT_AUDIT_PRIVKEY", home() / "keys" / "audit.key"))


def audit_private() -> Ed25519PrivateKey:
    """Signs audit exports. It is not the policy key, so the served host never needs that one."""
    path = audit_key_path()
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        private = Ed25519PrivateKey.generate()
        path.touch(mode=0o600)
        path.write_bytes(private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        path.with_suffix(".pub").write_bytes(
            private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        )
    key = load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("audit key is not Ed25519")
    return key


def load_public_file(path: Path | None = None) -> Ed25519PublicKey:
    key = load_pem_public_key((path or audit_key_path().with_suffix(".pub")).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("audit public key is not Ed25519")
    return key
