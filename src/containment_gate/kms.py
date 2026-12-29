"""Policy key access. File keys for CI; KMS envelope for the served host."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from containment_gate.awsenv import kms_region, load_aws_env
from containment_gate.keys import load_private as load_file_private
from containment_gate.keys import load_public as load_file_public
from containment_gate.keys import priv_path, pub_path
from containment_gate.store import home


def kms_configured() -> bool:
    load_aws_env()
    return bool(os.environ.get("CONTAINMENT_KMS_KEY_ID"))


def blob_path() -> Path:
    return Path(os.environ.get("CONTAINMENT_POLICY_KEY_BLOB", str(priv_path()) + ".kms"))


def kms_required() -> bool:
    return os.environ.get("CONTAINMENT_KMS_REQUIRED") == "1" or (
        kms_configured() and blob_path().exists() and not priv_path().exists()
    )


def unwrap_private_key_bytes() -> bytes:
    """Return PEM bytes from the KMS blob. Plaintext is used only when no blob exists."""
    load_aws_env()
    key_id = os.environ.get("CONTAINMENT_KMS_KEY_ID")
    path = blob_path()
    if key_id and path.exists():
        import boto3

        client = boto3.client("kms", region_name=kms_region())
        payload = path.read_bytes()
        return client.decrypt(CiphertextBlob=payload, KeyId=key_id)["Plaintext"]
    if kms_required():
        raise FileNotFoundError("KMS blob is required; plaintext policy key is not loaded")
    return priv_path().read_bytes()


def wrap_private_key() -> Path:
    load_aws_env()
    key_id = os.environ.get("CONTAINMENT_KMS_KEY_ID")
    if not key_id:
        raise RuntimeError("CONTAINMENT_KMS_KEY_ID is required to wrap the policy key")
    import boto3

    client = boto3.client("kms", region_name=kms_region())
    blob = client.encrypt(KeyId=key_id, Plaintext=priv_path().read_bytes())["CiphertextBlob"]
    out = blob_path()
    out.write_bytes(blob)
    return out


def rotate_policy_key(policy: Path) -> str:
    """Make a new policy key, seal it in KMS and sign the policy with it.

    The new key exists only in memory and in the KMS blob. Nothing is replaced until KMS has given the
    same key back. Returns the new public key in hex. Every host needs the new policy.pub and signature.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

    load_aws_env()
    key_id = os.environ.get("CONTAINMENT_KMS_KEY_ID")
    if not key_id:
        raise RuntimeError("CONTAINMENT_KMS_KEY_ID is required to rotate the policy key")
    import boto3

    client = boto3.client("kms", region_name=kms_region())
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    blob = client.encrypt(KeyId=key_id, Plaintext=pem)["CiphertextBlob"]
    if client.decrypt(CiphertextBlob=blob, KeyId=key_id)["Plaintext"] != pem:
        raise RuntimeError("KMS did not return the key it was given; nothing was changed")
    signature = private.sign(policy.read_bytes())
    files = {
        blob_path(): blob,
        pub_path(): public.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
        policy.with_suffix(policy.suffix + ".sig"): (signature.hex() + "\n").encode(),
    }
    for path, content in files.items():
        path.with_name(path.name + ".new").write_bytes(content)
    for path in files:
        path.with_name(path.name + ".new").replace(path)
    return public.public_bytes_raw().hex()


def seal_private_key() -> Path:
    """Wrap, then move the plaintext key out of the package data directory."""
    wrapped = wrap_private_key()
    source = priv_path()
    if source.exists():
        dest_dir = home() / "breakglass"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / "policy.key"
        shutil.move(str(source), str(dest))
        dest.chmod(0o600)
    return wrapped


def load_private():
    if kms_configured() and blob_path().exists():
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        key = load_pem_private_key(unwrap_private_key_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError("unwrapped policy key is not Ed25519")
        return key
    if kms_required():
        raise FileNotFoundError("KMS-sealed host cannot load a plaintext policy key")
    return load_file_private()


def load_public():
    return load_file_public()
