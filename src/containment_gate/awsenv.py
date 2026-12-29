"""Load AWS region and optional IAM settings from the environment or an env file.

Secret values are never logged. A Bedrock bearer token is not an IAM credential
and cannot call KMS or Cognito. IAM keys stay in the default AWS credentials file
or the process environment; they are not copied into this repo.
"""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_CREDENTIALS = Path.home() / ".aws" / "credentials"
LOCAL_ENV = Path(__file__).resolve().parents[2] / ".env"
SAFE_KEYS = {
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "CONTAINMENT_KMS_KEY_ID",
    "CONTAINMENT_KMS_REGION",
    "CONTAINMENT_COGNITO_POOL_ID",
    "CONTAINMENT_COGNITO_CLIENT_ID",
}


def env_file() -> Path | None:
    raw = os.environ.get("CONTAINMENT_AWS_ENV_FILE", "")
    if raw:
        return Path(raw)
    return None


def _load_file(path: Path, present: dict[str, bool]) -> bool:
    bearer = False
    if not path.exists():
        return bearer
    for line in path.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key == "AWS_BEARER_TOKEN_BEDROCK":
            bearer = bool(value)
            continue
        if key in SAFE_KEYS and value and not os.environ.get(key):
            os.environ[key] = value
        if key in SAFE_KEYS:
            present[key] = bool(os.environ.get(key) or value)
    return bearer


def credentials_file_present() -> bool:
    path = Path(os.environ.get("AWS_SHARED_CREDENTIALS_FILE", DEFAULT_CREDENTIALS))
    if not path.exists():
        return False
    for line in path.read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith("aws_access_key_id") and "=" in stripped and stripped.split("=", 1)[1].strip():
            return True
    return False


def load_aws_env() -> dict[str, bool]:
    """Copy selected keys into os.environ if they are not already set. Return presence flags."""
    present = {key: bool(os.environ.get(key)) for key in sorted(SAFE_KEYS)}
    bearer = False
    if os.environ.get("CONTAINMENT_SKIP_LOCAL_ENV") != "1" and LOCAL_ENV.exists():
        bearer = _load_file(LOCAL_ENV, present) or bearer
    path = env_file()
    if path:
        bearer = _load_file(path, present) or bearer
    present["AWS_BEARER_TOKEN_BEDROCK"] = bearer
    if not os.environ.get("AWS_REGION") and os.environ.get("AWS_DEFAULT_REGION"):
        os.environ["AWS_REGION"] = os.environ["AWS_DEFAULT_REGION"]
    if not os.environ.get("CONTAINMENT_KMS_REGION") and os.environ.get("AWS_REGION"):
        os.environ["CONTAINMENT_KMS_REGION"] = os.environ["AWS_REGION"]
    present["AWS_REGION"] = bool(os.environ.get("AWS_REGION"))
    present["credentials_file"] = credentials_file_present()
    present["iam_credentials"] = (
        bool(os.environ.get("AWS_ACCESS_KEY_ID") and os.environ.get("AWS_SECRET_ACCESS_KEY"))
        or bool(os.environ.get("AWS_PROFILE"))
        or present["credentials_file"]
    )
    return present


def kms_region() -> str | None:
    load_aws_env()
    return os.environ.get("CONTAINMENT_KMS_REGION") or os.environ.get("AWS_REGION")


def aws_status() -> dict:
    flags = load_aws_env()
    return {
        "region": os.environ.get("AWS_REGION"),
        "kms_region": kms_region(),
        "iam_credentials": flags.get("iam_credentials", False),
        "credentials_file": flags.get("credentials_file", False),
        "kms_key_configured": bool(os.environ.get("CONTAINMENT_KMS_KEY_ID")),
        "cognito_pool_configured": bool(os.environ.get("CONTAINMENT_COGNITO_POOL_ID")),
        "bedrock_bearer_present": flags.get("AWS_BEARER_TOKEN_BEDROCK", False),
        "note": (
            "IAM keys are read from the environment or ~/.aws/credentials. "
            "A Bedrock bearer token cannot sign with KMS or issue Cognito JWTs."
        ),
    }
