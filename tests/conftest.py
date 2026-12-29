from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _isolated_runtime(tmp_path, monkeypatch):
    monkeypatch.setenv("CONTAINMENT_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("CONTAINMENT_JWT_SECRET", "containment-sandbox-jwt-secret-key!!")
    monkeypatch.setenv("CONTAINMENT_DOWNSTREAM", "fixture")
    monkeypatch.setenv("CONTAINMENT_JWT_ISS", "containment-gate-local")
    monkeypatch.delenv("CONTAINMENT_REGION", raising=False)
    monkeypatch.delenv("CONTAINMENT_CHECK_DNS", raising=False)
    monkeypatch.delenv("CONTAINMENT_JWKS_URL", raising=False)
    monkeypatch.delenv("CONTAINMENT_HITL_AUTO", raising=False)
    monkeypatch.delenv("CONTAINMENT_KMS_KEY_ID", raising=False)
    monkeypatch.delenv("CONTAINMENT_KMS_REGION", raising=False)
    monkeypatch.delenv("CONTAINMENT_COGNITO_POOL_ID", raising=False)
    monkeypatch.delenv("CONTAINMENT_COGNITO_CLIENT_ID", raising=False)
    monkeypatch.delenv("CONTAINMENT_REQUIRE_OIDC", raising=False)
    monkeypatch.delenv("CONTAINMENT_REAL_EGRESS", raising=False)
    monkeypatch.setenv("CONTAINMENT_SKIP_LOCAL_ENV", "1")
    from containment_gate import egress, identity, metrics

    egress.RESOLVER = None
    metrics.reset()
    identity._JWKS_CLIENTS.clear()
    # The host must run without any policy signing key. Tests that sign make their own.
    monkeypatch.setenv("CONTAINMENT_POLICY_PRIVKEY", str(tmp_path / "no-such-policy.key"))
    monkeypatch.delenv("CONTAINMENT_AUDIT_PRIVKEY", raising=False)
    monkeypatch.delenv("CONTAINMENT_AWS_ENV_FILE", raising=False)
    monkeypatch.delenv("CONTAINMENT_CATALOG_SHA256", raising=False)
    monkeypatch.delenv("CONTAINMENT_CLAIMS_FILE", raising=False)
    monkeypatch.setenv(
        "CONTAINMENT_POLICY_PUBKEY",
        str(ROOT / "src" / "containment_gate" / "data" / "policy.pub"),
    )
