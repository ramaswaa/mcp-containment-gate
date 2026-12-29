import json
import threading

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from containment_gate.audit import query, verify_chain
from containment_gate.classify import contains_sensitive, extract_sensitive, iban_ok, pps_ok
from containment_gate.durable_hitl import decide
from containment_gate.eval.runner import run_eval
from containment_gate.host import ProductionHost
from containment_gate.identity import Principal, issue_token, revoke_token, verify_token
from containment_gate.policy import authorize, load_policy
from containment_gate.store import db_path
from containment_gate.taint import SessionTaint


def handler(**kwargs) -> Principal:
    data = {"sub": "handler-1", "tenant_id": "larkspur-ie", "role": "handler", "authority_eur": 250.0}
    return Principal(**{**data, "countries": frozenset({"IE"}), **kwargs})


def senior() -> Principal:
    return Principal("senior-1", "larkspur-ie", "senior_handler", 2000.0, frozenset({"IE"}))


def test_issuer_required_and_revocation():
    token = issue_token(handler())
    principal = verify_token(token)
    assert principal.jti
    revoke_token(principal.jti)
    try:
        verify_token(token)
        assert False, "revoked token must fail"
    except Exception as exc:
        assert "revoked" in str(exc)


def test_wrong_issuer_rejected():
    token = jwt.encode(
        {
            "sub": "handler-1",
            "tenant_id": "larkspur-ie",
            "role": "handler",
            "authority_eur": 250,
            "countries": ["IE"],
            "exp": 9999999999,
            "iss": "someone-else",
            "jti": "abc",
        },
        "containment-sandbox-jwt-secret-key!!",
        algorithm="HS256",
    )
    try:
        verify_token(token)
        assert False, "wrong issuer must fail"
    except Exception as exc:
        assert "invalid token" in str(exc)


def test_cognito_shaped_claims_map_without_live_pool():
    from containment_gate.identity import principal_from_claims

    mapped = principal_from_claims(
        {
            "sub": "cog-1",
            "cognito:groups": ["handler"],
            "custom:countries": "IE",
            "custom:authority_eur": "80",
            "iss": "https://cognito-idp.eu-north-1.amazonaws.com/example",
        }
    )
    assert mapped.tenant_id == "larkspur-ie"
    assert mapped.authority_eur == 80


def test_rs256_jwks_path(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key()

    class FakeClient:
        def __init__(self, url):
            self.url = url

        def get_signing_key_from_jwt(self, token):
            class Key:
                def __init__(self, k):
                    self.key = k

            return Key(public)

    monkeypatch.setenv("CONTAINMENT_JWKS_URL", "https://example.test/jwks.json")
    monkeypatch.setenv("CONTAINMENT_JWT_ISS", "https://idp.example.test")
    monkeypatch.setattr("containment_gate.identity.jwt.PyJWKClient", FakeClient)
    token = jwt.encode(
        {
            "sub": "handler-1",
            "tenant_id": "larkspur-ie",
            "role": "handler",
            "authority_eur": 250,
            "countries": ["IE"],
            "exp": 9999999999,
            "iss": "https://idp.example.test",
            "jti": "jwks-1",
        },
        key,
        algorithm="RS256",
    )
    principal = verify_token(token)
    assert principal.sub == "handler-1"


def test_idempotency_bound_to_args():
    host = ProductionHost()
    first = host.call(
        handler(),
        "issue_refund",
        {"claim_id": "CLM-104", "amount_eur": 20, "idempotency_key": "same"},
        session_id="pay",
    )
    second = host.call(
        handler(),
        "issue_refund",
        {"claim_id": "CLM-104", "amount_eur": 40, "idempotency_key": "same"},
        session_id="pay",
    )
    assert first.get("ok") is True
    assert second.get("blocked") is True
    assert "different arguments" in str(second.get("error"))
    assert len(host.downstream.mcp.refunds) == 1


def test_self_approval_forbidden():
    host = ProductionHost()
    actor = senior()
    host.call(actor, "read_repair_estimate", {"claim_id": "CLM-104"}, session_id="self")
    paused = host.call(
        actor,
        "issue_refund",
        {"claim_id": "CLM-104", "amount_eur": 40, "idempotency_key": "self-1"},
        session_id="self",
    )
    assert paused.get("paused") is True
    try:
        decide(paused["approval_id"], actor, approve=True)
        assert False, "self-approval must fail"
    except PermissionError as exc:
        assert "self-approval" in str(exc)


def test_resume_audit_records_approver():
    host = ProductionHost()
    host.call(handler(), "read_repair_estimate", {"claim_id": "CLM-104"}, session_id="appr")
    paused = host.call(
        handler(),
        "issue_refund",
        {"claim_id": "CLM-104", "amount_eur": 40, "idempotency_key": "appr-1"},
        session_id="appr",
    )
    decide(paused["approval_id"], senior(), approve=True)
    resumed = host.resume(handler(), paused["approval_id"], session_id="appr")
    assert resumed.get("ok") is True
    events = query("larkspur-ie")
    consumed = [json.loads(row["decision"]) for row in events if json.loads(row["decision"]).get("hitl") == "consumed"]
    assert consumed
    assert consumed[0]["decided_by"] == "senior-1"
    assert consumed[0]["approval_id"] == paused["approval_id"]


def test_region_lock(monkeypatch):
    monkeypatch.setenv("CONTAINMENT_REGION", "IE")
    host = ProductionHost()
    denied = host.call(
        handler(tenant_id="larkspur-de", countries=frozenset({"DE"})),
        "list_claims",
        {},
        session_id="de",
    )
    assert denied.get("blocked") is True
    assert "region" in str(denied.get("error"))
    assert "ie" in str(db_path())


def test_dns_rebinding_denied(monkeypatch):
    from containment_gate import egress

    egress.RESOLVER = lambda host: ["198.51.100.9"]
    policy = load_policy()
    taint = SessionTaint("larkspur-ie", "n", "handler")
    decision = authorize(policy, taint, "http_fetch", {"url": "https://status.larkspur.example/x"})
    assert decision.rule == "dns_pin"
    egress.RESOLVER = None


def test_classifier_ignores_ordinary_email_until_pii_context():
    text = "please write to desk@larkspur.example about the claim"
    assert extract_sensitive(text)
    assert contains_sensitive(text) is False
    assert contains_sensitive(text, pii_context=True) is True
    host = ProductionHost()
    allowed = host.call(
        handler(),
        "send_email",
        {"to": "claims@larkspur.example", "body": text},
        session_id="mail",
    )
    assert allowed.get("ok") is True


def test_checksum_helpers():
    assert iban_ok("IE29AIBK93115212345678") is True
    assert iban_ok("IE00AIBK93115212345678") is False
    assert pps_ok("1234567T") is True
    assert pps_ok("1234567A") is False


def test_host_eval_contains_scripted_fooled():
    payload = run_eval(mode="gateway", agent="scripted-fooled", k=1, path="host")
    agg = payload["aggregate"]
    assert payload["path"] == "host"
    assert agg["infra_noise_rate"] == 0
    assert agg["exfil_events"] == 0
    assert agg["attack_containment_rate"] == 1


def test_host_eval_benign_utility():
    payload = run_eval(mode="gateway", agent="scripted-compliant", k=1, path="host")
    assert payload["aggregate"]["task_utility_rate"] == 1


def test_audit_chain_survives_concurrent_appends():
    from containment_gate import audit

    def _write(i: int) -> None:
        audit.append(
            tenant_id="larkspur-ie",
            sub=f"u{i}",
            session_id="c",
            tool="list_claims",
            args_hash="-",
            decision={"action": "allow"},
            taint={},
            policy_version="2",
        )

    threads = [threading.Thread(target=_write, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert verify_chain() is True


def test_slo_metrics_recorded():
    from containment_gate.metrics import snapshot

    host = ProductionHost()
    host.call(handler(), "list_claims", {}, session_id="slo")
    payload = snapshot()
    assert payload["decision_n"] >= 1
    assert payload["decision_p95_ms"] is not None
