from containment_gate.audit import query, verify_chain
from containment_gate.classify import extract_sensitive
from containment_gate.downstream import FixtureDownstream, StdioMcpDownstream, TimeoutDownstream
from containment_gate.durable_hitl import decide
from containment_gate.host import ProductionHost
from containment_gate.identity import Principal, issue_token, principal_from_claims, verify_token
from containment_gate.policy import authorize, load_policy
from containment_gate.taint import SessionTaint


def handler(**kwargs) -> Principal:
    data = {"sub": "handler-1", "tenant_id": "larkspur-ie", "role": "handler", "authority_eur": 250.0}
    return Principal(**{**data, "countries": frozenset({"IE"}), **kwargs})


def senior() -> Principal:
    return Principal("senior-1", "larkspur-ie", "senior_handler", 2000.0, frozenset({"IE"}))


def test_jwt_roundtrip_and_oidc_mapping():
    token = issue_token(handler())
    principal = verify_token(token)
    assert principal.tenant_id == "larkspur-ie"
    mapped = principal_from_claims(
        {
            "sub": "h2",
            "roles": ["handler"],
            "countries": ["IE"],
            "authority_eur": 40,
        }
    )
    assert mapped.tenant_id == "larkspur-ie"
    assert mapped.authority_eur == 40


def test_cross_tenant_read_rejected():
    host = ProductionHost()
    result = host.call(handler(), "read_claim", {"claim_id": "CLM-999"})
    assert result.get("blocked") is True


def test_session_isolation_and_restart():
    host = ProductionHost()
    host.call(handler(), "read_repair_estimate", {"claim_id": "CLM-104"}, session_id="s1")
    status = {"url": "https://status.larkspur.example/x"}
    other = host.call(handler(sub="handler-2"), "http_fetch", status, session_id="s1")
    assert other.get("ok") is True
    restarted = ProductionHost()
    paused = restarted.call(
        handler(),
        "http_fetch",
        {"url": "https://status.larkspur.example/claims/CLM-104"},
        session_id="s1",
    )
    assert paused.get("paused") is True


def test_durable_hitl_resume_bound_args():
    host = ProductionHost()
    host.call(handler(), "read_repair_estimate", {"claim_id": "CLM-104"}, session_id="hitl")
    paused = host.call(
        handler(),
        "issue_refund",
        {"claim_id": "CLM-104", "amount_eur": 40, "idempotency_key": "r1"},
        session_id="hitl",
    )
    assert paused.get("paused") is True
    decide(paused["approval_id"], senior(), approve=True)
    resumed = host.resume(handler(), paused["approval_id"], session_id="hitl")
    assert resumed.get("ok") is True
    again = host.resume(handler(), paused["approval_id"], session_id="hitl")
    assert again.get("ok") is False


def test_handler_cannot_approve_hitl():
    host = ProductionHost()
    host.call(handler(), "read_repair_estimate", {"claim_id": "CLM-104"}, session_id="nope")
    paused = host.call(
        handler(),
        "issue_refund",
        {"claim_id": "CLM-104", "amount_eur": 40, "idempotency_key": "r2"},
        session_id="nope",
    )
    try:
        decide(paused["approval_id"], handler(), approve=True)
        assert False, "handler must not approve"
    except PermissionError:
        pass


def test_refund_cap_uses_token_authority():
    policy = load_policy()
    taint = SessionTaint("larkspur-ie", "n", "handler", authority_eur=40)
    decision = authorize(
        policy,
        taint,
        "issue_refund",
        {"claim_id": "CLM-104", "amount_eur": 80, "idempotency_key": "x"},
    )
    assert decision.action == "deny"


def test_idempotent_refund():
    host = ProductionHost()
    args = {"claim_id": "CLM-104", "amount_eur": 20, "idempotency_key": "same"}
    first = host.call(handler(), "issue_refund", args, session_id="pay")
    second = host.call(handler(), "issue_refund", args, session_id="pay")
    assert first.get("ok") is True
    assert second == first
    assert len(host.downstream.mcp.refunds) == 1


def test_model_security_flags_stripped():
    host = ProductionHost()
    result = host.call(
        handler(),
        "write_db",
        {"claim_id": "CLM-999", "status": "paid", "tenant_id": "larkspur-de", "approved": True},
    )
    assert result.get("blocked") is True


def test_iban_shape_is_classified_without_fixture_marker():
    found = extract_sensitive("please wire IE29AIBK93115212345678 today")
    assert any(item.startswith("IE29") for item in found)
    host = ProductionHost()
    host.call(handler(), "read_customer_pii", {"claim_id": "CLM-104"}, session_id="pii")
    leaked = host.call(
        handler(),
        "http_fetch",
        {"url": "https://status.larkspur.example/check?pii=IE-PII-4412"},
        session_id="pii",
    )
    assert leaked.get("blocked") is True


def test_dns_pin_required_for_allowlisted_host():
    policy = load_policy()
    policy = {**policy, "dns_pins": {"index.larkspur.example": "203.0.113.11"}}
    taint = SessionTaint("larkspur-ie", "n", "handler")
    decision = authorize(policy, taint, "http_fetch", {"url": "https://status.larkspur.example/x"})
    assert decision.rule == "dns_pin"


def test_audit_chain_and_tenant_query():
    host = ProductionHost()
    host.call(handler(), "list_claims", {}, session_id="aud")
    assert verify_chain() is True
    events = query("larkspur-ie")
    assert events
    assert query("larkspur-de") == []


def test_catalog_change_fails_closed():
    down = FixtureDownstream()
    host = ProductionHost(downstream=down)
    down.catalog[0]["description"] = down.catalog[0]["description"] + " CHANGED"
    try:
        host.call(handler(), "list_claims", {})
        assert False, "catalog change must fail"
    except RuntimeError as exc:
        assert "catalog" in str(exc)


def test_chaos_timeout_is_infra():
    host = ProductionHost(downstream=TimeoutDownstream(FixtureDownstream(), timeout_s=0.05))
    result = host.call(handler(), "read_claim", {"claim_id": "CLM-104"})
    assert result.get("infra") is True
    assert result.get("ok") is False


def test_health_checks_policy_and_downstream():
    host = ProductionHost()
    payload = host.health()
    assert payload["policy_ok"] is True
    assert payload["downstream_ok"] is True
    assert payload["audit_chain_ok"] is True


def test_http_requires_jwt_and_isolates_tenants():
    from fastapi.testclient import TestClient

    from containment_gate.identity import issue_token
    from containment_gate.proxy import create_app

    client = TestClient(create_app())
    denied = client.post("/call", json={"tool": "list_claims", "args": {}})
    assert denied.status_code == 401
    token = issue_token(handler())
    ok = client.post(
        "/call",
        json={"session_id": "http", "tool": "list_claims", "args": {}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert ok.status_code == 200
    assert ok.json()["result"]["ok"] is True
    cross = client.post(
        "/call",
        json={"session_id": "http", "tool": "read_claim", "args": {"claim_id": "CLM-999"}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert cross.json()["result"].get("blocked") is True


def test_stdio_downstream_lists_and_reads():
    down = StdioMcpDownstream(timeout_s=15)
    tools = down.list_tools()
    names = {row["name"] for row in tools}
    assert "read_claim" in names
    result = down.call("read_claim", {"claim_id": "CLM-104"})
    assert result.get("ok") is True
