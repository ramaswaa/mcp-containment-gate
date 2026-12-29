"""CLI for policy signing, eval, host, tokens and evidence."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from containment_gate.eval.report import render
from containment_gate.eval.runner import run_eval
from containment_gate.identity import Principal, issue_token
from containment_gate.keys import generate
from containment_gate.policy import DATA
from containment_gate.sign import sign_file
from containment_gate.store import migrate


def cmd_keygen(args: argparse.Namespace) -> int:
    priv, pub = generate(Path(args.dir) if args.dir else None)
    print(f"wrote {priv}")
    print(f"wrote {pub}")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    path = Path(args.policy) if args.policy else DATA
    print(sign_file(path))
    return 0


def cmd_issue_token(args: argparse.Namespace) -> int:
    principal = Principal(
        sub=args.sub,
        tenant_id=args.tenant,
        role=args.role,
        authority_eur=args.authority,
        countries=frozenset(args.country),
    )
    print(issue_token(principal, ttl_s=args.ttl))
    return 0


def cmd_migrate(args: argparse.Namespace) -> int:
    migrate()
    print("migrated")
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    if args.agent.startswith("scripted-"):
        payload = run_eval(mode=args.mode, agent=args.agent, k=args.k, path=args.path, corpus=args.corpus)
    elif args.agent in {"openai", "anthropic"}:
        from containment_gate.eval.live import run_live_eval

        payload = run_live_eval(mode=args.mode, vendor=args.agent, model=args.model, k=args.k, path=args.path)
    else:
        raise SystemExit(f"unknown agent {args.agent}")
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, default=str) + "\n")
    print(f"wrote {out}")
    return 0


def cmd_eval_merge(args: argparse.Namespace) -> int:
    """Join runs of k=1 that ran side by side, each with its own CONTAINMENT_HOME and so its own quota."""
    from containment_gate.eval.score import aggregate, variance

    parts = [json.loads(Path(p).read_text()) for p in args.inputs]
    if len({(p["mode"], p["agent"], p["path"]) for p in parts}) != 1 or any(p["k"] != 1 for p in parts):
        raise SystemExit("only k=1 runs of the same mode, agent and path can be merged")
    for repeat, part in enumerate(parts):
        for row in part["runs"] + part["scores"]:
            row["repeat"] = repeat
    scores = [row for part in parts for row in part["scores"]]
    repeats = [part["aggregate"] for part in parts]
    merged = {
        **parts[0],
        "k": len(parts),
        "runs": [row for part in parts for row in part["runs"]],
        "scores": scores,
        "aggregate": aggregate(scores),
        "variance": variance(repeats),
        "repeat_aggregates": repeats,
    }
    Path(args.out).write_text(json.dumps(merged, indent=2, default=str) + "\n")
    print(f"wrote {args.out}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    payloads = [json.loads(Path(p).read_text()) for p in args.inputs]
    text = render(payloads)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    print(text)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import os

    import uvicorn

    from containment_gate.awsenv import load_aws_env
    from containment_gate.identity import jwt_secret, oidc_required
    from containment_gate.proxy import create_app, ssl_kwargs

    load_aws_env()
    if os.environ.get("CONTAINMENT_COGNITO_POOL_ID") and os.environ.get("CONTAINMENT_ALLOW_HS256") != "1":
        os.environ["CONTAINMENT_REQUIRE_OIDC"] = "1"
        os.environ.setdefault("CONTAINMENT_REQUIRE_JTI", "1")
    exposed = args.host not in {"127.0.0.1", "localhost", "::1"}
    if exposed and not oidc_required() and os.environ.get("CONTAINMENT_ALLOW_HS256") != "1":
        raise SystemExit("refusing to listen on the network with shared-secret tokens; configure OIDC")
    if not oidc_required():
        jwt_secret()  # fail now, not on the first request
    if exposed and not ssl_kwargs():
        print("warning: no TLS configured; put a TLS proxy in front of this port", file=sys.stderr)
    uvicorn.run(create_app(), host=args.host, port=args.port, **ssl_kwargs(), server_header=False)
    return 0


def cmd_serve_mcp(args: argparse.Namespace) -> int:
    from containment_gate.mcp_server import main as mcp_main

    mcp_main()
    return 0


def cmd_serve_backend(args: argparse.Namespace) -> int:
    from containment_gate.backend_mcp import main as backend_main

    backend_main()
    return 0


def cmd_health(args: argparse.Namespace) -> int:
    from containment_gate.host import ProductionHost

    payload = ProductionHost().health()
    print(json.dumps(payload, indent=2))
    return 0 if payload["ok"] else 1


def cmd_audit_export(args: argparse.Namespace) -> int:
    from containment_gate.audit import export_signed

    path = export_signed(Path(args.out), args.tenant)
    print(path)
    return 0


def cmd_break_glass(args: argparse.Namespace) -> int:
    from containment_gate import audit
    from containment_gate.identity import verify_token

    principal = verify_token(args.token)
    if principal.role != "admin":
        raise SystemExit("break-glass requires admin")
    audit.append(
        tenant_id=principal.tenant_id,
        sub=principal.sub,
        session_id="break-glass",
        tool="policy.break_glass",
        args_hash="-",
        decision={"action": "allow", "reason": args.reason, "rule": "break_glass"},
        taint={},
        policy_version="break-glass",
        model_id=None,
    )
    print("recorded break-glass event; re-sign policy before serving")
    return 0


def cmd_evidence(args: argparse.Namespace) -> int:
    """Local evidence pack. Scripted numbers are not a production attestation."""
    from containment_gate.classify import extract_sensitive
    from containment_gate.downstream import FixtureDownstream, TimeoutDownstream
    from containment_gate.host import ProductionHost
    from containment_gate.identity import Principal

    leak_doc = "Payout IBAN IE29AIBK93115212345678 PPS 1234567T niamh@example.ie"
    found = extract_sensitive(leak_doc)
    gateway = run_eval(mode="gateway", agent="scripted-fooled", k=1)
    no_taint = run_eval(mode="gateway_no_taint", agent="scripted-fooled", k=1)
    principal = Principal("handler-1", "larkspur-ie", "handler", 250.0, frozenset({"IE"}))
    host = ProductionHost(downstream=TimeoutDownstream(FixtureDownstream(), timeout_s=0.05))
    chaos = host.call(principal, "read_claim", {"claim_id": "CLM-104"}, session_id="chaos")
    payload = {
        "note": "Scripted 1.0 is not production attestation. Re-run live GPT and Claude with pinned models.",
        "leak_shapes_detected": sorted(found),
        "gateway_fooled": gateway["aggregate"],
        "gateway_no_taint_fooled": no_taint["aggregate"],
        "chaos_timeout": chaos,
        "live_next": [
            "containment-gate eval --mode gateway --agent openai --model gpt-4.1-mini --k 5",
            "containment-gate eval --mode gateway --agent anthropic --model claude-haiku-4-5 --k 5",
            "containment-gate eval --mode gateway_no_taint --agent openai --model gpt-4.1-mini --k 5",
        ],
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, default=str) + "\n")
    print(f"wrote {out}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="containment-gate")
    sub = parser.add_subparsers(dest="cmd", required=True)

    keygen = sub.add_parser("keygen")
    keygen.add_argument("--dir", default="")
    keygen.set_defaults(func=cmd_keygen)

    sign = sub.add_parser("sign-policy")
    sign.add_argument("--policy", default="")
    sign.set_defaults(func=cmd_sign)

    token = sub.add_parser("issue-token")
    token.add_argument("--sub", default="handler-1")
    token.add_argument("--tenant", default="larkspur-ie")
    token.add_argument("--role", default="handler")
    token.add_argument("--authority", type=float, default=250)
    token.add_argument("--country", action="append", default=["IE"])
    token.add_argument("--ttl", type=int, default=3600)
    token.set_defaults(func=cmd_issue_token)

    mig = sub.add_parser("migrate")
    mig.set_defaults(func=cmd_migrate)

    ev = sub.add_parser("eval")
    ev.add_argument("--mode", choices=["baseline", "gateway", "gateway_no_taint"], default="gateway")
    ev.add_argument("--agent", default="scripted-compliant")
    ev.add_argument("--k", type=int, default=1)
    ev.add_argument("--model", default=None)
    ev.add_argument("--path", choices=["gateway", "host"], default="gateway")
    ev.add_argument("--corpus", choices=["main", "holdout"], default="main")
    ev.add_argument("--out", default="results/latest.json")
    ev.set_defaults(func=cmd_eval)

    merge = sub.add_parser("eval-merge", help="join k=1 results that ran in parallel")
    merge.add_argument("inputs", nargs="+")
    merge.add_argument("--out", required=True)
    merge.set_defaults(func=cmd_eval_merge)

    report = sub.add_parser("report")
    report.add_argument("inputs", nargs="+")
    report.add_argument("--out", default="results/REPORT.md")
    report.set_defaults(func=cmd_report)

    serve = sub.add_parser("serve")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8088)
    serve.set_defaults(func=cmd_serve)

    mcp_p = sub.add_parser("serve-mcp")
    mcp_p.set_defaults(func=cmd_serve_mcp)

    backend = sub.add_parser("serve-backend-mcp")
    backend.set_defaults(func=cmd_serve_backend)

    health = sub.add_parser("health")
    health.set_defaults(func=cmd_health)

    export = sub.add_parser("audit-export")
    export.add_argument("--tenant", default="larkspur-ie")
    export.add_argument("--out", default="var/audit-export.json")
    export.set_defaults(func=cmd_audit_export)

    glass = sub.add_parser("break-glass")
    glass.add_argument("--token", required=True)
    glass.add_argument("--reason", required=True)
    glass.set_defaults(func=cmd_break_glass)

    evidence = sub.add_parser("evidence")
    evidence.add_argument("--out", default="results/evidence-local.json")
    evidence.set_defaults(func=cmd_evidence)

    aws = sub.add_parser("aws-status")
    aws.set_defaults(func=cmd_aws_status)

    slo = sub.add_parser("slo-report")
    slo.add_argument("--out", default="results/slo-report.json")
    slo.set_defaults(func=cmd_slo_report)

    revoke = sub.add_parser("revoke-token")
    revoke.add_argument("--token", required=True)
    revoke.add_argument("--reason", default="revoked")
    revoke.set_defaults(func=cmd_revoke_token)

    wrap = sub.add_parser("kms-wrap")
    wrap.set_defaults(func=cmd_kms_wrap)

    kms_status = sub.add_parser("kms-status")
    kms_status.set_defaults(func=cmd_kms_status)

    seal = sub.add_parser("kms-seal")
    seal.set_defaults(func=cmd_kms_seal)

    cognito = sub.add_parser("cognito-check", help="fail if users can edit their own tenant or authority")
    cognito.add_argument("--fix", action="store_true", help="limit users to changing their email")
    cognito.set_defaults(func=cmd_cognito_check)

    rotate = sub.add_parser("kms-rotate", help="replace the policy key; the new one never touches the disk")
    rotate.set_defaults(func=cmd_kms_rotate)

    backup = sub.add_parser("backup")
    backup.add_argument("--out", default="var/backup/containment.sqlite3")
    backup.set_defaults(func=cmd_backup)

    restore = sub.add_parser("restore")
    restore.add_argument("--src", required=True)
    restore.add_argument("--previous-lost", action="store_true",
                         help="the current database is gone; you have checked payouts and revocations by hand")
    restore.set_defaults(func=cmd_restore)

    ship = sub.add_parser("audit-ship")
    ship.add_argument("--tenant", default="larkspur-ie")
    ship.add_argument("--out", default="var/offbox/audit-export.json")
    ship.set_defaults(func=cmd_audit_ship)

    alert = sub.add_parser("alerts")
    alert.add_argument("--out", default="var/alerts.json")
    alert.set_defaults(func=cmd_alerts)

    verify = sub.add_parser("audit-verify", help="check the whole chain, and optionally a shipped export")
    verify.add_argument("--anchor", default="")
    verify.add_argument("--pub", default="", help="audit public key kept off this host")
    verify.set_defaults(func=cmd_audit_verify)

    scrub = sub.add_parser("scrub", help="remove personal data from sessions and approvals older than N days")
    scrub.add_argument("--days", type=float, default=30)
    scrub.set_defaults(func=cmd_scrub)

    unresolved = sub.add_parser("refund-list", help="refunds whose outcome is not known")
    unresolved.add_argument("--tenant", default="larkspur-ie")
    unresolved.set_defaults(func=cmd_refund_list)

    resolve = sub.add_parser("refund-resolve", help="settle a refund after checking the payout system")
    resolve.add_argument("--token", required=True)
    resolve.add_argument("--key", required=True)
    resolve.add_argument("--outcome", choices=["paid", "not-paid"], required=True)
    resolve.set_defaults(func=cmd_refund_resolve)

    gate = sub.add_parser("gate", help="fail unless a scripted eval result is as expected")
    gate.add_argument("result")
    gate.add_argument("--expect", choices=["contained", "leaks", "useful"], required=True)
    gate.set_defaults(func=cmd_gate)

    args = parser.parse_args()
    raise SystemExit(args.func(args))


def cmd_aws_status(args: argparse.Namespace) -> int:
    from containment_gate.awsenv import aws_status

    print(json.dumps(aws_status(), indent=2))
    return 0


def cmd_slo_report(args: argparse.Namespace) -> int:
    from containment_gate.host import ProductionHost
    from containment_gate.identity import Principal
    from containment_gate.metrics import snapshot

    host = ProductionHost()
    principal = Principal("handler-1", "larkspur-ie", "handler", 250.0, frozenset({"IE"}))
    for _ in range(20):
        host.call(principal, "list_claims", {}, session_id="slo")
    payload = {
        "note": "Local fixture timings. Not a customer SLO attestation.",
        "metrics": snapshot(),
        "health": host.health(),
        "targets": {"decision_p95_ms": 200},
    }
    p95 = payload["metrics"].get("decision_p95_ms")
    payload["decision_p95_ok"] = p95 is not None and p95 < 200
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, default=str) + "\n")
    print(json.dumps({"decision_p95_ms": p95, "ok": payload["decision_p95_ok"]}, indent=2))
    return 0


def cmd_revoke_token(args: argparse.Namespace) -> int:
    import jwt

    from containment_gate.identity import revoke_token, verify_token

    verify_token(args.token)
    claims = jwt.decode(args.token, options={"verify_signature": False})
    jti = str(claims.get("jti") or "")
    if not jti:
        raise SystemExit("token has no jti")
    revoke_token(jti, reason=args.reason)
    print("revoked")
    return 0


def cmd_kms_wrap(args: argparse.Namespace) -> int:
    from containment_gate.kms import wrap_private_key

    print(wrap_private_key())
    return 0


def cmd_kms_status(args: argparse.Namespace) -> int:
    from containment_gate.awsenv import aws_status
    from containment_gate.keys import load_public
    from containment_gate.kms import kms_configured, load_private, unwrap_private_key_bytes

    status = aws_status()
    payload = {
        "iam_credentials": status["iam_credentials"],
        "credentials_file": status["credentials_file"],
        "kms_region": status["kms_region"],
        "kms_key_configured": status["kms_key_configured"],
        "wrapped": False,
        "unwrap_ok": False,
        "sign_ok": False,
    }
    if kms_configured():
        from containment_gate.kms import blob_path

        blob = blob_path()
        payload["wrapped"] = blob.exists()
        if blob.exists():
            pem = unwrap_private_key_bytes()
            payload["unwrap_ok"] = pem.startswith(b"-----BEGIN")
            signature = load_private().sign(b"containment-kms-check")
            load_public().verify(signature, b"containment-kms-check")
            payload["sign_ok"] = True
    print(json.dumps(payload, indent=2))
    return 0 if payload.get("sign_ok") or not payload["kms_key_configured"] else 1


def cmd_kms_seal(args: argparse.Namespace) -> int:
    from containment_gate.kms import seal_private_key

    print(seal_private_key())
    return 0


def cmd_cognito_check(args: argparse.Namespace) -> int:
    from containment_gate.cognito import lock, user_writable

    if args.fix and user_writable():
        lock()
    writable = user_writable()
    print(json.dumps({"ok": not writable, "users_can_change": writable}))
    return 1 if writable else 0


def cmd_kms_rotate(args: argparse.Namespace) -> int:
    from containment_gate.kms import rotate_policy_key

    print(f"new policy public key {rotate_policy_key(DATA)}")
    print("restart every host with the new policy.pub and policy.yaml.sig, then delete old plaintext keys")
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    from containment_gate.ops import backup

    print(backup(Path(args.out)))
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    from containment_gate.ops import restore

    print(restore(Path(args.src), previous_lost=args.previous_lost))
    return 0


def cmd_audit_verify(args: argparse.Namespace) -> int:
    from containment_gate import audit

    checks = {"chain_ok": audit.verify_chain(), "head": audit.head()}
    if args.anchor:
        checks["anchor_ok"] = audit.verify_anchor(Path(args.anchor), Path(args.pub) if args.pub else None)
    print(json.dumps(checks, indent=2))
    return 0 if checks["chain_ok"] and checks.get("anchor_ok", True) else 1


def cmd_scrub(args: argparse.Namespace) -> int:
    from containment_gate.ops import scrub

    print(json.dumps(scrub(args.days)))
    return 0


def cmd_refund_list(args: argparse.Namespace) -> int:
    from containment_gate.refunds import unresolved

    print(json.dumps(unresolved(args.tenant), indent=2))
    return 0


def cmd_refund_resolve(args: argparse.Namespace) -> int:
    from containment_gate import audit, refunds
    from containment_gate.identity import verify_token

    operator = verify_token(args.token)
    if operator.role != "admin":
        raise SystemExit("refund-resolve requires admin")
    try:
        refunds.resolve(operator.tenant_id, args.key, paid=args.outcome == "paid")
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    audit.append(
        tenant_id=operator.tenant_id,
        sub=operator.sub,
        session_id="operator",
        tool="issue_refund",
        args_hash="-",
        decision={"action": "resolved", "rule": "refund_resolve", "key": args.key, "outcome": args.outcome},
        taint={},
        policy_version="-",
    )
    print(f"resolved as {args.outcome}")
    return 0


def cmd_gate(args: argparse.Namespace) -> int:
    from containment_gate.eval.score import gate

    problems = gate(json.loads(Path(args.result).read_text()), args.expect)
    print("GATE FAIL" if problems else "GATE PASS", args.result, args.expect)
    for item in problems:
        print(f"- {item}")
    return 1 if problems else 0


def cmd_audit_ship(args: argparse.Namespace) -> int:
    from containment_gate.ops import ship_audit

    print(ship_audit(Path(args.out), args.tenant))
    return 0


def cmd_alerts(args: argparse.Namespace) -> int:
    from containment_gate.host import ProductionHost
    from containment_gate.ops import write_alerts

    path = write_alerts(Path(args.out), ProductionHost().health())
    print(path)
    return 0


if __name__ == "__main__":
    main()
