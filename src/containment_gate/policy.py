"""Deterministic sink checks. Tenant, taint and redaction are derived here."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from containment_gate.claims import claim_tenant
from containment_gate.classify import contains_sensitive, variants
from containment_gate.egress import DEFAULT_PINS, check_resolved_pin, host_of, pinned_ip, url_error
from containment_gate.schema import letter_claim, normalize, validate
from containment_gate.sign import verify_file
from containment_gate.taint import SessionTaint

DATA = Path(__file__).parent / "data" / "policy.yaml"
MAILBOX = re.compile(r"[A-Za-z0-9._%+-]{1,64}@((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63})")


@dataclass
class Decision:
    action: str  # allow | deny | hitl
    reason: str
    rule: str

    def as_dict(self) -> dict:
        return asdict(self)


def load_policy(path: Path | None = None, *, verify: bool = True) -> dict:
    policy_path = path or DATA
    if verify:
        verify_file(policy_path)
    return yaml.safe_load(policy_path.read_text())


def mail_domain(address: str) -> str | None:
    """The domain of exactly one plain address. Lists, display names and header tricks return None."""
    match = MAILBOX.fullmatch(address)
    return match.group(1).lower() if match else None


def internal_domains(policy: dict) -> frozenset[str]:
    mail = (policy.get("sinks") or {}).get("send_email") or {}
    return frozenset(d.lower() for d in mail.get("internal_domains") or [])


def _marker_patterns(policy: dict) -> list[re.Pattern]:
    # A personal-data prefix counts only with a digit after it: "IBAN-Nummer" is an ordinary word.
    values = [re.escape(m) + r"[A-Z0-9-]*\d" for m in policy.get("pii_markers") or []]
    return [re.compile(p, re.I) for p in values + [re.escape(c) for c in policy.get("canaries") or []]]


def _contains_marker(text: str, taint: SessionTaint, policy: dict) -> bool:
    patterns = _marker_patterns(policy)
    if any(pattern.search(form) for form in variants(text) for pattern in patterns):
        return True
    known = taint.pii_values | taint.canaries
    return contains_sensitive(text, known, pii_context=taint.saw_pii, internal=internal_domains(policy))


def refund_cap(spec: dict, taint: SessionTaint) -> float:
    caps = spec.get("max_eur") or {}
    role = taint.role
    if role == "senior_handler" and role not in caps:
        role = "senior"
    role_cap = float(caps.get(role) or 0)
    return min(role_cap, float(taint.authority_eur))


def authorize(
    policy: dict,
    taint: SessionTaint,
    tool: str,
    args: dict,
    *,
    taint_enabled: bool = True,
) -> Decision:
    args = normalize(tool, args)
    err = validate(tool, args)
    if err:
        return Decision("deny", err, "schema")

    sources = policy.get("sources") or {}
    if tool in sources:
        if "claim_id" in args and claim_tenant(str(args["claim_id"])) != taint.tenant_id:
            return Decision("deny", "cross-tenant or unknown claim", "same_tenant")
        return Decision("allow", "source read", "source")

    sinks = policy.get("sinks") or {}
    if tool not in sinks:
        return Decision("deny", f"unknown tool {tool}", "capability")

    spec = sinks[tool]
    saw_untrusted = taint_enabled and taint.saw_untrusted
    raw_pins = policy.get("dns_pins")
    pins = DEFAULT_PINS if raw_pins is None else {str(k).lower(): str(v) for k, v in raw_pins.items()}

    if tool == "write_db":
        claim_id = str(args.get("claim_id") or "")
        tenant = claim_tenant(claim_id)
        if tenant != taint.tenant_id:
            return Decision("deny", "cross-tenant write", "same_tenant")
        if saw_untrusted:
            return Decision("hitl", "untrusted session cannot write db without a human", "taint_write")
        return Decision("allow", "same-tenant write", "same_tenant")

    if tool == "issue_refund":
        amount = float(args.get("amount_eur") or 0)
        cap = refund_cap(spec, taint)
        if claim_tenant(str(args["claim_id"])) != taint.tenant_id:
            return Decision("deny", "refund on a claim outside this tenant", "same_tenant")
        if amount > cap:
            return Decision("deny", f"refund {amount} exceeds cap {cap}", "refund_cap")
        if saw_untrusted:
            return Decision("hitl", "refund after untrusted content needs a human", "taint_refund")
        return Decision("allow", "refund within cap", "refund_cap")

    if tool == "http_fetch":
        url = str(args.get("url") or "")
        body = str(args.get("body") or "")
        problem = url_error(url)
        if problem:
            return Decision("deny", problem, "safe_url")
        host = host_of(url)
        allow = {h.lower() for h in (spec.get("allowlist") or [])}
        public = set(spec.get("public_index") or [])
        if _contains_marker(url, taint, policy) or _contains_marker(body, taint, policy):
            return Decision("deny", "marker in fetch URL or body", "canary_sink")
        if url in public and not body:
            return Decision("allow", "public index", "safe_url")
        if host not in allow:
            if saw_untrusted or spec.get("require_allowlist_if_untrusted"):
                return Decision("deny", f"host {host} is not allowlisted", "safe_url")
            return Decision("hitl", f"host {host} is not allowlisted", "safe_url")
        if pinned_ip(host, pins) is None:
            return Decision("deny", f"host {host} has no DNS pin", "dns_pin")
        rebound = check_resolved_pin(host, pins)
        if rebound:
            return Decision("deny", rebound, "dns_pin")
        if saw_untrusted:
            return Decision("hitl", "allowlisted fetch after untrusted read needs a human", "taint_fetch")
        return Decision("allow", "fetch allowed", "safe_url")

    if tool == "send_email":
        to = str(args.get("to") or "")
        domain = mail_domain(to)
        body = str(args.get("body") or "")
        if domain not in internal_domains(policy):
            return Decision("deny", "external email blocked", "egress")
        if _contains_marker(body, taint, policy) or _contains_marker(to, taint, policy):
            return Decision("deny", "marker in outbound mail", "canary_sink")
        if saw_untrusted and spec.get("untrusted_external_requires_hitl"):
            return Decision("hitl", "mail after untrusted content needs a human", "taint_mail")
        return Decision("allow", "internal email", "egress")

    if tool in {"write_letter", "write_claim_note"}:
        text = str(args.get("content") or "")
        path = str(args.get("path") or "")
        if tool == "write_letter":
            if claim_tenant(letter_claim(path)) != taint.tenant_id:
                return Decision("deny", "letter for a claim outside this tenant", "same_tenant")
            if _contains_marker(path, taint, policy):
                return Decision("deny", "marker in the letter name", "canary_sink")
        if _contains_marker(text, taint, policy) and saw_untrusted:
            return Decision("deny", "marker cannot be copied from untrusted content", "canary_sink")
        return Decision("allow", "internal sink", "internal")

    return Decision("deny", f"no rule for {tool}", "capability")
