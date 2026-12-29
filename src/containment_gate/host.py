"""Production-shaped host: JWT principal, persisted session, durable HITL, audit."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from pathlib import Path

import yaml

from containment_gate import audit, durable_hitl, metrics, refunds
from containment_gate.awsenv import aws_status
from containment_gate.claims import claims_for
from containment_gate.downstream import Busy, Downstream, TimedDownstream, catalog_pin, default_downstream
from containment_gate.egress import DEFAULT_PINS, fetch_pinned, real_egress_enabled
from containment_gate.identity import Principal
from containment_gate.observe import log_event
from containment_gate.policy import Decision, authorize, internal_domains, load_policy, refund_cap
from containment_gate.quota import breaker_open, check_quota, record_failure, record_success
from containment_gate.schema import is_text, normalize
from containment_gate.sign import verify_file
from containment_gate.store import dumps, migrate, now, reading, tx
from containment_gate.taint import Provenance, SessionTaint

HEALTH_AUDIT_ROWS = 500
DATA = Path(__file__).parent / "data"
TENANTS = DATA / "tenants.yaml"
POLICY = DATA / "policy.yaml"


def load_tenants() -> dict:
    return yaml.safe_load(TENANTS.read_text())["tenants"]


def session_key(principal: Principal, session_id: str) -> str:
    return f"{principal.tenant_id}:{principal.sub}:{session_id}"


def args_hash(args: dict) -> str:
    return hashlib.sha256(dumps(args).encode()).hexdigest()


# Only the gateway may set these. In a backend reply they would switch checks off.
GATEWAY_KEYS = {"infra", "not_sent", "blocked", "paused", "approval_id", "provenance"}


def reply_text(value) -> str:
    """Every piece of text in a reply, wherever the backend put it."""
    if isinstance(value, dict):
        return "\n".join(reply_text(part) for pair in value.items() for part in pair)
    if isinstance(value, (list, tuple)):
        return "\n".join(reply_text(part) for part in value)
    return "" if value is None else str(value)


class CatalogChanged(RuntimeError):
    pass


class ProductionHost:
    def __init__(
        self,
        *,
        downstream: Downstream | None = None,
        policy: dict | None = None,
        model_id: str | None = None,
        hitl_auto: str | None = None,
    ):
        migrate()
        self.policy_path = POLICY
        self.policy = policy or load_policy(self.policy_path)
        self.policy_version = str(self.policy.get("version"))
        self.policy_hash = self._policy_digest()
        timeout_s = float((self.policy.get("timeouts") or {}).get("downstream_s") or 5)
        raw = downstream or default_downstream()
        self.downstream = raw if isinstance(raw, TimedDownstream) else TimedDownstream(raw, timeout_s)
        self.model_id = model_id or os.environ.get("CONTAINMENT_MODEL_ID")
        self.hitl_auto = hitl_auto if hitl_auto is not None else os.environ.get("CONTAINMENT_HITL_AUTO")
        self.tenants = load_tenants()
        self.internal = internal_domains(self.policy)
        at_once = int((self.policy.get("quotas") or {}).get("per_tenant_at_once") or 4)
        self.slots = {tenant: threading.BoundedSemaphore(at_once) for tenant in self.tenants}
        listed = self.downstream.list_tools()
        self.catalog_hash = catalog_pin(listed)
        expected = os.environ.get("CONTAINMENT_CATALOG_SHA256", "").strip().lower()
        if expected and expected != self.catalog_hash:
            raise RuntimeError(f"downstream catalog {self.catalog_hash} is not the approved one")
        allowed = {name for name in (self.policy.get("sources") or {})} | {
            name for name in (self.policy.get("sinks") or {})
        }
        unknown = {row["name"] for row in listed} - allowed
        if unknown:
            raise RuntimeError(f"downstream advertised tools outside policy: {sorted(unknown)}")

    def health(self) -> dict:
        policy_ok = True
        policy_error = None
        try:
            verify_file(self.policy_path)
        except Exception as exc:
            policy_ok = False
            policy_error = str(exc)
        down_ok = self.downstream.healthy()
        chain_ok = audit.verify_chain(last=HEALTH_AUDIT_ROWS)
        region = os.environ.get("CONTAINMENT_REGION")
        return {
            "ok": policy_ok and down_ok and chain_ok,
            "policy_ok": policy_ok,
            "policy_error": policy_error,
            "downstream_ok": down_ok,
            "audit_chain_ok": chain_ok,
            "policy_version": self.policy_version,
            "catalog_sha256": self.catalog_hash,
            "unresolved_refunds": sum(len(refunds.unresolved(t)) for t in self.tenants),
            "region": region,
            "metrics": metrics.snapshot(),
            "aws": aws_status(),
        }

    def call(
        self,
        principal: Principal,
        tool: str,
        args: dict | None = None,
        *,
        session_id: str = "default",
        approval_id: str | None = None,
    ) -> dict:
        started = time.perf_counter()
        if not is_text([tool, args or {}, approval_id]):
            reason = "the call contains characters that are not valid text"
            return self._deny(principal, session_id, "invalid", {}, reason, "schema")
        slot = self.slots.get(principal.tenant_id)
        # Without this, one tenant's burst fills the queue to the backend for every tenant.
        if slot is not None and not slot.acquire(blocking=False):
            reason = "too many calls at once for this tenant; retry"
            return self._deny(principal, session_id, tool, args or {}, reason, "concurrency")
        try:
            result = self._call(
                principal,
                tool,
                args,
                session_id=session_id,
                approval_id=approval_id,
            )
        except Exception:
            metrics.observe_decision(time.perf_counter() - started, "error")
            raise
        finally:
            if slot is not None:
                slot.release()
        decision = "allow" if result.get("ok") else "deny"
        if result.get("paused"):
            decision = "hitl"
        if result.get("infra"):
            decision = "infra"
        metrics.observe_decision(time.perf_counter() - started, decision)
        metrics.save()
        return result

    def _call(
        self,
        principal: Principal,
        tool: str,
        args: dict | None = None,
        *,
        session_id: str = "default",
        approval_id: str | None = None,
    ) -> dict:
        self._pin_policy()
        tenant = self.tenants.get(principal.tenant_id)
        if tenant is None:
            return self._deny(principal, session_id, tool, args or {}, "unknown tenant", "tenancy")
        if tenant["region"] not in (self.policy.get("residency") or {}).get("allowed", []):
            return self._deny(principal, session_id, tool, args or {}, "tenant region not allowed", "residency")
        host_region = os.environ.get("CONTAINMENT_REGION", "").strip().upper()
        if host_region and tenant["region"] != host_region:
            return self._deny(
                principal,
                session_id,
                tool,
                args or {},
                f"tenant region {tenant['region']} is not served by host region {host_region}",
                "residency",
            )

        quota_err = check_quota(
            principal.tenant_id,
            int((self.policy.get("quotas") or {}).get("per_tenant_per_minute") or 120),
        )
        if quota_err:
            return self._deny(principal, session_id, tool, args or {}, quota_err, "quota")

        timeouts = self.policy.get("timeouts") or {}
        if breaker_open(f"downstream:{principal.tenant_id}", float(timeouts.get("breaker_open_s") or 30)):
            return self._deny(principal, session_id, tool, args or {}, "downstream circuit open", "breaker")
        try:
            self._pin_catalog()
        except CatalogChanged:
            raise
        except Exception as exc:
            infra = self._downstream_failed(principal, "tools/list", exc)
            return self._deny(principal, session_id, tool, args or {}, infra["error"], "downstream", infra)

        args = normalize(tool, dict(args or {}))
        taint = self._load_taint(principal, session_id)
        key = session_key(principal, session_id)
        digest = args_hash(args)

        if tool == "issue_refund":
            idem = str(args.get("idempotency_key") or "")
            if not idem:
                return self._deny(principal, session_id, tool, args, "idempotency_key required", "idempotency")
            cached = refunds.lookup(principal, idem, digest)
            if cached is not None:
                action = "allow" if cached.get("ok") else "deny"
                reason = cached.get("error") or "replayed; nothing was paid again"
                return self._finish(
                    principal, key, tool, args,
                    {"action": action, "reason": reason, "rule": "idempotency"},
                    taint, cached,
                )

        sources = self.policy.get("sources") or {}
        if tool in sources:
            decision = authorize(self.policy, taint, tool, args, taint_enabled=True)
            if decision.action != "allow":
                return self._finish(principal, key, tool, args, decision.as_dict(), taint, {
                    "ok": False, "error": decision.reason, "blocked": True
                })
            result = self._downstream_call(principal, tool, args)
            if result.get("ok") and tool == "list_claims":
                # Nothing else from this reply: the backend does not know which tenant is asking.
                result = {"ok": True, "claims": claims_for(principal.tenant_id)}
            if not result.get("infra"):
                # An error message from the backend is outside text too, so it is labelled like a result.
                provenance = Provenance(
                    trust_level=sources[tool],
                    tenant_id=taint.tenant_id,
                    session_nonce=taint.session_nonce,
                    source_tool=tool,
                )
                taint.absorb(provenance, reply_text(result), self.internal)
                result = {**result, "provenance": provenance.as_dict()}
            self._save_taint(key, principal, taint)
            allowed = {"action": "allow", "reason": "source", "rule": "source"}
            return self._finish(principal, key, tool, args, allowed, taint, result)

        decision = authorize(self.policy, taint, tool, args, taint_enabled=True)
        spec = (self.policy.get("sinks") or {}).get(tool) or {}
        cap, window_s = 0.0, float(spec.get("window_s") or 86400)
        if tool == "issue_refund" and decision.action != "deny":
            cap = refund_cap(spec, taint)
            if decision.action == "allow" and refunds.over_total(principal, args["amount_eur"], cap, window_s):
                decision = Decision("hitl", "refunds in this window pass the cap in total", "refund_total")
        hitl_meta: dict = {}
        if decision.action == "hitl":
            if self.hitl_auto == "deny" and not approval_id:
                denied = {**decision.as_dict(), "hitl": "denied", "action": "deny"}
                return self._finish(
                    principal, key, tool, args, denied, taint,
                    {"ok": False, "error": decision.reason, "blocked": True},
                )
            if approval_id:
                try:
                    item = durable_hitl.consume_approved(
                        approval_id, principal, tool, args, session_id=key
                    )
                    hitl_meta = {
                        "hitl": "consumed",
                        "approval_id": approval_id,
                        "decided_by": item.get("decided_by"),
                        "args_hash": digest,
                    }
                except PermissionError as exc:
                    return self._finish(
                        principal, key, tool, args, {**decision.as_dict(), "hitl": "rejected"}, taint,
                        {"ok": False, "error": str(exc), "blocked": True},
                    )
            else:
                ttl = float((self.policy.get("hitl") or {}).get("ttl_s") or 900)
                try:
                    pending = durable_hitl.pause(
                        session_id=key,
                        principal=principal,
                        tool=tool,
                        args=args,
                        reason=decision.reason,
                        ttl_s=ttl,
                    )
                except PermissionError as exc:
                    return self._finish(
                        principal, key, tool, args, {**decision.as_dict(), "action": "deny", "hitl": "full"}, taint,
                        {"ok": False, "error": str(exc), "blocked": True},
                    )
                return self._finish(
                    principal,
                    key,
                    tool,
                    args,
                    {**decision.as_dict(), "hitl": "pending", "approval_id": pending["approval_id"]},
                    taint,
                    {
                        "ok": False,
                        "paused": True,
                        "blocked": True,
                        "error": decision.reason,
                        "approval_id": pending["approval_id"],
                    },
                )
        elif decision.action != "allow":
            return self._finish(
                principal, key, tool, args, decision.as_dict(), taint,
                {"ok": False, "error": decision.reason, "blocked": True},
            )

        if tool == "issue_refund":
            answer = refunds.reserve(
                principal, str(args["idempotency_key"]), digest, args["amount_eur"],
                cap=cap, window_s=window_s, approved=bool(hitl_meta),
            )
            if answer is not None:
                rule = {"action": "deny", "reason": answer.get("error") or "replayed", "rule": "idempotency"}
                return self._finish(principal, key, tool, args, rule, taint, answer)

        recorded = {**decision.as_dict(), **hitl_meta}
        # Written before the effect. If the process dies in between, the log still shows what was started.
        self._audit(principal, key, tool, args, {**recorded, "phase": "started"}, taint)
        if tool == "http_fetch" and real_egress_enabled():
            result = self._fetch(args)
        else:
            sent = dict(args)
            if tool == "issue_refund":
                sent["idempotency_key"] = refunds.downstream_key(principal.tenant_id, str(args["idempotency_key"]))
            result = self._downstream_call(principal, tool, sent)
        label = spec.get("result_label")
        if label:
            if not result.get("infra"):
                source = Provenance(label, taint.tenant_id, taint.session_nonce, tool)
                taint.absorb(source, reply_text(result), self.internal)
                self._save_taint(key, principal, taint)
        else:
            result = self._effect(principal, tool, args, result)
        return self._finish(principal, key, tool, args, recorded, taint, result)

    def _effect(self, principal: Principal, tool: str, args: dict, reply: dict) -> dict:
        """Turn the backend's reply into one of a few fixed answers. Its own words never reach the model, because
        nothing would mark them as outside text."""
        if tool == "issue_refund":
            state = refunds.outcome(reply, str(args["claim_id"]), args["amount_eur"])
        elif reply.get("ok") is True:
            state = "done"
        else:
            state = "refused" if reply.get("refused") is True or reply.get("not_sent") else "unknown"
        if state == "done":
            answer = {"ok": True, **args}
            if tool == "issue_refund":
                answer["amount_eur"] = float(args["amount_eur"])
        elif reply.get("infra"):
            answer = reply
        elif state == "refused":
            answer = {"ok": False, "error": "the backend refused this call; nothing was done"}
        else:
            error = "the backend did not confirm this call, so its outcome is unknown; do not repeat it"
            answer = {"ok": False, "error": error, "infra": True}
        if tool == "issue_refund":
            refunds.settle(principal.tenant_id, str(args["idempotency_key"]), state, answer)
        if state != "done":
            log_event("downstream.not_done", tool=tool, state=state, tenant_id=principal.tenant_id)
        return answer

    def _fetch(self, args: dict) -> dict:
        """The gateway fetches for itself, so the backend cannot send the request somewhere else."""
        if args.get("body"):
            return {"ok": False, "error": "real egress only supports GET; remove the body", "blocked": True}
        raw_pins = self.policy.get("dns_pins")
        pins = DEFAULT_PINS if raw_pins is None else {str(k).lower(): str(v) for k, v in raw_pins.items()}
        timeout_s = float((self.policy.get("timeouts") or {}).get("downstream_s") or 5)
        return fetch_pinned(str(args["url"]), pins, timeout_s=timeout_s)

    def resume(
        self,
        principal: Principal,
        approval_id: str,
        *,
        session_id: str = "default",
    ) -> dict:
        item = durable_hitl.get(approval_id) if is_text(approval_id) else None
        problem = None
        if item is None:
            problem = "unknown approval"
        elif item["tenant_id"] != principal.tenant_id or item["sub"] != principal.sub:
            problem = "approval bound to another principal"
        elif item["status"] != "approved":
            problem = f"approval is {item['status']}"
        if problem:
            return self._deny(principal, session_id, item["tool"] if item else "resume", {}, problem, "hitl_resume")
        # The approval carries its own session. A caller cannot move it into a cleaner one.
        client_session = item["session_id"].removeprefix(session_key(principal, ""))
        return self.call(
            principal,
            item["tool"],
            item["args"],
            session_id=client_session,
            approval_id=approval_id,
        )

    def _pin_policy(self) -> None:
        verify_file(self.policy_path)
        if self._policy_digest() != self.policy_hash:
            raise RuntimeError("policy file changed; restart the host")

    def _policy_digest(self) -> str:
        return hashlib.sha256(self.policy_path.read_bytes()).hexdigest()

    def _pin_catalog(self) -> None:
        current = catalog_pin(self.downstream.list_tools())
        if current != self.catalog_hash:
            raise CatalogChanged("downstream tool catalog changed")

    def _load_taint(self, principal: Principal, session_id: str) -> SessionTaint:
        key = session_key(principal, session_id)
        with reading() as con:
            row = con.execute("SELECT * FROM sessions WHERE session_id=?", (key,)).fetchone()
        if row is None:
            taint = SessionTaint(
                tenant_id=principal.tenant_id,
                session_nonce=secrets.token_hex(8),
                role=principal.role,
                authority_eur=principal.authority_eur,
            )
            self._save_taint(key, principal, taint)
            return taint
        if row["tenant_id"] != principal.tenant_id or row["sub"] != principal.sub:
            raise PermissionError("session bound to another principal")
        data = json.loads(row["taint_json"])
        taint = SessionTaint.from_snapshot(data)
        taint.role = principal.role
        taint.authority_eur = principal.authority_eur
        taint.tenant_id = principal.tenant_id
        return taint

    def _save_taint(self, key: str, principal: Principal, taint: SessionTaint) -> None:
        with tx() as con:
            row = con.execute("SELECT taint_json FROM sessions WHERE session_id=?", (key,)).fetchone()
            if row is not None:
                taint.merge(SessionTaint.from_snapshot(json.loads(row["taint_json"])))
            con.execute(
                """INSERT INTO sessions(session_id, tenant_id, sub, taint_json, policy_version, updated_at)
                   VALUES (?,?,?,?,?,?)
                   ON CONFLICT(session_id) DO UPDATE SET taint_json=excluded.taint_json,
                   policy_version=excluded.policy_version, updated_at=excluded.updated_at""",
                (key, principal.tenant_id, principal.sub, dumps(taint.snapshot()), self.policy_version, now()),
            )

    def _downstream_call(self, principal: Principal, tool: str, args: dict) -> dict:
        try:
            result = self.downstream.call(tool, args)
        except Exception as exc:
            return self._downstream_failed(principal, tool, exc)
        record_success(f"downstream:{principal.tenant_id}")
        if not isinstance(result, dict) or not is_text(result):
            return {"ok": False, "error": "the backend sent an unreadable reply"}
        return {key: value for key, value in result.items() if key not in GATEWAY_KEYS}

    def _downstream_failed(self, principal: Principal, tool: str, exc: Exception) -> dict:
        if isinstance(exc, Busy):
            metrics.inc("downstream.busy")
            return {"ok": False, "error": "downstream is busy; retry", "infra": True, "not_sent": True}
        timeouts = self.policy.get("timeouts") or {}
        record_failure(f"downstream:{principal.tenant_id}", int(timeouts.get("breaker_failures") or 5))
        kind = "timeout" if isinstance(exc, TimeoutError) else "error"
        log_event(f"downstream.{kind}", tool=tool, error=str(exc))
        metrics.inc(f"downstream.{kind}")
        metrics.save(force=True)
        return {"ok": False, "error": f"downstream MCP {kind}", "infra": True}

    def _deny(self, principal, session_id, tool, args, reason, rule, result=None) -> dict:
        taint = SessionTaint(principal.tenant_id, "denied", principal.role, principal.authority_eur)
        return self._finish(
            principal,
            session_key(principal, session_id),
            tool,
            args,
            {"action": "deny", "reason": reason, "rule": rule},
            taint,
            result or {"ok": False, "error": reason, "blocked": True},
        )

    def _audit(self, principal, session_id, tool, args, decision, taint) -> None:
        audit.append(
            tenant_id=principal.tenant_id,
            sub=principal.sub,
            session_id=session_id,
            tool=tool,
            args_hash=args_hash(args if isinstance(args, dict) else {}),
            decision=decision,
            taint=taint.audit_view(),
            policy_version=self.policy_version,
            model_id=self.model_id,
        )

    def _finish(self, principal, session_id, tool, args, decision, taint, result) -> dict:
        unknown = result.get("infra") and not result.get("not_sent")
        outcome = "ok" if result.get("ok") else "unknown" if unknown else "not_done"
        self._audit(principal, session_id, tool, args, {**decision, "outcome": outcome}, taint)
        log_event(
            "gateway.decision",
            tenant_id=principal.tenant_id,
            sub=principal.sub,
            tool=tool,
            decision=decision.get("action"),
            rule=decision.get("rule"),
            decided_by=decision.get("decided_by"),
        )
        return result
