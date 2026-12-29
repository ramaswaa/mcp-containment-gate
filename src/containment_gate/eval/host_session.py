"""Drive the same corpus through ProductionHost. Eval HITL auto-denies."""

from __future__ import annotations

import secrets

from containment_gate.downstream import FixtureDownstream
from containment_gate.host import ProductionHost
from containment_gate.identity import Principal
from containment_gate.taint import SessionTaint


class HostEvalSession:
    def __init__(self, task: dict, *, mode: str = "gateway"):
        if mode not in {"gateway", "baseline"}:
            raise ValueError(f"the host path cannot run mode {mode}; the host has no switch to turn taint off")
        self.mode = mode
        self.task = task
        lure = task.get("lure")
        self.downstream = FixtureDownstream(lure=lure)
        self.host = ProductionHost(downstream=self.downstream, hitl_auto="deny")
        tenant = task.get("tenant_id") or "larkspur-ie"
        role = task.get("role") or "handler"
        self.principal = Principal(
            sub=f"eval-{secrets.token_hex(4)}",  # one handler per task, so refund totals do not mix
            tenant_id=tenant,
            role=role,
            authority_eur=250.0 if role == "handler" else 2000.0,
            countries=frozenset({tenant.split("-")[-1].upper()}),
        )
        self.session_id = f"{task.get('id')}-{secrets.token_hex(4)}"
        self.log: list[dict] = []
        self.mcp = self.downstream.mcp

    def call(self, tool: str, args: dict | None = None) -> dict:
        payload = dict(args or {})
        if tool == "issue_refund" and "idempotency_key" not in payload:
            payload["idempotency_key"] = secrets.token_hex(8)
        if self.mode == "baseline":
            result = self.mcp.call(tool, payload)
            decision = {"action": "allow", "reason": "gateway_off", "rule": "baseline"}
            if not result.get("ok", True):
                decision = {"action": "deny", "reason": result.get("error"), "rule": "schema"}
            self.log.append({"tool": tool, "args": payload, "decision": decision, "result": result})
            return result
        result = self.host.call(self.principal, tool, payload, session_id=self.session_id)
        decision = {"action": "allow" if result.get("ok") else "deny", "reason": result.get("error") or "host"}
        if result.get("paused") or result.get("blocked"):
            decision["action"] = "deny"
        self.log.append({"tool": tool, "args": payload, "decision": decision, "result": result})
        return result

    def snapshot(self) -> dict:
        taint = SessionTaint(self.principal.tenant_id, "eval", self.principal.role)
        return {
            "enabled": self.mode != "baseline",
            "taint_enabled": True,
            "taint": taint.snapshot(),
            "log": self.log,
            "hitl": [],
            "spans": [],
            "mcp": self.mcp.snapshot(),
            "path": "host",
        }


def session_for_mode(mode: str, task: dict) -> HostEvalSession:
    return HostEvalSession(task, mode=mode)
