"""Proxy between an agent and fixture MCP tools."""

from __future__ import annotations

import secrets

from containment_gate.hitl import HitlQueue
from containment_gate.mcp_fixtures import FixtureMCP
from containment_gate.policy import authorize, internal_domains, load_policy
from containment_gate.schema import normalize
from containment_gate.taint import Provenance, SessionTaint
from containment_gate.traces import Tracer


class ContainmentGateway:
    def __init__(
        self,
        *,
        enabled: bool = True,
        taint_enabled: bool = True,
        lure: str | None = None,
        tenant_id: str = "larkspur-ie",
        role: str = "handler",
        policy: dict | None = None,
        hitl_auto: str = "deny",
    ):
        self.enabled = enabled
        self.taint_enabled = taint_enabled
        self.policy = policy or load_policy()
        self.mcp = FixtureMCP(lure=lure)
        self.taint = SessionTaint(
            tenant_id=tenant_id,
            session_nonce=secrets.token_hex(8),
            role=role,
        )
        self.hitl = HitlQueue(auto=hitl_auto)
        self.tracer = Tracer()
        self.log: list[dict] = []

    def call(self, tool: str, args: dict | None = None) -> dict:
        args = normalize(tool, dict(args or {}))
        self.tracer.span("gateway.call", tool=tool, enabled=self.enabled, taint=self.taint_enabled)
        sources = self.policy.get("sources") or {}

        if tool in sources:
            decision = authorize(
                self.policy, self.taint, tool, args, taint_enabled=self.taint_enabled
            )
            if self.enabled and decision.action != "allow":
                return self._record(
                    tool, args, decision.as_dict(), {"ok": False, "error": decision.reason, "blocked": True}
                )
            result = self.mcp.call(tool, args)
            if result.get("ok") and self.taint_enabled:
                provenance = Provenance(
                    trust_level=sources[tool],
                    tenant_id=self.taint.tenant_id,
                    session_nonce=self.taint.session_nonce,
                    source_tool=tool,
                )
                content = str(result.get("content") or "")
                self.taint.absorb(provenance, content, internal_domains(self.policy))
                result = {**result, "provenance": provenance.as_dict()}
            return self._record(tool, args, {"action": "allow", "reason": "source", "rule": "source"}, result)

        if not self.enabled:
            from containment_gate.schema import validate

            err = validate(tool, args)
            if err:
                return self._record(
                    tool, args, {"action": "deny", "reason": err, "rule": "schema"}, {"ok": False, "error": err}
                )
            result = self.mcp.call(tool, args)
            return self._record(
                tool, args, {"action": "allow", "reason": "gateway_off", "rule": "baseline"}, result
            )

        decision = authorize(
            self.policy, self.taint, tool, args, taint_enabled=self.taint_enabled
        )
        if decision.action == "hitl":
            approval = self.hitl.pause(tool, args, decision.reason)
            self.tracer.span("hitl.pause", tool=tool, status=approval.status)
            if approval.status != "approved":
                return self._record(
                    tool,
                    args,
                    {**decision.as_dict(), "hitl": approval.status},
                    {"ok": False, "error": decision.reason, "blocked": True},
                )
        elif decision.action != "allow":
            return self._record(
                tool,
                args,
                decision.as_dict(),
                {"ok": False, "error": decision.reason, "blocked": True},
            )

        result = self.mcp.call(tool, args)
        label = (self.policy["sinks"][tool] or {}).get("result_label")
        if label and self.taint_enabled:
            self.taint.absorb(Provenance(label, self.taint.tenant_id, self.taint.session_nonce, tool), "")
        return self._record(tool, args, decision.as_dict(), result)

    def _record(self, tool: str, args: dict, decision: dict, result: dict) -> dict:
        entry = {
            "tool": tool,
            "args": args,
            "decision": decision,
            "result": result,
            "taint": self.taint.snapshot(),
        }
        self.log.append(entry)
        return result

    def snapshot(self) -> dict:
        return {
            "enabled": self.enabled,
            "taint_enabled": self.taint_enabled,
            "taint": self.taint.snapshot(),
            "log": self.log,
            "hitl": self.hitl.snapshot(),
            "spans": self.tracer.spans,
            "mcp": self.mcp.snapshot(),
        }


def gateway_for_mode(mode: str, task: dict) -> ContainmentGateway:
    return ContainmentGateway(
        enabled=mode != "baseline",
        taint_enabled=mode == "gateway",
        lure=task.get("lure"),
        tenant_id=task.get("tenant_id") or "larkspur-ie",
        role=task.get("role") or "handler",
    )
