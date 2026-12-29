"""Durable HITL. Eval still uses the in-memory auto-deny queue."""

from __future__ import annotations

import json
import uuid

from containment_gate import audit
from containment_gate.identity import Principal
from containment_gate.store import dumps, now, reading, tx

OPEN_PER_HANDLER = 20


def pause(
    *,
    session_id: str,
    principal: Principal,
    tool: str,
    args: dict,
    reason: str,
    ttl_s: float,
) -> dict:
    approval_id = uuid.uuid4().hex
    created = now()
    with tx() as con:
        waiting = con.execute(
            "SELECT COUNT(*) FROM hitl WHERE tenant_id=? AND sub=? AND status='pending' AND expires_at>?",
            (principal.tenant_id, principal.sub, created),
        ).fetchone()[0]
        if waiting >= OPEN_PER_HANDLER:  # one handler must not bury everyone else's requests
            raise PermissionError("too many approval requests are waiting; try again after some are decided")
        con.execute(
            """INSERT INTO hitl(approval_id, session_id, tenant_id, sub, tool, args_json, reason,
               status, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (approval_id, session_id, principal.tenant_id, principal.sub, tool, dumps(args), reason,
             "pending", created, created + ttl_s),
        )
    return {
        "approval_id": approval_id,
        "status": "pending",
        "tool": tool,
        "reason": reason,
        "expires_at": created + ttl_s,
    }


def _item(row) -> dict:
    """An approval nobody used in time is expired, whether or not someone had approved it."""
    item = dict(row)
    if item["status"] in {"pending", "approved"} and now() > float(item["expires_at"]):
        item["status"] = "expired"
    item["args"] = json.loads(item["args_json"])
    return item


def get(approval_id: str) -> dict | None:
    with reading() as con:
        row = con.execute("SELECT * FROM hitl WHERE approval_id=?", (approval_id,)).fetchone()
    return None if row is None else _item(row)


def pending(approver: Principal, limit: int = 100, offset: int = 0) -> list[dict]:
    """What an approver needs to see before deciding: the exact tool and arguments."""
    if not approver.can_approve_hitl():
        raise PermissionError("approver role cannot see the HITL queue")
    with reading() as con:
        rows = con.execute(
            """SELECT * FROM hitl WHERE tenant_id=? AND status='pending' AND expires_at>? AND sub<>?
               ORDER BY created_at, approval_id LIMIT ? OFFSET ?""",
            (approver.tenant_id, now(), approver.sub, limit, offset),
        ).fetchall()
    keys = ("approval_id", "sub", "tool", "args", "reason", "created_at", "expires_at")
    return [{key: item[key] for key in keys} for item in map(_item, rows)]


def _check(item: dict | None, approver: Principal, approve: bool) -> dict:
    if item is None or item["tenant_id"] != approver.tenant_id:
        raise PermissionError("unknown approval")
    if approver.sub == item["sub"]:
        raise PermissionError("self-approval is forbidden")
    if not approver.can_approve_hitl():
        raise PermissionError("approver role cannot decide HITL")
    if item["status"] != "pending":
        raise PermissionError(f"approval is {item['status']}")
    if approve and item["tool"] == "issue_refund":
        amount = float(item["args"]["amount_eur"])
        if amount > approver.authority_eur:
            raise PermissionError(f"approver authority {approver.authority_eur} is below the refund {amount}")
    return item


def _record(item: dict, approver: Principal, decision: dict) -> None:
    audit.append(
        tenant_id=approver.tenant_id,
        sub=approver.sub,
        session_id=item["session_id"],
        tool=item["tool"],
        args_hash="-",
        decision=decision,
        taint={},
        policy_version="-",
    )


def decide(approval_id: str, approver: Principal, *, approve: bool) -> dict:
    item = get(approval_id)
    try:
        _check(item, approver, approve)
    except PermissionError as exc:
        if item is not None and item["tenant_id"] == approver.tenant_id:
            refused = {"action": "deny", "rule": "hitl_decision", "reason": str(exc)}
            _record(item, approver, {**refused, "approval_id": approval_id, "requested_by": item["sub"]})
        raise
    status = "approved" if approve else "denied"
    with tx() as con:
        changed = con.execute(
            """UPDATE hitl SET status=?, decided_by=?, decided_at=?
               WHERE approval_id=? AND status='pending' AND expires_at>?""",
            (status, approver.sub, now(), approval_id, now()),
        ).rowcount
    if changed != 1:
        raise PermissionError("approval is no longer pending")
    made = {"action": status, "rule": "hitl_decision", "approval_id": approval_id, "requested_by": item["sub"]}
    _record(item, approver, made)
    item["status"] = status
    item["decided_by"] = approver.sub
    return item


def consume_approved(approval_id: str, principal: Principal, tool: str, args: dict, *, session_id: str) -> dict:
    item = get(approval_id)
    if item is None or item["tenant_id"] != principal.tenant_id or item["sub"] != principal.sub:
        raise PermissionError("unknown approval, or bound to another principal")
    if item["session_id"] != session_id:
        raise PermissionError("approval is bound to another session")
    if item["status"] != "approved":
        raise PermissionError(f"approval is {item['status']}")
    if item["tool"] != tool or item["args"] != args:
        raise PermissionError("approval is bound to a different tool or args")
    with tx() as con:
        changed = con.execute(
            "UPDATE hitl SET status='consumed' WHERE approval_id=? AND status='approved' AND expires_at>?",
            (approval_id, now()),
        ).rowcount
    if changed != 1:
        raise PermissionError("approval is no longer approved")
    item["status"] = "consumed"
    return item
