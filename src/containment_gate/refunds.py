"""Refund ledger: one payout per key, and a rolling total per handler.

A key is reserved before money moves. If the payout times out nobody knows whether it was paid, so the key
stays `unknown` and every retry is refused until an operator settles it with `containment-gate refund-resolve`.
"""

from __future__ import annotations

import hashlib
import json

from containment_gate.identity import Principal
from containment_gate.store import dumps, now, reading, tx


def cents(amount) -> int:
    return round(float(amount) * 100)


def downstream_key(tenant_id: str, key: str) -> str:
    """What the payout system sees. Two tenants may pick the same key, and a shared backend must not mix them up."""
    return hashlib.sha256(f"{tenant_id}\0{key}".encode()).hexdigest()


def outcome(reply: dict, claim_id: str, amount) -> str:
    """done, refused or unknown. Only a clear yes or a clear no counts: an error after paying looks like an error."""
    if reply.get("not_sent") is True:
        return "refused"
    if reply.get("ok") is False and reply.get("refused") is True:
        return "refused"
    if reply.get("ok") is not True:
        return "unknown"
    try:
        same = reply.get("claim_id", claim_id) == claim_id and cents(reply.get("amount_eur", amount)) == cents(amount)
    except (TypeError, ValueError, OverflowError):
        same = False
    return "done" if same else "unknown"


def _refused(error: str) -> dict:
    return {"ok": False, "error": error, "blocked": True}


def _replay(row, principal: Principal, digest: str) -> dict:
    if row["sub"] and row["sub"] != principal.sub:
        return _refused("idempotency key bound to another principal")
    if row["args_hash"] and row["args_hash"] != digest:
        return _refused("idempotency key reused with different arguments")
    if row["state"] == "pending":
        return _refused("a refund with this key is already running")
    if row["state"] == "unknown":
        return _refused("the outcome of this refund is unknown; an operator must resolve it")
    return json.loads(row["response_json"])


def lookup(principal: Principal, key: str, digest: str) -> dict | None:
    with reading() as con:
        row = con.execute(
            "SELECT * FROM idempotency WHERE tenant_id=? AND key=?", (principal.tenant_id, key)
        ).fetchone()
    return None if row is None else _replay(row, principal, digest)


def _spent(con, principal: Principal, window_s: float) -> int:
    row = con.execute(
        "SELECT COALESCE(SUM(amount_cents),0) AS total FROM idempotency WHERE tenant_id=? AND sub=? AND created_at>?",
        (principal.tenant_id, principal.sub, now() - window_s),
    ).fetchone()
    return int(row["total"])


def over_total(principal: Principal, amount, cap: float, window_s: float) -> bool:
    with reading() as con:
        return _spent(con, principal, window_s) + cents(amount) > cents(cap)


def reserve(
    principal: Principal, key: str, digest: str, amount, *, cap: float, window_s: float, approved: bool
) -> dict | None:
    """Claim the key and the budget in one transaction. None means go; a dict is the answer to return."""
    with tx() as con:
        row = con.execute(
            "SELECT * FROM idempotency WHERE tenant_id=? AND key=?", (principal.tenant_id, key)
        ).fetchone()
        if row is not None:
            return _replay(row, principal, digest)
        if not approved and _spent(con, principal, window_s) + cents(amount) > cents(cap):
            return _refused("rolling refund total reached; retry to request approval")
        con.execute(
            """INSERT INTO idempotency(tenant_id, sub, key, args_hash, response_json, created_at, state, amount_cents)
               VALUES (?,?,?,?,?,?,?,?)""",
            (principal.tenant_id, principal.sub, key, digest, "{}", now(), "pending", cents(amount)),
        )
    return None


def settle(tenant_id: str, key: str, state: str, response: dict) -> None:
    with tx() as con:
        if state == "done":
            con.execute(
                "UPDATE idempotency SET state='done', response_json=? WHERE tenant_id=? AND key=?",
                (dumps(response), tenant_id, key),
            )
        elif state == "unknown":
            con.execute("UPDATE idempotency SET state='unknown' WHERE tenant_id=? AND key=?", (tenant_id, key))
        else:  # refused: nothing was paid, so the key may be used again
            con.execute("DELETE FROM idempotency WHERE tenant_id=? AND key=?", (tenant_id, key))


def unresolved(tenant_id: str) -> list[dict]:
    """`pending` rows count too: a crash between reserve and settle leaves one behind."""
    with reading() as con:
        rows = con.execute(
            """SELECT key, sub, state, amount_cents, created_at FROM idempotency
               WHERE tenant_id=? AND state IN ('pending','unknown') ORDER BY created_at""",
            (tenant_id,),
        ).fetchall()
    return [{**dict(row), "downstream_key": downstream_key(tenant_id, row["key"])} for row in rows]


def resolve(tenant_id: str, key: str, *, paid: bool) -> None:
    with tx() as con:
        row = con.execute(
            "SELECT state, amount_cents FROM idempotency WHERE tenant_id=? AND key=?", (tenant_id, key)
        ).fetchone()
        if row is None or row["state"] not in {"pending", "unknown"}:
            raise ValueError("no unresolved refund with this key")
        if paid:
            response = {"ok": True, "amount_eur": row["amount_cents"] / 100, "resolved_by_operator": True}
            con.execute(
                "UPDATE idempotency SET state='done', response_json=? WHERE tenant_id=? AND key=?",
                (dumps(response), tenant_id, key),
            )
        else:
            con.execute("DELETE FROM idempotency WHERE tenant_id=? AND key=?", (tenant_id, key))
