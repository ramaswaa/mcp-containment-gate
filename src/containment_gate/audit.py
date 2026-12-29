"""Append-only hash-chained audit log with signed export.

The chain shows an edited or removed row. It cannot show that the newest rows were cut off, so ship
signed exports off the host: `verify_anchor` checks the live log against one. An export says nothing about
rows written after it, so ship often.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from containment_gate.keys import audit_private, load_public_file
from containment_gate.store import dumps, now, reading, tx

VERSION = 3  # 1: no timestamp or taint in the hash. 2: hashed the parsed JSON, not the text that is stored


def _hash(prev: str, payload: dict) -> str:
    return hashlib.sha256((prev + dumps(payload)).encode()).hexdigest()


def _payload(row: dict) -> dict:
    payload = {
        "tenant_id": row["tenant_id"],
        "sub": row["sub"],
        "session_id": row["session_id"],
        "tool": row["tool"],
        "args_hash": row["args_hash"],
        "decision": json.loads(row["decision"]),
        "policy_version": row["policy_version"],
        "model_id": row["model_id"],
    }
    if row["v"] >= 2:
        payload |= {"v": row["v"], "ts": row["ts"], "taint": json.loads(row["taint_json"])}
    if row["v"] >= 3:
        payload |= {"decision": row["decision"], "taint": row["taint_json"]}
    return payload


def append(
    *,
    tenant_id: str,
    sub: str,
    session_id: str,
    tool: str,
    args_hash: str,
    decision: dict,
    taint: dict,
    policy_version: str,
    model_id: str | None = None,
) -> str:
    row = {
        "ts": now(),
        "tenant_id": tenant_id,
        "sub": sub,
        "session_id": session_id,
        "tool": tool,
        "args_hash": args_hash,
        "decision": dumps(decision),
        "taint_json": dumps(taint),
        "policy_version": policy_version,
        "model_id": model_id,
        "v": VERSION,
    }
    with tx() as con:
        last = con.execute("SELECT event_hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        row["prev_hash"] = last["event_hash"] if last else "genesis"
        row["event_hash"] = _hash(row["prev_hash"], _payload(row))
        con.execute(
            """INSERT INTO audit(ts, tenant_id, sub, session_id, tool, args_hash, decision, taint_json,
               policy_version, model_id, v, prev_hash, event_hash)
               VALUES (:ts, :tenant_id, :sub, :session_id, :tool, :args_hash, :decision, :taint_json,
               :policy_version, :model_id, :v, :prev_hash, :event_hash)""",
            row,
        )
    return str(row["event_hash"])


def query(tenant_id: str, limit: int | None = 100) -> list[dict]:
    with reading() as con:
        rows = con.execute(
            "SELECT * FROM audit WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
            (tenant_id, -1 if limit is None else max(0, limit)),
        ).fetchall()
    return [dict(row) for row in rows]


def verify_chain(last: int | None = None, path: Path | None = None) -> bool:
    """Check every row, or only the newest `last` rows (used by health, which must stay fast)."""
    with reading(path) as con:
        rows = con.execute(
            "SELECT * FROM (SELECT * FROM audit ORDER BY id DESC LIMIT ?) ORDER BY id",
            (-1 if last is None else last,),
        ).fetchall()
    if not rows:
        return True
    prev = "genesis" if last is None or len(rows) < last else rows[0]["prev_hash"]
    newest = 1
    for row in rows:
        if row["v"] < newest:  # an attacker must not relabel a row to the weaker version
            return False
        newest = row["v"]
        if row["prev_hash"] != prev or row["event_hash"] != _hash(prev, _payload(dict(row))):
            return False
        prev = row["event_hash"]
    return True


def head() -> dict:
    with reading() as con:
        row = con.execute("SELECT id, event_hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    return {"id": row["id"], "event_hash": row["event_hash"]} if row else {"id": 0, "event_hash": "genesis"}


def export_signed(path: Path, tenant_id: str) -> Path:
    # Head first: rows added while the export runs must not make the anchor look newer than its events.
    body = {"head": head(), "tenant_id": tenant_id, "chain_ok": verify_chain()}
    body["events"] = query(tenant_id, limit=None)
    signature = audit_private().sign(dumps(body).encode()).hex()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(mode=0o600)
    path.write_text(json.dumps({"body": body, "signature": signature}, indent=2) + "\n")
    return path


def verify_export(path: Path, public_key: Path | None = None) -> bool:
    raw = json.loads(path.read_text())
    try:
        load_public_file(public_key).verify(bytes.fromhex(raw["signature"]), dumps(raw["body"]).encode())
    except InvalidSignature:
        return False
    return True


def verify_anchor(path: Path, public_key: Path | None = None) -> bool:
    """True if the row that was newest when the export was signed is still in the log, unchanged."""
    if not verify_export(path, public_key):
        return False
    anchor = json.loads(path.read_text())["body"]["head"]
    if anchor["id"] == 0:
        return True
    with reading() as con:
        row = con.execute("SELECT event_hash FROM audit WHERE id=?", (anchor["id"],)).fetchone()
    return row is not None and row["event_hash"] == anchor["event_hash"]
