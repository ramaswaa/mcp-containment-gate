"""Backup, restore, off-box audit ship, and local alerts."""

from __future__ import annotations

import json
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

from containment_gate import audit
from containment_gate.metrics import stored
from containment_gate.store import db_path, dumps, forget, home, migrate, now, reading, tx


def _copy(src: Path, dest: Path) -> None:
    """SQLite's own backup. A plain file copy misses rows that are still in the write-ahead log."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.unlink(missing_ok=True)
    dest.touch(mode=0o600)
    with closing(sqlite3.connect(src)) as source, closing(sqlite3.connect(dest)) as target:
        source.backup(target)


def backup(dest: Path) -> Path:
    migrate()
    partial = dest.with_name(dest.name + ".partial")
    _copy(db_path(), partial)
    partial.replace(dest)
    return dest


def _remove(path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        path.with_name(path.name + suffix).unlink(missing_ok=True)


def _carry_over(staged: Path, live: Path) -> None:
    """What happened after the backup still happened: money that was paid, tokens that were revoked, and
    sessions that read outside content."""
    with reading(live) as old, reading(staged) as new:
        new.execute("BEGIN IMMEDIATE")
        for table in ("revoked_tokens", "idempotency", "sessions"):
            for row in old.execute(f"SELECT * FROM {table}"):  # noqa: S608 (fixed names)
                names = row.keys()
                marks = ",".join("?" * len(names))
                insert = f"INSERT OR REPLACE INTO {table}({','.join(names)}) VALUES ({marks})"  # noqa: S608
                new.execute(insert, tuple(row))
        new.execute("COMMIT")


def restore(src: Path, *, previous_lost: bool = False) -> Path:
    """Stop the host first. The backup is checked before it replaces anything, and the old file is kept.

    Payments, revocations and session labels are carried over from the database that is replaced. If that
    database is gone or damaged, they cannot be, and the caller must say so with `previous_lost`.
    """
    if not src.exists():
        raise FileNotFoundError(src)
    target = db_path()
    staged = target.with_name(target.name + ".restoring")
    try:
        _remove(staged)
        _copy(src, staged)
        with closing(sqlite3.connect(staged)) as con:
            if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("backup file is damaged")
        forget(staged)
        migrate(staged)
        if not audit.verify_chain(path=staged):
            raise RuntimeError("the audit chain in the backup failed verification; nothing was replaced")
    except sqlite3.DatabaseError as exc:
        _remove(staged)
        raise RuntimeError("backup file is damaged") from exc
    except RuntimeError:
        _remove(staged)
        raise
    carried = False
    if not previous_lost:
        try:
            if not target.exists():
                raise sqlite3.DatabaseError("no current database")
            _carry_over(staged, target)
            carried = True
        except sqlite3.DatabaseError as exc:
            _remove(staged)
            raise RuntimeError(
                "refunds and revocations since the backup cannot be read from the current database; "
                "see the runbook, then use --previous-lost"
            ) from exc
    with reading(staged) as con:
        con.execute("UPDATE hitl SET status='expired' WHERE status IN ('pending','approved')")
        con.execute("DELETE FROM breakers")
        tenants = [row[0] for row in con.execute("SELECT DISTINCT tenant_id FROM audit")] or ["-"]
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.execute("PRAGMA journal_mode=DELETE")
    if target.exists():
        previous = target.with_name(f"{target.name}.before-restore-{int(now())}")
        try:
            _copy(target, previous)
        except sqlite3.DatabaseError:
            shutil.copyfile(target, previous)  # damaged, but still evidence
            previous.chmod(0o600)
    _remove(target)
    staged.replace(target)
    _remove(staged)
    forget(target)
    migrate()
    for tenant in tenants:
        audit.append(
            tenant_id=tenant, sub="operator", session_id="operator", tool="restore", args_hash="-",
            decision={"action": "restored", "rule": "restore", "newer_state_carried_over": carried},
            taint={}, policy_version="-",
        )
    return target


def scrub(days: float) -> dict:
    """Remove personal data from old rows. Taint labels stay, so an old session does not become trusted again."""
    if days < 1:
        raise ValueError("days must be at least 1")
    cutoff = now() - days * 86400
    sessions = 0
    with tx() as con:
        rows = con.execute("SELECT session_id, taint_json FROM sessions WHERE updated_at<?", (cutoff,)).fetchall()
        for row in rows:
            taint = json.loads(row["taint_json"])
            if taint.get("pii_values") or taint.get("canaries"):
                taint["labels"] = sorted(set(taint["labels"]) | {"pii_restricted"})
                taint["pii_values"], taint["canaries"] = [], []
                con.execute("UPDATE sessions SET taint_json=? WHERE session_id=?", (dumps(taint), row["session_id"]))
                sessions += 1
        approvals = con.execute(
            "UPDATE hitl SET args_json='{}' WHERE expires_at<? AND args_json<>'{}'", (cutoff,)
        ).rowcount
    with reading() as con:  # old copies of the rows stay in free pages and in the log until this runs
        con.execute("VACUUM")
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return {"sessions_scrubbed": sessions, "approvals_scrubbed": approvals}


def ship_audit(dest: Path, tenant_id: str) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    return audit.export_signed(dest, tenant_id)


def alerts(health: dict) -> dict:
    findings = []
    if not health.get("policy_ok"):
        findings.append({"severity": "critical", "alert": "policy_verify_failed"})
    if not health.get("downstream_ok"):
        findings.append({"severity": "critical", "alert": "downstream_unhealthy"})
    if not health.get("audit_chain_ok"):
        findings.append({"severity": "critical", "alert": "audit_chain_broken"})
    metrics = health.get("metrics") or {}
    if not metrics.get("counts"):  # a separate process has seen no calls; read what the host saved
        metrics = stored()
    timeouts = int((metrics.get("counts") or {}).get("downstream.timeout") or 0)
    if timeouts:
        findings.append({"severity": "warning", "alert": "downstream_timeouts", "count": timeouts})
    p95 = metrics.get("decision_p95_ms")
    if p95 is not None and p95 >= 200:
        findings.append({"severity": "warning", "alert": "decision_p95", "value": p95})
    payload = {
        "ok": not any(item["severity"] == "critical" for item in findings),
        "findings": findings,
        "home": str(home()),
        "note": "Local host alerts. Not a pager integration.",
    }
    return payload


def write_alerts(path: Path, health: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(alerts(health), indent=2) + "\n")
    return path
