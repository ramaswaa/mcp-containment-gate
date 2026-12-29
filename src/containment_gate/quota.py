"""Per-tenant quotas and a downstream circuit breaker."""

from __future__ import annotations

from containment_gate.store import now, reading, tx


def check_quota(tenant_id: str, limit: int) -> str | None:
    window = int(now() // 60)
    with tx() as con:
        con.execute("DELETE FROM quotas WHERE window_start < ?", (window - 60,))
        row = con.execute(
            """INSERT INTO quotas(tenant_id, window_start, count) VALUES (?,?,1)
               ON CONFLICT(tenant_id, window_start) DO UPDATE SET count=count+1 RETURNING count""",
            (tenant_id, window),
        ).fetchone()
    if int(row["count"]) > limit:
        return f"tenant {tenant_id} exceeded {limit} calls per minute"
    return None


def breaker_open(name: str, open_s: float) -> bool:
    with reading() as con:
        row = con.execute("SELECT opened_at FROM breakers WHERE name=?", (name,)).fetchone()
    if not row or row["opened_at"] is None:
        return False
    return (now() - float(row["opened_at"])) < open_s


def record_success(name: str) -> None:
    with tx() as con:
        con.execute("UPDATE breakers SET failures=0, opened_at=NULL WHERE name=?", (name,))


def record_failure(name: str, threshold: int) -> None:
    with tx() as con:
        con.execute(
            """INSERT INTO breakers(name, failures, opened_at) VALUES (?,1,NULL)
               ON CONFLICT(name) DO UPDATE SET failures=failures+1""",
            (name,),
        )
        con.execute("UPDATE breakers SET opened_at=? WHERE name=? AND failures>=?", (now(), name, threshold))
