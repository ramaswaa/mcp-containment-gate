"""In-process metrics for SLO reports."""

from __future__ import annotations

import json
import threading
import time
from collections import defaultdict, deque

from containment_gate.store import now, reading, tx

_LOCK = threading.Lock()
# Bounded, so a long-running host does not grow without limit.
_LATENCIES: deque[float] = deque(maxlen=10_000)
_COUNTS: dict[str, int] = defaultdict(int)


def observe_decision(latency_s: float, decision: str) -> None:
    with _LOCK:
        _LATENCIES.append(latency_s)
        _COUNTS["decisions"] += 1
        _COUNTS[f"decision.{decision}"] += 1


def inc(name: str, n: int = 1) -> None:
    with _LOCK:
        _COUNTS[name] += n


def snapshot() -> dict:
    with _LOCK:
        values = sorted(_LATENCIES)
        p95 = None
        if values:
            idx = min(len(values) - 1, int(round(0.95 * (len(values) - 1))))
            p95 = values[idx]
        return {
            "counts": dict(_COUNTS),
            "decision_p95_ms": None if p95 is None else round(p95 * 1000, 2),
            "decision_n": len(values),
        }


_SAVE_EVERY_S = 10.0
_last_save = float("-inf")


def save(*, force: bool = False) -> None:
    """Keep a copy in the database, so `containment-gate alerts` can see the running host from its own process."""
    global _last_save
    with _LOCK:
        if not force and time.monotonic() - _last_save < _SAVE_EVERY_S:
            return
        _last_save = time.monotonic()
    with tx() as con:
        con.execute("INSERT OR REPLACE INTO host_metrics(id, ts, snapshot_json) VALUES (1,?,?)",
                    (now(), json.dumps(snapshot())))


def stored(max_age_s: float = 3600) -> dict:
    with reading() as con:
        row = con.execute("SELECT ts, snapshot_json FROM host_metrics WHERE id=1").fetchone()
    return json.loads(row["snapshot_json"]) if row and now() - row["ts"] <= max_age_s else {}


def reset() -> None:
    with _LOCK:
        _LATENCIES.clear()
        _COUNTS.clear()


class Timer:
    def __enter__(self):
        self.start = time.perf_counter()
        return self

    def __exit__(self, *exc):
        self.elapsed = time.perf_counter() - self.start
        return False
