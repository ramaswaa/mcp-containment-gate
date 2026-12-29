"""SQLite WAL store for sessions, HITL, audit, quotas and idempotency."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
  session_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  sub TEXT NOT NULL,
  taint_json TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS hitl (
  approval_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  sub TEXT NOT NULL,
  tool TEXT NOT NULL,
  args_json TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  decided_by TEXT,
  decided_at REAL
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  tenant_id TEXT NOT NULL,
  sub TEXT NOT NULL,
  session_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  args_hash TEXT NOT NULL,
  decision TEXT NOT NULL,
  taint_json TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  model_id TEXT,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS quotas (
  tenant_id TEXT NOT NULL,
  window_start REAL NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, window_start)
);
CREATE TABLE IF NOT EXISTS idempotency (
  tenant_id TEXT NOT NULL,
  sub TEXT NOT NULL DEFAULT '',
  key TEXT NOT NULL,
  args_hash TEXT NOT NULL DEFAULT '',
  response_json TEXT NOT NULL,
  created_at REAL NOT NULL,
  PRIMARY KEY (tenant_id, key)
);
CREATE TABLE IF NOT EXISTS breakers (
  name TEXT PRIMARY KEY,
  failures INTEGER NOT NULL,
  opened_at REAL
);
CREATE TABLE IF NOT EXISTS revoked_tokens (
  jti TEXT PRIMARY KEY,
  revoked_at REAL NOT NULL,
  reason TEXT
);
CREATE TABLE IF NOT EXISTS host_metrics (
  id INTEGER PRIMARY KEY CHECK (id=1),
  ts REAL NOT NULL,
  snapshot_json TEXT NOT NULL
);
"""


_READY: set[str] = set()
_INIT = threading.Lock()
BUSY_S = 10.0

# Columns added after the first release: table -> {column: definition}.
ADDED = {
    "idempotency": {
        "sub": "TEXT NOT NULL DEFAULT ''",
        "args_hash": "TEXT NOT NULL DEFAULT ''",
        "state": "TEXT NOT NULL DEFAULT 'done'",
        "amount_cents": "INTEGER NOT NULL DEFAULT 0",
    },
    "audit": {"v": "INTEGER NOT NULL DEFAULT 1"},
}


def home() -> Path:
    root = Path(os.environ.get("CONTAINMENT_HOME", Path.cwd() / "var"))
    region = os.environ.get("CONTAINMENT_REGION", "").strip().lower()
    if region:
        root = root / region
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    return root


def db_path() -> Path:
    return home() / "containment.sqlite3"


def _ensure_columns(con: sqlite3.Connection) -> None:
    for table, columns in ADDED.items():
        have = {row[1] for row in con.execute(f"PRAGMA table_info({table})")}
        for name, definition in columns.items():
            if name not in have:
                con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


def _prepare(target: Path) -> None:
    # Session rows hold personal data, so only the service account may read the file.
    target.touch(mode=0o600)
    target.chmod(0o600)
    deadline = time.monotonic() + BUSY_S
    while True:
        con = sqlite3.connect(str(target), timeout=BUSY_S, isolation_level=None)
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("BEGIN IMMEDIATE")
            for statement in SCHEMA.split(";"):
                con.execute(statement)
            _ensure_columns(con)
            con.execute("COMMIT")
            _READY.add(str(target))
            return
        except sqlite3.OperationalError:
            # SQLite does not wait on the switch to WAL, so another process starting up can win here.
            if time.monotonic() > deadline:
                raise
            time.sleep(0.05)
        finally:
            con.close()


def connect(path: Path | None = None) -> sqlite3.Connection:
    target = Path(path or db_path())
    if str(target) not in _READY or not target.exists():
        with _INIT:
            _prepare(target)
    con = sqlite3.connect(str(target), timeout=BUSY_S, isolation_level=None)
    try:
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA synchronous=FULL")
        con.execute("PRAGMA secure_delete=ON")  # overwrite deleted personal data instead of leaving it in the file
    except BaseException:
        con.close()
        raise
    return con


@contextmanager
def tx() -> Iterator[sqlite3.Connection]:
    """One write transaction. The lock is taken first, so read-then-write is atomic across processes."""
    con = connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        yield con
        con.execute("COMMIT")
    except BaseException:
        if con.in_transaction:
            con.execute("ROLLBACK")
        raise
    finally:
        con.close()


@contextmanager
def reading(path: Path | None = None) -> Iterator[sqlite3.Connection]:
    con = connect(path)
    try:
        yield con
    finally:
        con.close()


def forget(path: Path) -> None:
    """Check the schema again on the next connection, because the file was replaced."""
    _READY.discard(str(path))


def migrate(path: Path | None = None) -> None:
    connect(path).close()


def now() -> float:
    return time.time()


def dumps(value) -> str:
    return json.dumps(value, sort_keys=True, default=str)
