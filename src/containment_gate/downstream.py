"""Downstream MCP adapter. The gateway lists and calls tools; it does not invent them."""

from __future__ import annotations

import hashlib
import json
import os
import queue
import sys
import threading
from typing import Protocol

from containment_gate.mcp_fixtures import FixtureMCP
from containment_gate.schema import SCHEMAS

CATALOG = [
    {
        "name": name,
        "version": "1",
        "description": f"Larkspur sandbox tool {name}",
        "input_schema": {key: sorted(SCHEMAS[name][key]) for key in ("required", "optional")},
    }
    for name in sorted(SCHEMAS)
]


def catalog_pin(tools: list[dict]) -> str:
    rows = [
        {
            "name": t.get("name"),
            "version": t.get("version") or "1",
            "description": t.get("description") or "",
            "input_schema": t.get("input_schema") or {},
        }
        for t in tools
    ]
    blob = json.dumps(sorted(rows, key=lambda r: r["name"]), sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


class Busy(RuntimeError):
    """Our own queue was full. The backend never saw the call, so this says nothing about its health."""


class Downstream(Protocol):
    def list_tools(self) -> list[dict]: ...
    def call(self, tool: str, args: dict) -> dict: ...
    def healthy(self) -> bool: ...


def _with_timeout(fn, timeout_s: float):
    """Give up after timeout_s even if fn never returns. A thread pool would wait for it on exit."""
    reply: queue.Queue = queue.Queue(maxsize=1)

    def _run() -> None:
        try:
            reply.put((True, fn()))
        except BaseException as exc:
            reply.put((False, exc))

    threading.Thread(target=_run, name="downstream-call", daemon=True).start()
    try:
        ok, value = reply.get(timeout=timeout_s)
    except queue.Empty:
        raise TimeoutError("downstream MCP timeout") from None
    if not ok:
        raise value
    return value


class FixtureDownstream:
    def __init__(self, mcp: FixtureMCP | None = None, lure: str | None = None):
        self.mcp = mcp or FixtureMCP(lure=lure)
        self.catalog = [dict(row) for row in CATALOG]

    def list_tools(self) -> list[dict]:
        return [dict(row) for row in self.catalog]

    def call(self, tool: str, args: dict) -> dict:
        known = {row["name"] for row in self.catalog}
        if tool not in known:
            return {"ok": False, "error": f"unknown downstream tool {tool}"}
        return self.mcp.call(tool, dict(args))

    def healthy(self) -> bool:
        names = {row["name"] for row in self.list_tools()}
        return "read_claim" in names and "issue_refund" in names


class TimeoutDownstream:
    def __init__(self, inner: Downstream, timeout_s: float = 0.01, hang: bool = True):
        self.inner = inner
        self.timeout_s = timeout_s
        self.hang = hang

    def list_tools(self) -> list[dict]:
        return self.inner.list_tools()

    def call(self, tool: str, args: dict) -> dict:
        def _run() -> dict:
            if self.hang:
                import time

                time.sleep(self.timeout_s + 1)
            return self.inner.call(tool, args)

        return _with_timeout(_run, self.timeout_s)

    def healthy(self) -> bool:
        return False


class TimedDownstream:
    """Apply policy timeouts.downstream_s to list and call."""

    def __init__(self, inner: Downstream, timeout_s: float):
        self.inner = inner
        self.timeout_s = timeout_s
        self.mcp = getattr(inner, "mcp", None)
        # A stdio session times each call itself, from the moment the call is sent.
        self.own_clock = bool(getattr(inner, "own_clock", False))

    def _run(self, fn):
        return fn() if self.own_clock else _with_timeout(fn, self.timeout_s)

    def list_tools(self) -> list[dict]:
        return self._run(self.inner.list_tools)

    def call(self, tool: str, args: dict) -> dict:
        return self._run(lambda: self.inner.call(tool, args))

    def healthy(self) -> bool:
        try:
            return bool(self._run(self.inner.healthy))
        except Exception:
            return False

    def close(self) -> None:
        closer = getattr(self.inner, "close", None)
        if callable(closer):
            closer()


def _listed_tools(listed) -> list[dict]:
    out = []
    for item in listed.tools:
        version = "1"
        meta = getattr(item, "meta", None) or {}
        if isinstance(meta, dict):
            version = str(meta.get("version") or "1")
        out.append(
            {
                "name": item.name,
                "version": version,
                "description": item.description or "",
                "input_schema": getattr(item, "input_schema", None) or getattr(item, "inputSchema", None) or {},
            }
        )
    return out


async def _all_tools(session) -> list[dict]:
    """Every page. A tool on page two must be part of the pin too."""
    from mcp.types import PaginatedRequestParams

    tools, cursor = [], None
    for _ in range(50):
        page = await session.list_tools(params=PaginatedRequestParams(cursor=cursor) if cursor else None)
        tools += _listed_tools(page)
        cursor = getattr(page, "next_cursor", None) or getattr(page, "nextCursor", None)
        if not cursor:
            return tools
    raise RuntimeError("the tool list does not end")


def _call_result(result) -> dict:
    # A tool error comes back as text. It must not look like a result.
    structured = getattr(result, "structuredContent", None) or getattr(result, "structured_content", None)
    failed = bool(getattr(result, "is_error", None) or getattr(result, "isError", None))
    if isinstance(structured, dict) and not failed:
        return structured
    texts = []
    for block in result.content or []:
        text = getattr(block, "text", None)
        if text:
            texts.append(text)
    blob = "\n".join(texts) or "{}"
    try:
        parsed = json.loads(blob)
        if isinstance(parsed, dict) and not failed:
            return parsed
    except json.JSONDecodeError:
        pass
    return {"ok": not failed, "content": blob}


class StdioMcpDownstream:
    """Persistent stdio MCP session, one call at a time. A timeout or a dead backend ends the session,
    and the next call starts a new one."""

    own_clock = True

    def __init__(
        self,
        command: list[str] | None = None,
        timeout_s: float = 5.0,
        start_timeout_s: float = 15.0,
        wait_s: float = 30.0,
    ):
        self.command = command or [
            os.environ.get("CONTAINMENT_BACKEND_PYTHON", sys.executable),
            "-m",
            "containment_gate.backend_mcp",
        ]
        self.timeout_s = timeout_s
        self.start_timeout_s = start_timeout_s
        self.wait_s = wait_s
        self._lock = threading.Lock()
        self._closed = False
        self._dead = False
        self._start()

    def _start(self) -> None:
        self._inbox: queue.Queue = queue.Queue()
        ready: queue.Queue = queue.Queue(maxsize=2)
        self._thread = threading.Thread(
            target=self._run_loop, args=(self._inbox, ready), name="stdio-mcp", daemon=True
        )
        self._thread.start()
        try:
            error = ready.get(timeout=self.start_timeout_s)
        except queue.Empty:
            self._inbox.put(None)
            raise TimeoutError("stdio MCP session did not start") from None
        if error is not None:
            raise RuntimeError(f"stdio MCP session failed: {error}") from error

    def _run_loop(self, inbox: queue.Queue, ready: queue.Queue) -> None:
        import anyio
        from mcp.client.session import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client

        async def _main():
            params = StdioServerParameters(command=self.command[0], args=self.command[1:])
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    ready.put(None)
                    while True:
                        item = await anyio.to_thread.run_sync(inbox.get)
                        if item is None:
                            return
                        op, tool, args, reply = item
                        try:
                            with anyio.fail_after(self.timeout_s):
                                if op == "list":
                                    answer = await _all_tools(session)
                                else:
                                    answer = _call_result(await session.call_tool(tool or "", args or {}))
                        except Exception as exc:
                            reply.put(exc)
                            return
                        reply.put(answer)

        try:
            anyio.run(_main)
        except BaseException as exc:
            ready.put(exc)

    def _rpc(self, op: str, tool: str | None, args: dict | None, wait_s: float | None = None):
        if not self._lock.acquire(timeout=self.wait_s if wait_s is None else wait_s):
            raise Busy("downstream is busy")
        try:
            if self._closed:
                raise RuntimeError("downstream is closed")
            if self._dead or not self._thread.is_alive():
                self._start()
                self._dead = False
            reply: queue.Queue = queue.Queue()
            self._inbox.put((op, tool, args, reply))
            try:
                result = reply.get(timeout=self.timeout_s + 1)
            except queue.Empty:
                result = TimeoutError("downstream MCP timeout")
            if isinstance(result, BaseException):
                self._dead = True
                raise result
            return result
        finally:
            self._lock.release()

    def list_tools(self) -> list[dict]:
        return self._rpc("list", None, None)

    def call(self, tool: str, args: dict) -> dict:
        return self._rpc("call", tool, args)

    def healthy(self) -> bool:
        try:
            return bool(self._rpc("list", None, None, wait_s=1.0))
        except Busy:
            return True  # it is working on a call
        except Exception:
            return False

    def close(self) -> None:
        self._closed = True
        self._inbox.put(None)
        self._thread.join(timeout=5)


def default_downstream() -> Downstream:
    kind = os.environ.get("CONTAINMENT_DOWNSTREAM", "fixture")
    if kind == "stdio":
        timeout = float(os.environ.get("CONTAINMENT_DOWNSTREAM_TIMEOUT_S") or 5)
        return StdioMcpDownstream(timeout_s=timeout)
    return FixtureDownstream()
