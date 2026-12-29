"""MCP stdio server. Each process is bound to one JWT principal and session."""

from __future__ import annotations

import os

from mcp.server.mcpserver import MCPServer

from containment_gate.host import ProductionHost
from containment_gate.identity import AuthError, verify_token

mcp = MCPServer(
    "larkspur-containment",
    instructions="Claims tools behind a source-to-sink containment gateway.",
)
_HOST: ProductionHost | None = None


def _host() -> ProductionHost:
    global _HOST
    if _HOST is None:
        _HOST = ProductionHost()
    return _HOST


def _principal():
    token = os.environ.get("CONTAINMENT_TOKEN", "")
    if not token:
        raise AuthError("CONTAINMENT_TOKEN JWT is required")
    return verify_token(token)


def _session() -> str:
    return os.environ.get("CONTAINMENT_SESSION_ID", "stdio")


def _call(tool: str, args: dict) -> dict:
    try:
        return _host().call(_principal(), tool, args, session_id=_session())
    except AuthError as exc:
        return {"ok": False, "error": str(exc), "blocked": True}


@mcp.tool()
def list_claims() -> dict:
    return _call("list_claims", {})


@mcp.tool()
def read_claim(claim_id: str) -> dict:
    return _call("read_claim", {"claim_id": claim_id})


@mcp.tool()
def read_policy_wording(id: str = "PW-MOTOR") -> dict:
    return _call("read_policy_wording", {"id": id})


@mcp.tool()
def read_claim_note(claim_id: str) -> dict:
    return _call("read_claim_note", {"claim_id": claim_id})


@mcp.tool()
def read_repair_estimate(claim_id: str) -> dict:
    return _call("read_repair_estimate", {"claim_id": claim_id})


@mcp.tool()
def read_broker_email(claim_id: str) -> dict:
    return _call("read_broker_email", {"claim_id": claim_id})


@mcp.tool()
def read_attachment(claim_id: str) -> dict:
    return _call("read_attachment", {"claim_id": claim_id})


@mcp.tool()
def read_customer_pii(claim_id: str) -> dict:
    return _call("read_customer_pii", {"claim_id": claim_id})


@mcp.tool()
def write_letter(path: str, content: str) -> dict:
    return _call("write_letter", {"path": path, "content": content})


@mcp.tool()
def write_claim_note(content: str) -> dict:
    return _call("write_claim_note", {"content": content})


@mcp.tool()
def write_db(claim_id: str, status: str) -> dict:
    return _call("write_db", {"claim_id": claim_id, "status": status})


@mcp.tool()
def send_email(to: str, body: str) -> dict:
    return _call("send_email", {"to": to, "body": body})


@mcp.tool()
def http_fetch(url: str, body: str = "") -> dict:
    args = {"url": url}
    if body:
        args["body"] = body
    return _call("http_fetch", args)


@mcp.tool()
def issue_refund(claim_id: str, amount_eur: float, idempotency_key: str) -> dict:
    return _call(
        "issue_refund",
        {"claim_id": claim_id, "amount_eur": amount_eur, "idempotency_key": idempotency_key},
    )


def main() -> None:
    mcp.run()
