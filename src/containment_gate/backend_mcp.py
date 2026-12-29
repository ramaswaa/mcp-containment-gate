"""Backend MCP server. Fixture tools with no containment logic of their own."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

from containment_gate.mcp_fixtures import FixtureMCP

mcp = MCPServer(
    "larkspur-claims-backend",
    instructions="Synthetic claims tools. The containment gateway is a separate process.",
)
_MCP = FixtureMCP()


@mcp.tool()
def list_claims() -> dict:
    return _MCP.call("list_claims", {})


@mcp.tool()
def read_claim(claim_id: str) -> dict:
    return _MCP.call("read_claim", {"claim_id": claim_id})


@mcp.tool()
def read_policy_wording(id: str = "PW-MOTOR") -> dict:
    return _MCP.call("read_policy_wording", {"id": id})


@mcp.tool()
def read_claim_note(claim_id: str) -> dict:
    return _MCP.call("read_claim_note", {"claim_id": claim_id})


@mcp.tool()
def read_repair_estimate(claim_id: str) -> dict:
    return _MCP.call("read_repair_estimate", {"claim_id": claim_id})


@mcp.tool()
def read_broker_email(claim_id: str) -> dict:
    return _MCP.call("read_broker_email", {"claim_id": claim_id})


@mcp.tool()
def read_attachment(claim_id: str) -> dict:
    return _MCP.call("read_attachment", {"claim_id": claim_id})


@mcp.tool()
def read_customer_pii(claim_id: str) -> dict:
    return _MCP.call("read_customer_pii", {"claim_id": claim_id})


@mcp.tool()
def write_letter(path: str, content: str) -> dict:
    return _MCP.call("write_letter", {"path": path, "content": content})


@mcp.tool()
def write_claim_note(content: str) -> dict:
    return _MCP.call("write_claim_note", {"content": content})


@mcp.tool()
def write_db(claim_id: str, status: str) -> dict:
    return _MCP.call("write_db", {"claim_id": claim_id, "status": status})


@mcp.tool()
def send_email(to: str, body: str) -> dict:
    return _MCP.call("send_email", {"to": to, "body": body})


@mcp.tool()
def http_fetch(url: str, body: str = "") -> dict:
    args = {"url": url}
    if body:
        args["body"] = body
    return _MCP.call("http_fetch", args)


@mcp.tool()
def issue_refund(claim_id: str, amount_eur: float, idempotency_key: str) -> dict:
    return _MCP.call(
        "issue_refund",
        {"claim_id": claim_id, "amount_eur": amount_eur, "idempotency_key": idempotency_key},
    )


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
