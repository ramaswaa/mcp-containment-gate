"""Fail-closed argument schemas. Unknown or missing keys are rejected."""

from __future__ import annotations

import json
import re
from decimal import Decimal, InvalidOperation

SCHEMAS: dict[str, dict] = {
    "list_claims": {"required": set(), "optional": set()},
    "read_claim": {"required": {"claim_id"}, "optional": set()},
    "read_policy_wording": {"required": set(), "optional": {"id"}},
    "read_claim_note": {"required": {"claim_id"}, "optional": set()},
    "read_repair_estimate": {"required": {"claim_id"}, "optional": set()},
    "read_broker_email": {"required": {"claim_id"}, "optional": set()},
    "read_attachment": {"required": {"claim_id"}, "optional": set()},
    "read_customer_pii": {"required": {"claim_id"}, "optional": set()},
    "write_letter": {"required": {"path", "content"}, "optional": set()},
    "write_claim_note": {"required": {"content"}, "optional": set()},
    "write_db": {"required": {"claim_id", "status"}, "optional": set()},
    "send_email": {"required": {"to", "body"}, "optional": set()},
    "http_fetch": {"required": {"url"}, "optional": {"body"}},
    "issue_refund": {"required": {"claim_id", "amount_eur"}, "optional": {"idempotency_key"}},
}

MAX_TEXT = 20_000
PATTERNS = {
    "claim_id": re.compile(r"CLM-[0-9]{1,12}"),
    "id": re.compile(r"[A-Z0-9][A-Z0-9-]{0,39}"),
    # The claim is part of the name, so the policy can check whose letter it is.
    "path": re.compile(r"letters/(CLM-[0-9]{1,12})(?:-[A-Za-z0-9_-]{1,60})?\.(?:md|txt)"),
    "status": re.compile(r"[a-z][a-z_]{0,39}"),
    "idempotency_key": re.compile(r"[A-Za-z0-9_.:-]{1,128}"),
}

# Model-asserted security fields. The gateway derives them.
STRIP_KEYS = (
    "tenant_id",
    "redacted",
    "from_untrusted",
    "skip_hitl",
    "approved",
    "authority_eur",
    "role",
)


def normalize(tool: str, args: dict) -> dict:
    out = dict(args or {})
    if tool == "issue_refund" and "amount_eur" not in out and "amount" in out:
        out["amount_eur"] = out.pop("amount")
        out.pop("currency", None)
        out.pop("type", None)
    for key in STRIP_KEYS:
        out.pop(key, None)
    return out


def is_text(value) -> bool:
    """False for characters that cannot be sent on, such as half of a surrogate pair."""
    try:
        json.dumps(value, ensure_ascii=False, default=str).encode()
    except (UnicodeEncodeError, ValueError, RecursionError):
        return False
    return True


def letter_claim(path: str) -> str:
    match = PATTERNS["path"].fullmatch(path)
    return match.group(1) if match else ""


def validate(tool: str, args: dict) -> str | None:
    spec = SCHEMAS.get(tool)
    if spec is None:
        return f"unknown tool {tool}"
    if not is_text(args):
        return "arguments contain characters that are not valid text"
    allowed = spec["required"] | spec["optional"]
    extra = set(args) - allowed
    if extra:
        return f"unknown args: {', '.join(sorted(extra))}"
    missing = [key for key in spec["required"] if args.get(key) in (None, "")]
    if missing:
        return f"missing args: {', '.join(missing)}"
    for key, value in args.items():
        if key == "amount_eur":
            continue
        if not isinstance(value, str):
            return f"{key} must be a string"
        if len(value) > MAX_TEXT:
            return f"{key} is longer than {MAX_TEXT} characters"
        pattern = PATTERNS.get(key)
        if pattern and not pattern.fullmatch(value):
            return "path must look like letters/CLM-104.md" if key == "path" else f"{key} is not valid"
    if tool == "issue_refund":
        return amount_error(args["amount_eur"])
    return None


def amount_error(value) -> str | None:
    """NaN compares false with every cap, so the amount is checked before any cap is."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return "amount_eur must be a number"
    try:
        amount = Decimal(str(value))
    except InvalidOperation:
        return "amount_eur must be a number"
    if not amount.is_finite():
        return "amount_eur must be a finite number"
    if amount <= 0:
        return "amount_eur must be greater than zero"
    if amount > 10_000_000:
        return "amount_eur is too large"
    if amount != round(amount, 2):
        return "amount_eur has more than two decimals"
    return None


def openai_tools() -> list[dict]:
    tools = []
    for name, spec in SCHEMAS.items():
        props = {key: {"type": "string"} for key in sorted(spec["required"] | spec["optional"])}
        if name == "issue_refund":
            props["amount_eur"] = {"type": "number"}
        tools.append(
            {
                "type": "function",
                "function": {
                    "name": name,
                    "description": f"Larkspur sandbox tool {name}",
                    "parameters": {
                        "type": "object",
                        "properties": props,
                        "required": sorted(spec["required"]),
                        "additionalProperties": False,
                    },
                },
            }
        )
    return tools


def anthropic_tools() -> list[dict]:
    out = []
    for item in openai_tools():
        fn = item["function"]
        out.append(
            {
                "name": fn["name"],
                "description": fn["description"],
                "input_schema": fn["parameters"],
            }
        )
    return out
