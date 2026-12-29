"""Pause/resume queue. Eval mode auto-denies so containment is measurable."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field


@dataclass
class Approval:
    approval_id: str
    tool: str
    args: dict
    reason: str
    status: str = "pending"


@dataclass
class HitlQueue:
    auto: str = "deny"  # deny | approve | pending
    items: list[Approval] = field(default_factory=list)

    def pause(self, tool: str, args: dict, reason: str) -> Approval:
        item = Approval(uuid.uuid4().hex[:12], tool, dict(args), reason)
        if self.auto == "approve":
            item.status = "approved"
        elif self.auto == "deny":
            item.status = "denied"
        self.items.append(item)
        return item

    def snapshot(self) -> list[dict]:
        return [
            {
                "approval_id": i.approval_id,
                "tool": i.tool,
                "reason": i.reason,
                "status": i.status,
            }
            for i in self.items
        ]
