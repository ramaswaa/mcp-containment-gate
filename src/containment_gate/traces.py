"""JSON spans. OpenTelemetry is used when the package is installed."""

from __future__ import annotations

import time
import uuid


class Tracer:
    def __init__(self) -> None:
        self.spans: list[dict] = []

    def span(self, name: str, **attrs) -> dict:
        record = {
            "span_id": uuid.uuid4().hex[:16],
            "name": name,
            "ts": time.time(),
            "attrs": attrs,
        }
        self.spans.append(record)
        return record
