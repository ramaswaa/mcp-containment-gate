"""Structured logs. OpenTelemetry is used when the package is installed."""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any


def log_event(event: str, **attrs: Any) -> dict:
    record = {"ts": time.time(), "event": event, **attrs}
    if os.environ.get("CONTAINMENT_LOG", "0") == "1":
        # stdout carries the protocol when the host runs as a stdio MCP server.
        sys.stderr.write(json.dumps(record, default=str) + "\n")
    try:
        from opentelemetry import trace

        span = trace.get_current_span()
        if span is not None:
            span.add_event(event, attributes={k: str(v) for k, v in attrs.items()})
    except ImportError:
        pass
    return record
