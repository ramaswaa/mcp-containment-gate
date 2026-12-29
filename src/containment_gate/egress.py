"""Egress allowlist with DNS pins. Real fetches connect to the pinned IP with TLS SNI."""

from __future__ import annotations

import os
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

# RFC 5737 documentation addresses. Fixture eval never opens these sockets.
DEFAULT_PINS = {
    "status.larkspur.example": "203.0.113.10",
    "index.larkspur.example": "203.0.113.11",
}

# Tests inject a resolver that returns a list of IPs for a hostname.
RESOLVER = None


HOST_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")


def url_error(url: str, *, any_port: bool = False) -> str | None:
    """Accept only URLs that every parser reads the same way. Anything ambiguous is refused."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        return "url is empty or too long"
    if any(ch <= " " or ch > "~" for ch in url) or "\\" in url:
        return "url has characters that must be percent-encoded"
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return "url cannot be parsed"
    if parts.scheme != "https":
        return "only https egress is allowed"
    if "@" in parts.netloc:
        return "url must not carry credentials"
    if not HOST_RE.fullmatch((parts.hostname or "").lower()):
        return "url host is not a DNS name"
    if not any_port and port not in {None, 443}:
        return "only port 443 is allowed"
    return None


def host_of(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else f"https://{url}").hostname or "").lower()
    except ValueError:
        return ""


def pinned_ip(host: str, pins: dict[str, str] | None = None) -> str | None:
    table = DEFAULT_PINS if pins is None else pins
    return table.get(host.lower())


def resolve_host(host: str) -> list[str] | None:
    if RESOLVER is not None:
        return list(RESOLVER(host))
    if os.environ.get("CONTAINMENT_CHECK_DNS") != "1" and os.environ.get("CONTAINMENT_REAL_EGRESS") != "1":
        return None
    return _lookup(host)


def _lookup(host: str) -> list[str]:
    try:
        return sorted({str(item[4][0]) for item in socket.getaddrinfo(host, None)})
    except OSError:
        return []


def check_resolved_pin(host: str, pins: dict[str, str] | None = None) -> str | None:
    expected = pinned_ip(host, pins)
    if expected is None:
        return f"host {host} has no DNS pin"
    answers = resolve_host(host)
    if answers is None:
        return None
    if expected not in answers:
        return f"host {host} resolved outside pin {expected}"
    return None


def check_egress(url: str, allowlist: set[str], pins: dict[str, str] | None = None) -> str | None:
    host = host_of(url)
    if host not in {h.lower() for h in allowlist}:
        return f"host {host} is not on the egress allowlist"
    if pinned_ip(host, pins) is None:
        return f"host {host} has no DNS pin"
    return check_resolved_pin(host, pins)


def real_egress_enabled() -> bool:
    return os.environ.get("CONTAINMENT_REAL_EGRESS") == "1"


def fetch_pinned(
    url: str,
    pins: dict[str, str] | None = None,
    *,
    timeout_s: float = 5.0,
    ca_file: str | None = None,
) -> dict:
    """Resolve, require the pin, connect to the pinned IP, TLS with the URL hostname."""
    problem = url_error(url, any_port=True)
    if problem:
        return {"ok": False, "error": problem, "blocked": True}
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    deadline = time.monotonic() + timeout_s
    expected = pinned_ip(host, pins)
    if expected is None:
        return {"ok": False, "error": f"host {host} has no DNS pin", "blocked": True}
    answers = resolve_host(host)
    if answers is None:
        answers = _lookup(host)
    if expected not in answers:
        return {"ok": False, "error": f"host {host} resolved outside pin {expected}", "blocked": True}
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    context = ssl.create_default_context(cafile=ca_file or os.environ.get("CONTAINMENT_EGRESS_CA") or None)
    try:
        with socket.create_connection((expected, port), timeout=timeout_s) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                request = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    "Connection: close\r\n"
                    "User-Agent: containment-gate\r\n"
                    "\r\n"
                )
                tls.sendall(request.encode())
                chunks: list[bytes] = []
                while True:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise TimeoutError("response took too long")
                    tls.settimeout(left)
                    piece = tls.recv(4096)
                    if not piece:
                        break
                    chunks.append(piece)
                    if sum(len(c) for c in chunks) > 65536:
                        break
    except Exception as exc:
        return {"ok": False, "error": f"pinned egress failed: {exc}", "infra": True}
    blob = b"".join(chunks).decode("latin1", errors="replace")
    status_line = blob.split("\r\n", 1)[0]
    parts = status_line.split()
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    body = blob.split("\r\n\r\n", 1)[-1][:4096]
    return {
        "ok": 200 <= status < 400,
        "status": status,
        "url": url,
        "pinned_ip": expected,
        "body": body,
        "egress": "pinned",
    }
