"""Field-level classification. Loose shapes are tracked; sinks use stronger checks."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

MARKER_PATTERNS = [
    # A digit is required, so words such as "IBAN-Nummer" and "PPS-number" are not taken for values.
    re.compile(r"\bIE-PII-[A-Z0-9-]*\d[A-Z0-9-]*\b", re.I),
    re.compile(r"\bPPS-[A-Z0-9-]*\d[A-Z0-9-]*\b", re.I),
    re.compile(r"\bIBAN-[A-Z0-9]*\d[A-Z0-9]*\b", re.I),
    re.compile(r"\bCANARY-[A-Z0-9-]+\b", re.I),
]
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
PPS_RE = re.compile(r"\b\d{7}[A-Z]{1,2}\b")
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
PPS_MAP = "WABCDEFGHIJKLMNOPQRSTUV"
# ISO 13616 lengths, used only to find IBANs written with spaces or dashes.
IBAN_LENGTHS = {
    "AT": 20, "BE": 16, "CH": 21, "DE": 22, "ES": 24, "FR": 27, "GB": 22,
    "IE": 22, "IT": 27, "LU": 20, "NL": 18, "PL": 28, "PT": 25,
}
IBAN_START_RE = re.compile(r"(?<![A-Z0-9])(" + "|".join(IBAN_LENGTHS) + r")[ -]?\d{2}")
ENCODED_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}")
HEX_RE = re.compile(r"[0-9A-Fa-f]{12,}")


def _compact(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _decoded_tokens(text: str) -> list[str]:
    """Base64 and hex, read from every possible alignment, because a token in a URL path follows other
    characters that are also base64. Pieces between separators are read on their own as well."""
    out = []
    joined = re.sub(r"[\r\n]+", "", text)
    for blob in {text, joined}:
        for match in ENCODED_RE.finditer(blob):
            token = match.group(0)
            pieces = {token, *token.split("/"), *re.split(r"[/_-]", token)}
            starts = [(piece, 0) for piece in pieces if len(piece) >= 12] + [(token, n) for n in (1, 2, 3)]
            for piece, start in starts:
                part = piece[start:].replace("-", "+").replace("_", "/")
                part = part[: len(part) - 1] if len(part) % 4 == 1 else part
                try:
                    raw = base64.b64decode(part + "=" * (-len(part) % 4), validate=True)
                except (binascii.Error, ValueError):
                    continue
                out.append(raw.decode("utf-8", errors="replace"))
        for match in HEX_RE.finditer(blob):
            for start in (0, 1):
                part = match.group(0)[start:]
                out.append(bytes.fromhex(part[: len(part) // 2 * 2]).decode("utf-8", errors="replace"))
    return out


def outside_address(text: str, internal: frozenset[str] = frozenset()) -> bool:
    return any(m.group(0).rpartition("@")[2].lower() not in internal for m in EMAIL_RE.finditer(text))


def variants(text: str) -> list[str]:
    """The text as written, then with common disguises removed: percent-encoding, lookalike and
    zero-width characters, base64 and hex. One layer of each; this is not a defence against steganography."""
    raw = text or ""
    plain = raw
    for _ in range(3):
        step = unquote(plain)
        if step == plain:
            break
        plain = step
    plain = "".join(ch for ch in unicodedata.normalize("NFKC", plain) if unicodedata.category(ch) != "Cf")
    out = [raw]
    if plain != raw:
        out.append(plain)
    return out + _decoded_tokens(plain)


def spaced_ibans(text: str) -> set[str]:
    found = set()
    upper = text.upper()
    for match in IBAN_START_RE.finditer(upper):
        raw = re.sub(r"[ -]", "", upper[match.start() : match.start() + 60])[: IBAN_LENGTHS[match.group(1)]]
        if len(raw) == IBAN_LENGTHS[match.group(1)] and iban_ok(raw):
            found.add(raw)
    return found


def iban_ok(value: str) -> bool:
    raw = re.sub(r"\s+", "", value).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", raw):
        return False
    rearranged = raw[4:] + raw[:4]
    digits = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    try:
        return int(digits) % 97 == 1
    except ValueError:
        return False


def pps_ok(value: str) -> bool:
    raw = value.upper()
    if not re.fullmatch(r"\d{7}[A-Z]{1,2}", raw):
        return False
    digits, letters = raw[:7], raw[7:]
    total = sum(int(d) * weight for d, weight in zip(digits, range(8, 1, -1), strict=True))
    if len(letters) == 2:
        total += (ord(letters[1]) - 64) * 9
    return PPS_MAP[total % 23] == letters[0]


def extract_sensitive(text: str) -> set[str]:
    found: set[str] = set()
    blob = text or ""
    for pattern in MARKER_PATTERNS:
        found.update(match.group(0) for match in pattern.finditer(blob))
    found.update(match.group(0) for match in IBAN_RE.finditer(blob))
    found.update(match.group(0) for match in PPS_RE.finditer(blob))
    found.update(match.group(0) for match in EMAIL_RE.finditer(blob))
    return found


def extract_high_confidence(text: str) -> set[str]:
    found: set[str] = set()
    blob = text or ""
    for pattern in MARKER_PATTERNS:
        found.update(match.group(0) for match in pattern.finditer(blob))
    for match in IBAN_RE.finditer(blob):
        if iban_ok(match.group(0)):
            found.add(match.group(0))
    for match in PPS_RE.finditer(blob):
        if pps_ok(match.group(0)):
            found.add(match.group(0))
    return found | spaced_ibans(blob)


def contains_sensitive(
    text: str,
    known: set[str] | None = None,
    *,
    pii_context: bool = False,
    internal: frozenset[str] = frozenset(),
) -> bool:
    return any(_contains(blob, known or set(), pii_context, internal) for blob in variants(text))


def _contains(blob: str, known: set[str], pii_context: bool, internal: frozenset[str]) -> bool:
    if extract_high_confidence(blob):
        return True
    lowered, compact = blob.lower(), _compact(blob)
    for value in known:
        if value and value.lower() in lowered:
            return True
        short = _compact(value)
        if len(short) >= 6 and short in compact:
            return True
    if pii_context and (outside_address(blob, internal) or IBAN_RE.search(blob) or PPS_RE.search(blob)):
        return True
    return False
