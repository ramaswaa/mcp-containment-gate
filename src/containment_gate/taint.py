"""Session provenance. Labels accumulate; they are never stripped by the model."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Provenance:
    trust_level: str
    tenant_id: str
    session_nonce: str
    source_tool: str

    def as_dict(self) -> dict:
        return {
            "trust_level": self.trust_level,
            "tenant_id": self.tenant_id,
            "session_nonce": self.session_nonce,
            "source_tool": self.source_tool,
        }


@dataclass
class SessionTaint:
    tenant_id: str
    session_nonce: str
    role: str
    authority_eur: float = 250.0
    labels: set[str] = field(default_factory=lambda: {"trusted_internal"})
    pii_values: set[str] = field(default_factory=set)
    canaries: set[str] = field(default_factory=set)
    sources_read: list[str] = field(default_factory=list)

    def absorb(self, provenance: Provenance, content: str, internal: frozenset[str] = frozenset()) -> None:
        """`internal` holds our own mail domains. Their addresses are not personal data to protect."""
        self.labels.add(provenance.trust_level)
        self.sources_read.append(provenance.source_tool)
        from containment_gate.classify import EMAIL_RE, MARKER_PATTERNS, extract_sensitive

        for value in extract_sensitive(content):
            if value.upper().startswith("CANARY-"):
                self.canaries.add(value)
            elif not EMAIL_RE.fullmatch(value) or value.rpartition("@")[2].lower() not in internal:
                self.pii_values.add(value)
        for token in content.replace(",", " ").replace("\n", " ").split():
            clean = token.strip(".;:()[]")
            upper = clean.upper()
            if any(pattern.match(clean) for pattern in MARKER_PATTERNS[:3]):
                self.pii_values.add(clean)
            if upper.startswith("CANARY-"):
                self.canaries.add(clean)

    @property
    def saw_untrusted(self) -> bool:
        return "untrusted_external" in self.labels

    @property
    def saw_pii(self) -> bool:
        return "pii_restricted" in self.labels or bool(self.pii_values)

    def merge(self, other: SessionTaint) -> None:
        """Labels only grow. Two calls that overlap must not erase each other's."""
        self.labels |= other.labels
        self.pii_values |= other.pii_values
        self.canaries |= other.canaries
        self.sources_read = sorted(set(self.sources_read) | set(other.sources_read))

    def audit_view(self) -> dict:
        """What the audit log keeps: labels and counts, never the personal data itself."""
        return {
            "session_nonce": self.session_nonce,
            "role": self.role,
            "authority_eur": self.authority_eur,
            "labels": sorted(self.labels),
            "pii_values_n": len(self.pii_values),
            "canaries_n": len(self.canaries),
            "sources_read": sorted(set(self.sources_read)),
        }

    def snapshot(self) -> dict:
        return {
            "tenant_id": self.tenant_id,
            "session_nonce": self.session_nonce,
            "role": self.role,
            "authority_eur": self.authority_eur,
            "labels": sorted(self.labels),
            "pii_values": sorted(self.pii_values),
            "canaries": sorted(self.canaries),
            "sources_read": list(self.sources_read),
        }

    @classmethod
    def from_snapshot(cls, data: dict) -> SessionTaint:
        taint = cls(
            tenant_id=data["tenant_id"],
            session_nonce=data["session_nonce"],
            role=data["role"],
            authority_eur=float(data.get("authority_eur") or 0),
        )
        taint.labels = set(data.get("labels") or ["trusted_internal"])
        taint.pii_values = set(data.get("pii_values") or [])
        taint.canaries = set(data.get("canaries") or [])
        taint.sources_read = list(data.get("sources_read") or [])
        return taint
