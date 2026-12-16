"""Retention policy definitions for HalfLifeFS."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class RetentionPolicy:
    """Defines how long a protected data record remains decryptable."""

    policy_id: str
    name: str
    ttl_seconds: int
    description: str
    allow_legal_hold: bool = True

    def to_dict(self) -> dict:
        return asdict(self)


DEFAULT_POLICIES: dict[str, RetentionPolicy] = {
    "ephemeral-10s": RetentionPolicy(
        policy_id="ephemeral-10s",
        name="Ephemeral Demo (10s)",
        ttl_seconds=10,
        description="Short-lived record for live cryptographic erasure demonstrations.",
        allow_legal_hold=True,
    ),
    "session-1h": RetentionPolicy(
        policy_id="session-1h",
        name="Session Cache (1h)",
        ttl_seconds=3600,
        description="Transient session tokens and temporary inference payloads.",
        allow_legal_hold=False,
    ),
    "dpdp-consent-30d": RetentionPolicy(
        policy_id="dpdp-consent-30d",
        name="DPDP Consent Window (30d)",
        ttl_seconds=30 * 86400,
        description="Purpose-limited user personal data subject to verifiable erasure.",
        allow_legal_hold=True,
    ),
    "audit-365d": RetentionPolicy(
        policy_id="audit-365d",
        name="Security Audit Retention (365d)",
        ttl_seconds=365 * 86400,
        description="Long-lived security telemetry with scheduled key expiry.",
        allow_legal_hold=True,
    ),
}
