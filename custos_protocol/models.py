"""Every wire message and domain object, as Pydantic v2 models. This file is the schema."""

from __future__ import annotations

import sys
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from custos_protocol.canonical import normalize_numbers
from custos_protocol.errors import CustosErrorCode

PROTOCOL_VERSION = "1.0.0"
CONTEXT_URL = "https://custos.protocol/v1"
ENVELOPE_TYPE = "CustosEnvelope"


class VerificationTier(str, Enum):
    TIER_0 = "tier_0"   # authorization only — NO market check
    TIER_1 = "tier_1"   # + asset truth + attestation
    TIER_2 = "tier_2"   # + delegation + trust  (Phase 2)


class Action(str, Enum):
    BORROW_AGAINST = "borrow_against"
    TRADE = "trade"
    REDEEM = "redeem"
    READ = "read"


class AttestationMethod(str, Enum):
    SELF_REPORTED = "self_reported"
    FRAMEWORK_REGISTRY = "framework_registry"
    THIRD_PARTY_AUDIT = "third_party_audit"


class RevocationStatus(str, Enum):
    NOT_REVOKED = "not_revoked"
    REVOKED = "revoked"
    SUSPENDED = "suspended"


class CheckOutcome(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    NOT_RUN = "not_run"


def _require_aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(timezone.utc)


class MonetaryLimit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    per_transaction: float = Field(default=0.0, ge=0, allow_inf_nan=False)
    per_day: float = Field(default=0.0, ge=0, allow_inf_nan=False)
    currency: str = "USD"


class TimeWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: datetime
    end: datetime

    @field_validator("start", "end")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        # Without this, a naive datetime here crashes boundaries.py's time-window
        # check with a raw TypeError (naive vs. aware comparison) instead of a
        # clean denial — every other datetime in the protocol is aware-UTC-only.
        return _require_aware(value)


class Boundaries(BaseModel):
    model_config = ConfigDict(extra="forbid")
    allowed_actions: list[str] = Field(default_factory=list)
    denied_actions: list[str] = Field(default_factory=list)
    monetary_limit: MonetaryLimit = Field(default_factory=MonetaryLimit)
    asset_classes: list[str] = Field(default_factory=list)
    geo_restriction: str | None = None
    time_window: TimeWindow | None = None


class Proof(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str = "Ed25519Signature2020"
    created: datetime
    verification_method: str = ""
    proof_purpose: str = "assertionMethod"
    proof_value: str


class DelegationLink(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    from_id: str = Field(alias="from")
    to_id: str = Field(alias="to")
    scope: str = "default"
    boundary_monotonicity: bool = True
    boundaries: Boundaries
    granted_at: datetime
    expires_at: datetime | None = None
    # The grantor's (`from`) signature over this link minus `proof`. None = no authority.
    proof: Proof | None = None

    @field_validator("granted_at")
    @classmethod
    def _aware_granted_at(cls, value: datetime) -> datetime:
        return _require_aware(value)

    @field_validator("expires_at")
    @classmethod
    def _aware_expires_at(cls, value: datetime | None) -> datetime | None:
        return value if value is None else _require_aware(value)


class Principal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str = "organization"
    id: str
    delegation_chain: list[DelegationLink] = Field(default_factory=list)


class AgentAttestation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    method: AttestationMethod = AttestationMethod.SELF_REPORTED
    framework_id: str | None = None
    build_hash: str | None = None
    system_prompt_hash: str | None = None
    registry_signature: str | None = None


class AgentIdentity(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    version: str = "1.0.0"
    runtime: str = "custos-sdk/1.0.0"
    attestation: AgentAttestation = Field(default_factory=AgentAttestation)


class Intent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Action
    target: str = ""
    parameters: dict[str, Any] = Field(default_factory=dict)

    @field_validator("parameters")
    @classmethod
    def _amount_is_comparable(cls, value: dict[str, Any]) -> dict[str, Any]:
        """A negative or NaN amount passes every `amount > limit` comparison. Reject it here."""
        normalize_numbers(value)   # raises on NaN/Infinity at any depth; Pydantic would sign them as null
        if not isinstance(value.get("currency"), (str, type(None))):
            raise ValueError("parameters['currency'] must be a string")
        amount = value.get("amount")
        if amount is None:
            return value
        if isinstance(amount, bool) or not isinstance(amount, (int, float)):
            raise ValueError("parameters['amount'] must be a number")
        if not 0 <= amount <= sys.float_info.max:
            raise ValueError("parameters['amount'] must be finite and not negative")
        return value


class CustosEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    context: str = Field(default=CONTEXT_URL, alias="@context")
    type: str = Field(default=ENVELOPE_TYPE, alias="@type")
    protocol_version: str = PROTOCOL_VERSION

    agent: AgentIdentity
    principal: Principal
    intent: Intent
    boundaries: Boundaries

    verification_tier: VerificationTier = VerificationTier.TIER_1
    entropy: str = Field(default_factory=lambda: f"nonce:{uuid4().hex}")
    ttl: int = Field(default=300, ge=1, le=86400)
    issued_at: datetime
    expires_at: datetime
    proof: Proof | None = None

    @property
    def currency(self) -> str:
        """What `amount` is denominated in. Unstated means the limit's own currency."""
        stated = self.intent.parameters.get("currency")
        return self.boundaries.monetary_limit.currency if stated is None else stated

    @field_validator("issued_at", "expires_at")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        return _require_aware(value)

    @model_validator(mode="after")
    def _bounded_span(self) -> "CustosEnvelope":
        """`ttl` is bounded 1..86400s, but a hand-built envelope sets `expires_at`
        directly and bypasses it. Mirror the same ceiling here so a decade-long
        envelope cannot be constructed."""
        span = self.expires_at - self.issued_at
        if span <= timedelta(0):
            raise ValueError("expires_at must be after issued_at")
        if span > timedelta(seconds=86400):
            raise ValueError("expires_at - issued_at must not exceed 86400 seconds")
        return self


def _market_feed(tenor: str | None, feed: str | None) -> str:
    """A bare tenor is shorthand for a US Treasury feed."""
    if (tenor is None) == (feed is None):
        raise ValueError("name exactly one of a Treasury tenor or a feed")
    return f"ust:{tenor}" if feed is None else feed


class Claim(BaseModel):
    """With `claimed_yield_bps`, the yield is checked against the feed. Without it, the
    feed is a price and `claimed_nav_per_token` is what gets checked.

    shortcut: one token is one unit of the feed (1 oz, 1 BTC); add a units_per_token
    field when an asset needs fractions, such as a 1 g gold token."""

    model_config = ConfigDict(extra="forbid")
    asset_id: str
    issuer: str
    underlying_tenor: str | None = None
    feed: str | None = None               # e.g. "ecb-fx:EURUSD"; instead of underlying_tenor
    asset_class: str = "treasury"
    claimed_nav_per_token: Decimal = Field(gt=0)
    claimed_backing_usd: Decimal = Field(ge=0)   # in the NAV's currency, whatever that is
    tokens_outstanding: Decimal = Field(gt=0)
    claimed_yield_bps: int | None = None
    last_attested_at: datetime
    chain: str
    contract_address: str

    @field_validator("last_attested_at")
    @classmethod
    def _coerce_utc(cls, value: datetime) -> datetime:
        """Seed data is written naive; assume UTC rather than reject."""
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)

    @property
    def market_feed(self) -> str:
        return _market_feed(self.underlying_tenor, self.feed)

    @model_validator(mode="after")
    def _treasuries_state_a_yield(self) -> "Claim":
        if self.market_feed.startswith("ust:") and (self.claimed_yield_bps is None or self.claimed_yield_bps < 0):
            raise ValueError("a Treasury claim must state a non-negative claimed_yield_bps")
        return self


class SignedClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")
    claim: Claim
    proof: Proof


class Observation(BaseModel):
    """Either a yield or a price, from exactly one feed."""

    source: str
    dataset: str = "daily_treasury_yield_curve"
    tenor: str | None = None
    feed: str | None = None
    observed_yield_bps: int | None = None
    observed_price: Decimal | None = Field(default=None, gt=0)
    record_date: date
    fetched_at: datetime
    cache_hit: bool = False

    @property
    def market_feed(self) -> str:
        return _market_feed(self.tenor, self.feed)

    @model_validator(mode="after")
    def _one_feed_one_value(self) -> "Observation":
        self.market_feed   # raises unless exactly one is named
        if (self.observed_yield_bps is None) == (self.observed_price is None):
            raise ValueError("an observation is either a yield or a price")
        return self


class AssetScores(BaseModel):
    staleness_hours: float | None = None
    staleness_threshold_hours: float | None = None
    yield_drift: float | None = None
    yield_drift_threshold: float | None = None
    yield_drift_basis: str | None = None      # "relative" | "absolute"
    price_drift: float | None = None
    price_drift_threshold: float | None = None
    backing_ratio: float | None = None
    backing_ratio_floor: float | None = None


class RevocationCheck(BaseModel):
    status: RevocationStatus = RevocationStatus.NOT_REVOKED
    freshness_ms: float = 0.0
    max_staleness_ms: int = 500
    stale: bool = False


class VerificationResult(BaseModel):
    passed: bool = False
    checks: dict[str, CheckOutcome] = Field(default_factory=dict)
    revocation: RevocationCheck = Field(default_factory=RevocationCheck)
    trust_score: float = 0.0
    tier_used: VerificationTier = VerificationTier.TIER_1
    scores: AssetScores | None = None
    reference: dict[str, Any] | None = None
    errors: list[CustosErrorCode] = Field(default_factory=list)
    detail: str = ""


class AgentHistory(BaseModel):
    agent_id: str
    total_intents: int = 0
    successful_intents: int = 0
    boundary_violations: int = 0
    revocation_count: int = 0
    attestation_changes: int = 0
    delegation_depth: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class TrustScore(BaseModel):
    agent_id: str
    score: float
    history: AgentHistory
