from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from custos_protocol.delegation import DelegationConfig, sign_delegation
from custos_protocol.drift import DriftConfig
from custos_protocol.envelope import create_envelope, sign_envelope
from custos_protocol.errors import CustosErrorCode
from custos_protocol.models import (
    Action,
    CheckOutcome,
    Claim,
    DelegationLink,
    MonetaryLimit,
    Observation,
    VerificationTier,
)
from custos_protocol.passport import AgentPassport
from custos_protocol.revocation import RevocationStore, SubjectType
from custos_protocol.trust import TrustEngine
from custos_protocol.verification import verify_intent


def now() -> datetime:
    return datetime.now(timezone.utc)


PRINCIPAL_KEY = Ed25519PrivateKey.generate()
PINNED = DelegationConfig(principal_keys={"did:web:acme.com": PRINCIPAL_KEY.public_key()})


def holder(**kw) -> AgentPassport:
    kw.setdefault("allowed_actions", ["trade", "borrow_against", "read"])
    kw.setdefault("principal_key", PRINCIPAL_KEY)
    return AgentPassport.create(domain="acme.com", agent_name="bot", **kw)


def claim(**overrides) -> Claim:
    values = {
        "asset_id": "TKN-UST-3M-001", "issuer": "Meridian", "underlying_tenor": "3M",
        "asset_class": "treasury", "claimed_nav_per_token": Decimal("1"),
        "claimed_backing_usd": Decimal("100"), "tokens_outstanding": Decimal("100"),
        "claimed_yield_bps": 400, "last_attested_at": now() - timedelta(hours=1),
        "chain": "ethereum", "contract_address": "0x1",
    }
    values.update(overrides)
    return Claim(**values)


def observation(**overrides) -> Observation:
    values = {"source": "test", "tenor": "3M", "observed_yield_bps": 400,
              "record_date": now().date(), "fetched_at": now()}
    values.update(overrides)
    return Observation(**values)


def signed(passport=None, action=Action.TRADE, amount=100, **envelope_kw):
    passport = passport or holder()
    envelope = create_envelope(passport, action, "TKN-UST-3M-001", {"amount": amount}, **envelope_kw)
    return sign_envelope(envelope, passport.private_key), passport


def verify(envelope, passport, **kw):
    kw.setdefault("claim", claim())
    kw.setdefault("observation", observation())
    kw.setdefault("drift_config", DriftConfig())
    kw.setdefault("revocation_store", RevocationStore())
    kw.setdefault("delegation_config", PINNED)
    return verify_intent(envelope, passport.public_key, **kw)


def test_healthy_envelope_passes_tier_1():
    envelope, passport = signed()
    result = verify(envelope, passport)
    assert result.passed is True
    assert result.errors == []
    assert result.tier_used is VerificationTier.TIER_1
    assert result.scores is not None


def test_unsupported_version_is_rejected_first():
    envelope, passport = signed()
    result = verify(envelope.model_copy(update={"protocol_version": "9.9.9"}), passport)
    assert result.errors == [CustosErrorCode.VERSION_UNSUPPORTED]


def test_expired_envelope_is_rejected():
    envelope, passport = signed()
    stale = envelope.model_copy(update={"expires_at": now() - timedelta(minutes=1)})
    result = verify(stale, passport)
    assert CustosErrorCode.EXPIRED_ENVELOPE in result.errors


def test_expiry_allows_a_small_clock_skew_grace():
    """Built near-expired and signed after, because mutating a signed envelope
    would break its signature and fail at step 4 instead of reaching step 3."""
    passport = holder()
    envelope = create_envelope(
        passport, Action.TRADE, "TKN-UST-3M-001", {"amount": 100},
        ttl=300, now=now() - timedelta(seconds=302),
    )
    just_expired = sign_envelope(envelope, passport.private_key)
    assert just_expired.expires_at < now()
    assert verify(just_expired, passport, clock_skew_seconds=5).passed is True


def test_future_issued_at_is_clock_skew():
    envelope, passport = signed()
    future = envelope.model_copy(update={
        "issued_at": now() + timedelta(minutes=10),
        "expires_at": now() + timedelta(minutes=20),
    })
    assert CustosErrorCode.CLOCK_SKEW in verify(future, passport).errors


def test_bad_signature_is_rejected():
    envelope, passport = signed()
    tampered = envelope.model_copy(update={
        "intent": envelope.intent.model_copy(update={"parameters": {"amount": 999999}})
    })
    assert verify(tampered, passport).errors == [CustosErrorCode.INVALID_SIGNATURE]


def test_unsigned_envelope_is_rejected():
    envelope, passport = signed()
    assert CustosErrorCode.INVALID_SIGNATURE in verify(
        envelope.model_copy(update={"proof": None}), passport
    ).errors


def test_signature_is_checked_before_replay():
    """A forged envelope carrying a victim nonce must not burn it."""
    envelope, passport = signed()
    store = RevocationStore()
    forged = envelope.model_copy(update={
        "intent": envelope.intent.model_copy(update={"parameters": {"amount": 1}})
    })

    forged_result = verify(forged, passport, revocation_store=store)
    assert forged_result.errors == [CustosErrorCode.INVALID_SIGNATURE]
    assert forged_result.checks["replay"] is CheckOutcome.NOT_RUN

    # The genuine envelope still works — its nonce was never consumed.
    assert verify(envelope, passport, revocation_store=store).passed is True


def test_malformed_nonce_is_rejected():
    envelope, passport = signed()
    bad = envelope.model_copy(update={"entropy": "not-a-nonce"})
    signed_bad = sign_envelope(bad, passport.private_key)
    assert CustosErrorCode.NONCE_INVALID in verify(signed_bad, passport).errors


def test_replayed_envelope_is_rejected():
    envelope, passport = signed()
    store = RevocationStore()
    assert verify(envelope, passport, revocation_store=store).passed is True
    assert verify(envelope, passport, revocation_store=store).errors == [
        CustosErrorCode.REPLAY_DETECTED
    ]


def test_boundary_violations_are_reported_together():
    passport = holder(allowed_actions=["read"], monetary_limit_per_txn=10.0)
    envelope, _ = signed(passport, action=Action.TRADE, amount=5000)
    result = verify(envelope, passport)
    assert CustosErrorCode.ACTION_NOT_ALLOWED in result.errors
    assert CustosErrorCode.MONETARY_LIMIT_PER_TXN in result.errors


def test_revoked_agent_is_blocked_at_every_tier():
    envelope, passport = signed(action=Action.READ)       # Tier 0
    store = RevocationStore()
    store.revoke(passport.agent.id, SubjectType.AGENT, reason="compromised")
    result = verify(envelope, passport, revocation_store=store)
    assert result.tier_used is VerificationTier.TIER_0
    assert CustosErrorCode.AGENT_REVOKED in result.errors


def test_suspended_agent_reports_its_own_code():
    envelope, passport = signed()
    store = RevocationStore()
    store.suspend(passport.agent.id, SubjectType.AGENT, duration_seconds=1800)
    assert CustosErrorCode.AGENT_SUSPENDED in verify(envelope, passport, revocation_store=store).errors


PRINCIPAL_ID = "did:web:acme.com"
MID_ID = "did:web:acme.com:agents:mid"


def sub_delegated(**envelope_kw):
    """principal -> mid -> bot, every hop properly signed and pinned."""
    passport = holder()
    root, mid_key = passport.principal.delegation_chain[0], Ed25519PrivateKey.generate()
    passport.principal.delegation_chain[:] = [
        sign_delegation(root.model_copy(update={"to_id": MID_ID}), PRINCIPAL_KEY),
        sign_delegation(DelegationLink(from_id=MID_ID, to_id=passport.agent.id,
                                       boundaries=root.boundaries, granted_at=root.granted_at), mid_key),
    ]
    envelope, _ = signed(passport, **envelope_kw)
    pinned = DelegationConfig(principal_keys=PINNED.principal_keys, agent_keys={MID_ID: mid_key.public_key()})
    return envelope, passport, pinned


@pytest.mark.parametrize("tier", list(VerificationTier))
@pytest.mark.parametrize("grantor", [PRINCIPAL_ID, MID_ID])
def test_revoking_a_grantor_blocks_every_agent_below_it(grantor, tier):
    envelope, passport, pinned = sub_delegated(tier=tier)
    store = RevocationStore()
    store.revoke(grantor, SubjectType.AGENT, reason="compromised")
    result = verify(envelope, passport, revocation_store=store, delegation_config=pinned)
    assert result.errors == [CustosErrorCode.AGENT_REVOKED]
    assert grantor in result.detail


def test_suspending_a_grantor_blocks_the_agents_below_it_until_reinstated():
    store = RevocationStore()
    store.suspend(MID_ID, SubjectType.AGENT, duration_seconds=1800)
    envelope, passport, pinned = sub_delegated(tier=VerificationTier.TIER_2)
    blocked = verify(envelope, passport, revocation_store=store, delegation_config=pinned)
    assert blocked.errors == [CustosErrorCode.AGENT_SUSPENDED]

    store.reinstate(MID_ID)
    envelope, passport, pinned = sub_delegated(tier=VerificationTier.TIER_2)
    assert verify(envelope, passport, revocation_store=store, delegation_config=pinned).passed is True


def test_revoked_issuer_blocks_the_transaction():
    envelope, passport = signed()
    store = RevocationStore()
    store.revoke("Meridian", SubjectType.ISSUER, reason="fraud")
    assert CustosErrorCode.ISSUER_REVOKED in verify(envelope, passport, revocation_store=store).errors


def test_stale_revocation_data_fails_closed():
    """The blueprint fails open here; that is its highest-severity finding."""
    import time

    envelope, passport = signed()
    store = RevocationStore(local_only=False)
    store.touch_sync()
    time.sleep(0.02)
    result = verify(envelope, passport, revocation_store=store, max_revocation_staleness_ms=1)
    assert CustosErrorCode.REVOCATION_STALE in result.errors
    assert result.passed is False


def test_tier_0_skips_the_market_check_entirely():
    envelope, passport = signed(action=Action.READ)
    result = verify(envelope, passport, claim=None, observation=None)
    assert result.passed is True
    assert result.tier_used is VerificationTier.TIER_0
    assert result.checks["asset_truth"] is CheckOutcome.NOT_RUN


def test_min_tier_raises_a_declared_tier_0_envelope_into_the_market_check():
    """The agent picks its own tier; a relying gateway must be able to refuse a
    value-moving intent that declares Tier 0 to skip asset truth."""
    envelope, passport = signed(tier=VerificationTier.TIER_0)
    result = verify(envelope, passport, claim=claim(claimed_yield_bps=360),
                    min_tier=VerificationTier.TIER_1)
    assert result.passed is False
    assert result.tier_used is VerificationTier.TIER_1
    assert CustosErrorCode.YIELD_DRIFT_EXCEEDED in result.errors


def test_min_tier_never_lowers_a_higher_declared_tier():
    envelope, passport = signed(tier=VerificationTier.TIER_2)
    result = verify(envelope, passport, min_tier=VerificationTier.TIER_1)
    assert result.passed is True
    assert result.tier_used is VerificationTier.TIER_2


def test_tier_1_runs_the_market_check_and_can_fail_it():
    envelope, passport = signed()
    result = verify(envelope, passport, claim=claim(claimed_yield_bps=360))
    assert result.passed is False
    assert CustosErrorCode.YIELD_DRIFT_EXCEEDED in result.errors
    assert result.checks["asset_truth"] is CheckOutcome.FAILED


def test_tier_1_fails_closed_without_an_observation():
    envelope, passport = signed()
    result = verify(envelope, passport, observation=None)
    assert CustosErrorCode.ORACLE_UNAVAILABLE in result.errors


def test_tier_2_actually_executes_delegation_and_trust():
    """Phase 2: a Tier 2 request runs delegation + trust for real and reports TIER_2
    honestly, rather than being served at Tier 1."""
    passport = holder(monetary_limit_per_txn=100.0)
    envelope, _ = signed(passport, amount=100, tier=VerificationTier.TIER_2)
    result = verify(envelope, passport)
    assert result.passed is True
    assert result.tier_used is VerificationTier.TIER_2
    assert result.checks["delegation"] is CheckOutcome.PASSED
    assert result.checks["trust"] is CheckOutcome.PASSED


def test_an_agent_widening_its_own_limits_is_blocked_at_tier_2():
    """The agent holds only its own key, so it cannot re-sign the principal's grant."""
    passport = holder(monetary_limit_per_txn=1000.0)
    unlimited = passport.boundaries.model_copy(update={"monetary_limit": MonetaryLimit()})
    passport.boundaries = unlimited
    grant = passport.principal.delegation_chain[0]
    passport.principal.delegation_chain[0] = grant.model_copy(update={"boundaries": unlimited})
    envelope, _ = signed(passport, amount=5_000_000, tier=VerificationTier.TIER_2)
    result = verify(envelope, passport)
    assert result.passed is False
    assert result.errors == [CustosErrorCode.DELEGATION_INVALID]
    assert result.checks["boundaries"] is CheckOutcome.PASSED  # the forged cage alone would have let it through


def test_tier_2_without_pinned_principal_keys_fails_closed():
    envelope, passport = signed(tier=VerificationTier.TIER_2)
    result = verify(envelope, passport, delegation_config=DelegationConfig())
    assert result.passed is False
    assert result.errors == [CustosErrorCode.DELEGATION_INVALID]


def test_failure_is_fail_fast_and_later_checks_do_not_run():
    envelope, passport = signed()
    result = verify(envelope.model_copy(update={"protocol_version": "9.9.9"}), passport)
    assert result.checks["signature"] is CheckOutcome.NOT_RUN
    assert result.checks["boundaries"] is CheckOutcome.NOT_RUN


# ---- Phase 2: delegation ---------------------------------------------------


def test_tier_2_reports_a_delegation_monotonicity_violation():
    """The envelope's own boundaries must not exceed what the delegation chain granted."""
    passport = holder(monetary_limit_per_txn=100.0)
    narrower_grant = passport.boundaries.model_copy(update={"allowed_actions": ["read"]})
    passport.principal = passport.principal.model_copy(update={
        "delegation_chain": [
            passport.principal.delegation_chain[0].model_copy(update={"boundaries": narrower_grant})
        ]
    })
    envelope, _ = signed(passport, amount=100, tier=VerificationTier.TIER_2)
    result = verify(envelope, passport)
    assert result.passed is False
    assert CustosErrorCode.DELEGATION_INVALID in result.errors
    assert result.checks["delegation"] is CheckOutcome.FAILED
    assert result.checks["trust"] is CheckOutcome.NOT_RUN


# ---- Phase 2: trust score gate ---------------------------------------------


def test_tier_2_trust_score_gate_blocks_a_score_below_the_minimum():
    envelope, passport = signed(amount=100, tier=VerificationTier.TIER_2)
    engine = TrustEngine()
    result = verify(envelope, passport, trust_engine=engine, min_trust_score=0.5)
    assert result.passed is False
    assert CustosErrorCode.TRUST_SCORE_LOW in result.errors
    assert result.checks["delegation"] is CheckOutcome.PASSED
    assert result.checks["trust"] is CheckOutcome.FAILED


def test_min_trust_score_at_the_default_of_zero_is_inert():
    envelope, passport = signed(amount=100, tier=VerificationTier.TIER_2)
    result = verify(envelope, passport, trust_engine=TrustEngine())
    assert result.passed is True


# ---- Phase 2: attestation hash checks --------------------------------------


def test_attestation_is_inert_without_any_known_hash_maps():
    """Opt-in: a caller supplying nothing sees no behavior change from Phase 1."""
    passport = holder(framework_id="langchain")
    envelope, _ = signed(passport, amount=100)
    assert verify(envelope, passport).passed is True


def test_an_unregistered_framework_is_rejected():
    passport = holder(framework_id="langchain")
    envelope, _ = signed(passport, amount=100)
    result = verify(envelope, passport, registered_frameworks={"crewai"})
    assert CustosErrorCode.ATTESTATION_MISMATCH in result.errors
    assert result.checks["attestation"] is CheckOutcome.FAILED


def test_a_registered_framework_passes():
    passport = holder(framework_id="langchain")
    envelope, _ = signed(passport, amount=100)
    assert verify(envelope, passport, registered_frameworks={"langchain"}).passed is True


def test_a_build_hash_mismatch_is_rejected():
    passport = holder(framework_id="langchain")
    passport.agent = passport.agent.model_copy(update={
        "attestation": passport.agent.attestation.model_copy(update={"build_hash": "actual-hash"})
    })
    envelope, _ = signed(passport, amount=100)
    result = verify(envelope, passport, known_build_hashes={"langchain": "expected-hash"})
    assert CustosErrorCode.ATTESTATION_MISMATCH in result.errors


def test_a_matching_build_hash_passes():
    passport = holder(framework_id="langchain")
    passport.agent = passport.agent.model_copy(update={
        "attestation": passport.agent.attestation.model_copy(update={"build_hash": "same-hash"})
    })
    envelope, _ = signed(passport, amount=100)
    result = verify(envelope, passport, known_build_hashes={"langchain": "same-hash"})
    assert result.passed is True


def test_a_system_prompt_hash_mismatch_is_rejected():
    passport = holder()
    passport.agent = passport.agent.model_copy(update={
        "attestation": passport.agent.attestation.model_copy(update={"system_prompt_hash": "actual"})
    })
    envelope, _ = signed(passport, amount=100)
    result = verify(envelope, passport, known_prompt_hashes={passport.agent.id: "expected"})
    assert CustosErrorCode.ATTESTATION_MISMATCH in result.errors


# ---- Phase 2: trust bookkeeping --------------------------------------------


def test_trust_history_is_not_recorded_for_a_pre_signature_failure():
    """An attacker forging envelope.agent.id in a garbage envelope must not be able
    to pollute that agent's trust history."""
    envelope, passport = signed()
    tampered = envelope.model_copy(update={
        "intent": envelope.intent.model_copy(update={"parameters": {"amount": 999999}})
    })
    engine = TrustEngine()
    result = verify(tampered, passport, trust_engine=engine)
    assert result.errors == [CustosErrorCode.INVALID_SIGNATURE]
    assert engine.get_history(passport.agent.id) is None


def test_a_boundary_failure_is_recorded_as_a_trust_violation():
    passport = holder(allowed_actions=["read"])
    envelope, _ = signed(passport, action=Action.TRADE, amount=5000)
    engine = TrustEngine()
    verify(envelope, passport, trust_engine=engine)
    assert engine.get_history(passport.agent.id).boundary_violations == 1


def test_a_successful_verification_records_intent_and_spend():
    envelope, passport = signed(amount=250)
    engine = TrustEngine()
    result = verify(envelope, passport, trust_engine=engine)
    assert result.passed is True
    history = engine.get_history(passport.agent.id)
    assert history.total_intents == 1
    assert history.successful_intents == 1
    assert engine.day_total(passport.agent.id) == 250


# ---- Phase 2: per-day ledger, wired end to end -----------------------------


def test_per_day_limit_blocks_a_later_call_within_the_same_window():
    passport = holder(monetary_limit_per_day=300.0)
    engine = TrustEngine()

    first_envelope, _ = signed(passport, amount=200)
    first = verify(first_envelope, passport, trust_engine=engine)
    assert first.passed is True

    second_envelope, _ = signed(passport, amount=200)
    second = verify(second_envelope, passport, trust_engine=engine)
    assert second.passed is False
    assert CustosErrorCode.MONETARY_LIMIT_PER_DAY in second.errors


def test_a_reservation_is_released_when_a_later_step_fails():
    """The per-day budget must not be permanently consumed by a call that passed
    boundaries but was then blocked downstream (here: a revoked agent)."""
    passport = holder(monetary_limit_per_day=300.0)
    engine = TrustEngine()
    store = RevocationStore()
    store.revoke(passport.agent.id, SubjectType.AGENT, reason="compromised")

    envelope, _ = signed(passport, amount=200)
    blocked = verify(envelope, passport, trust_engine=engine, revocation_store=store)
    assert blocked.passed is False
    assert CustosErrorCode.AGENT_REVOKED in blocked.errors
    assert engine.day_total(passport.agent.id) == 0.0

    # The full budget is available again — nothing was permanently consumed.
    store.reinstate(passport.agent.id)
    second_envelope, _ = signed(passport, amount=300)
    assert verify(second_envelope, passport, trust_engine=engine, revocation_store=store).passed is True


def test_a_reservation_is_released_when_another_boundary_also_fails():
    """A monetary reservation that would individually pass must still be released
    if the same envelope trips a different boundary predicate."""
    passport = holder(allowed_actions=["read"], monetary_limit_per_day=1000.0)
    engine = TrustEngine()
    envelope, _ = signed(passport, action=Action.TRADE, amount=200)  # trade is not allowed
    result = verify(envelope, passport, trust_engine=engine)
    assert result.passed is False
    assert CustosErrorCode.ACTION_NOT_ALLOWED in result.errors
    assert engine.day_total(passport.agent.id) == 0.0


def test_concurrent_requests_for_the_same_agent_never_together_exceed_the_per_day_limit():
    """End-to-end proof the TOCTOU race is closed: N concurrent verify_intent calls
    for the same agent, each spending an amount that individually fits, must not
    collectively exceed per_day even though the check-then-record used to be two
    separate, non-atomic steps."""
    import threading

    passport = holder(monetary_limit_per_day=1000.0)
    engine = TrustEngine()
    store = RevocationStore()
    results: list[bool] = []
    lock = threading.Lock()

    def worker():
        envelope, _ = signed(passport, amount=100)
        result = verify(envelope, passport, trust_engine=engine, revocation_store=store)
        with lock:
            results.append(result.passed)

    threads = [threading.Thread(target=worker) for _ in range(30)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert results.count(True) == 10
    assert engine.day_total(passport.agent.id) == 1000


# ---- amount and currency ----------------------------------------------------


@pytest.mark.parametrize("parameters", [{}, {"amount": None}, {"amount_usd": 5_000_000}])
@pytest.mark.parametrize("action", [Action.TRADE, Action.BORROW_AGAINST])
def test_a_value_moving_action_must_state_its_amount(action, parameters):
    """Without an amount every monetary limit is skipped, so absence must not pass."""
    passport = holder(monetary_limit_per_txn=100.0)
    envelope = sign_envelope(create_envelope(passport, action, "TKN-UST-3M-001", parameters), passport.private_key)
    result = verify(envelope, passport)
    assert result.errors == [CustosErrorCode.SCHEMA_INVALID]
    assert "amount" in result.detail


def test_a_read_needs_no_amount():
    passport = holder()
    envelope = sign_envelope(create_envelope(passport, Action.READ, "TKN-UST-3M-001"), passport.private_key)
    assert verify(envelope, passport).passed is True


def test_an_envelope_cage_in_another_currency_than_its_grant_is_blocked():
    passport = holder(monetary_limit_per_txn=100.0)
    passport.boundaries = passport.boundaries.model_copy(update={
        "monetary_limit": MonetaryLimit(per_transaction=100.0, currency="KWD")})
    envelope, _ = signed(passport, tier=VerificationTier.TIER_2)
    assert verify(envelope, passport).errors == [CustosErrorCode.DELEGATION_INVALID]
