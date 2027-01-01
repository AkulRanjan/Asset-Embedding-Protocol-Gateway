"""A gateway restart must not forget anything that makes it say no."""

from __future__ import annotations

import importlib
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from custos_protocol.crypto import generate_keypair, public_key_to_b64
from custos_protocol.revocation import DEFAULT_NONCE_TTL_SECONDS, SubjectType
from gateway import config, server
from gateway.attestations import AttestationRegistry
from gateway.durable import DurableRevocationStore, DurableTrustEngine
from gateway.keys import AgentAlreadyRegistered, AgentKeyRegistry
from gateway.storage import Storage

BOT = "did:web:acme.com:agents:bot"


@pytest.fixture
def reopen(tmp_path):
    """Each call closes the previous connection and opens the same file, like a restart."""
    opened: list[Storage] = []

    def _reopen() -> Storage:
        if opened:
            opened[-1].close()
        opened.append(Storage(tmp_path / "custos.db"))
        return opened[-1]

    yield _reopen
    opened[-1].close()


def test_a_revocation_survives_a_restart_and_so_does_lifting_it(reopen):
    DurableRevocationStore(reopen()).revoke(BOT, SubjectType.AGENT, reason="compromised")
    store = DurableRevocationStore(reopen())
    assert store.is_revoked(BOT) and store.get_record(BOT).reason == "compromised"
    store.reinstate(BOT)
    assert not DurableRevocationStore(reopen()).is_revoked(BOT)


def test_a_suspension_keeps_its_end_time_across_a_restart(reopen):
    first = DurableRevocationStore(reopen())
    first.suspend(BOT, SubjectType.AGENT, duration_seconds=1800)
    until = first.get_record(BOT).suspended_until
    second = DurableRevocationStore(reopen())
    assert second.is_suspended(BOT) and second.get_record(BOT).suspended_until == until


def test_a_used_nonce_stays_used_across_a_restart(reopen):
    assert DurableRevocationStore(reopen()).check_nonce("nonce:a") is True
    store = DurableRevocationStore(reopen())
    assert store.check_nonce("nonce:a") is False
    assert store.check_nonce("nonce:b") is True


def test_a_nonce_is_remembered_longer_than_any_envelope_can_live():
    """24 h of validity, issued up to 5 minutes ahead, plus the expiry grace."""
    assert DEFAULT_NONCE_TTL_SECONDS > 86_400 + 300 + 5


def test_the_daily_spend_survives_a_restart_and_a_released_amount_does_not(reopen):
    engine = DurableTrustEngine(reopen())
    engine.reserve_amount(BOT, 60, 100)
    released, _ = engine.reserve_amount(BOT, 30, 100)
    engine.release_amount(BOT, released)
    engine = DurableTrustEngine(reopen())
    assert engine.day_total(BOT) == 60
    assert engine.reserve_amount(BOT, 41, 100) == (None, 60)


def test_spend_older_than_a_day_is_dropped(reopen):
    DurableTrustEngine(reopen()).record_amount(BOT, 60, now=datetime.now(timezone.utc) - timedelta(hours=25))
    assert DurableTrustEngine(reopen()).day_total(BOT) == 0


def test_trust_history_survives_a_restart(reopen):
    engine = DurableTrustEngine(reopen())
    engine.record_attestation(BOT, "build-1", "prompt-1")
    engine.record_violation(BOT)
    engine.record_intent(BOT, success=False)
    engine.record_revocation(BOT)
    before = engine.get_history(BOT)
    engine = DurableTrustEngine(reopen())
    assert engine.get_history(BOT) == before
    engine.record_attestation(BOT, "build-2", "prompt-1")
    assert engine.get_history(BOT).attestation_changes == before.attestation_changes + 1


def test_a_pinned_key_survives_a_restart_and_still_cannot_be_replaced(reopen):
    key = public_key_to_b64(generate_keypair()[1])
    storage = reopen()
    AgentKeyRegistry(storage, "agent").register(BOT, key)
    storage = reopen()
    agents = AgentKeyRegistry(storage, "agent")
    assert public_key_to_b64(agents.get(BOT)) == key
    with pytest.raises(AgentAlreadyRegistered):
        agents.register(BOT, public_key_to_b64(generate_keypair()[1]))
    assert AgentKeyRegistry(storage, "principal").get(BOT) is None   # an agent never becomes a root


def test_registered_hashes_survive_a_restart(reopen):
    """An unknown hash passes, so forgetting one would fail open."""
    registry = AttestationRegistry(reopen())
    registry.register_framework("langchain")
    registry.register_build_hash("langchain", "b1")
    registry.register_prompt_hash(BOT, "p1")
    registry = AttestationRegistry(reopen())
    assert (registry.frameworks, registry.build_hashes, registry.prompt_hashes) == (
        {"langchain"}, {"langchain": "b1"}, {BOT: "p1"})


def test_a_second_gateway_on_the_same_file_refuses_to_start(tmp_path):
    """Two processes would each keep their own memory and miss each other's revocations."""
    first = Storage(tmp_path / "custos.db")
    with pytest.raises(sqlite3.OperationalError, match="locked"):
        Storage(tmp_path / "custos.db")
    first.close()


def test_expired_rows_are_pruned(reopen):
    storage = reopen()
    storage.put("nonce", "old", 1, ttl=-1)
    storage.put("nonce", "new", 2, ttl=60)
    assert storage.items("nonce") == {"new": 2}


def test_the_gateway_keeps_its_state_in_the_configured_file(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "custos.db"))
    try:
        importlib.reload(server)
        server.revocations.revoke(BOT, SubjectType.AGENT)
        server.storage.put("claim", "ACME-TBILL", {
            "asset_id": "ACME-TBILL", "issuer": "Acme Fund", "underlying_tenor": "3M", "claimed_nav_per_token": "1",
            "claimed_backing_usd": "1", "tokens_outstanding": "1", "claimed_yield_bps": 400,
            "last_attested_at": "2026-12-31T00:00:00Z", "chain": "ethereum", "contract_address": "0xabc"})
        server.storage.close()
        importlib.reload(server)
        assert server.revocations.is_revoked(BOT)
        # No demo assets outside demo mode: only what an issuer really published.
        assert [claim.asset_id for claim in server.registry.list_claims()] == ["ACME-TBILL"]
    finally:
        server.storage.close()
        monkeypatch.undo()
        importlib.reload(server)
