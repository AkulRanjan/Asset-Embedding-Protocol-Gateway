from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from custos_protocol.attestation import verify_record
from custos_protocol.crypto import b64_to_public_key, public_key_to_b64
from custos_protocol.envelope import create_envelope, sign_envelope
from custos_protocol.issuance import sign_claim
from custos_protocol.models import Action, Claim, CustosEnvelope, Observation, VerificationTier
from custos_protocol.passport import AgentPassport
from custos_protocol.revocation import SubjectType
from gateway import server
from oracle.treasury import UnsupportedTenor

PRINCIPAL_KEY = Ed25519PrivateKey.generate()  # did:web:acme.com, registered by the client fixture


class FixedOracle:
    async def get_observation(self, feed: str) -> Observation:
        stamp = datetime.now(timezone.utc)
        return Observation(source="test-oracle", feed=feed, observed_yield_bps=400,
                           record_date=stamp.date(), fetched_at=stamp)


class DeadOracle:
    async def get_observation(self, feed: str) -> None:
        return None


class NoTenorOracle:
    async def get_observation(self, feed: str) -> None:
        raise UnsupportedTenor(feed)


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(server, "oracle", FixedOracle())
    monkeypatch.setattr(server.config, "ADMIN_API_KEY", "test-admin-key")
    server.registry = server.ClaimRegistry()
    server.storage = server.Storage()
    server.revocations = server.DurableRevocationStore(server.storage)
    server.agent_keys = server.AgentKeyRegistry(server.storage, "agent")
    server.principal_keys = server.AgentKeyRegistry(server.storage, "principal")
    server.issuer_keys = server.AgentKeyRegistry(server.storage, "issuer")
    server.trust = server.DurableTrustEngine(server.storage)
    server.attestations = server.AttestationRegistry(server.storage)
    test_client = TestClient(server.app)
    assert test_client.post("/v1/principals", json={
        "principal_id": "did:web:acme.com", "public_key": public_key_to_b64(PRINCIPAL_KEY.public_key()),
    }, headers=admin_headers()).status_code == 201
    return test_client


def admin_headers() -> dict[str, str]:
    return {"X-Custos-Admin-Key": "test-admin-key"}


@pytest.fixture
def agent(client):
    passport = AgentPassport.create(
        domain="acme.com", agent_name="treasury-bot",
        allowed_actions=["borrow_against", "trade", "read"],
        monetary_limit_per_txn=100000.0, asset_classes=["treasury"],
        principal_key=PRINCIPAL_KEY,
    )
    response = client.post("/v1/agents", json={
        "agent_id": passport.agent.id,
        "public_key": public_key_to_b64(passport.public_key),
    }, headers=admin_headers())
    assert response.status_code == 201
    return passport


def envelope_json(passport, asset="TKN-UST-3M-001", action=Action.BORROW_AGAINST,
                  amount=50000, **kw):
    envelope = create_envelope(passport, action, asset, {"amount": amount, "currency": "USD"}, **kw)
    return sign_envelope(envelope, passport.private_key).model_dump(mode="json", by_alias=True)


def test_healthy_envelope_returns_a_signed_attestation(client, agent):
    response = client.post("/v1/intent", json=envelope_json(agent))
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "ALLOW"
    assert body["tier_used"] == VerificationTier.TIER_2.value  # money always gets the delegation check


def register(client, passport) -> None:
    assert client.post("/v1/agents", json={
        "agent_id": passport.agent.id, "public_key": public_key_to_b64(passport.public_key),
    }, headers=admin_headers()).status_code == 201


def test_a_value_moving_intent_needs_a_grant_from_a_registered_principal(client):
    passport = AgentPassport.create(
        domain="unregistered.com", agent_name="bot", allowed_actions=["borrow_against"],
        monetary_limit_per_txn=100000.0, principal_key=Ed25519PrivateKey.generate(),
    )
    register(client, passport)
    response = client.post("/v1/intent", json=envelope_json(passport))
    assert response.status_code == 403
    assert response.json()["errors"] == ["CUSTOS-E403"]


def test_an_agent_cannot_widen_its_own_limits(client, agent):
    """The agent holds only its own key: it can re-sign the envelope, never the grant."""
    payload = envelope_json(agent, amount=5_000_000)
    unlimited = {"per_transaction": 0, "per_day": 0, "currency": "USD"}
    payload["boundaries"]["monetary_limit"] = unlimited
    payload["principal"]["delegation_chain"][0]["boundaries"]["monetary_limit"] = unlimited
    resigned = sign_envelope(CustosEnvelope.model_validate(payload), agent.private_key)
    response = client.post("/v1/intent", json=resigned.model_dump(mode="json", by_alias=True))
    assert response.status_code == 403
    assert response.json()["errors"] == ["CUSTOS-E403"]


def test_allow_is_independently_verifiable_against_the_published_key(client, agent):
    served = client.post("/v1/intent", json=envelope_json(agent)).json()
    published = client.get("/v1/pubkey").json()["public_key"]
    assert verify_record(served, b64_to_public_key(published)) is True


def test_denial_is_signed_and_verifiable(client, agent):
    served = client.post("/v1/intent", json=envelope_json(agent, asset="TKN-UST-3M-003")).json()
    published = client.get("/v1/pubkey").json()["public_key"]
    assert served["verdict"] == "BLOCK"
    assert "CUSTOS-E301" in served["errors"]
    assert verify_record(served, b64_to_public_key(published)) is True


def test_malformed_envelope_is_a_structured_400(client):
    response = client.post("/v1/intent", json={})
    assert response.status_code == 400
    assert response.json()["errors"] == ["CUSTOS-E103"]


def test_malformed_envelope_detail_names_the_missing_fields_without_echoing_input(client):
    response = client.post("/v1/intent", json={"agent": {"id": "x"}, "entropy": "s3cr3t-value"})
    detail = response.json()["detail"]
    assert "intent" in detail
    assert "Field required" in detail
    # Per-field messages must never echo the submitted value back to the caller.
    assert "s3cr3t-value" not in detail


def test_unregistered_agent_cannot_be_verified(client):
    stranger = AgentPassport.create(domain="evil.com", agent_name="bot")
    response = client.post("/v1/intent", json=envelope_json(stranger))
    assert response.status_code == 401
    assert response.json()["errors"] == ["CUSTOS-E100"]


def test_stale_claim_is_blocked_with_403(client, agent):
    response = client.post("/v1/intent", json=envelope_json(agent, asset="TKN-UST-3M-002"))
    assert response.status_code == 403
    assert "CUSTOS-E300" in response.json()["errors"]


def test_under_backed_claim_is_blocked(client, agent):
    response = client.post("/v1/intent", json=envelope_json(agent, asset="TKN-UST-6M-004"))
    assert response.status_code == 403
    assert "CUSTOS-E302" in response.json()["errors"]


def test_a_value_moving_intent_cannot_skip_asset_truth_by_declaring_tier_0(client, agent):
    response = client.post("/v1/intent", json=envelope_json(
        agent, asset="TKN-UST-6M-004", tier=VerificationTier.TIER_0))
    assert response.status_code == 403
    assert response.json()["errors"] == ["CUSTOS-E302"]


def test_unknown_asset_is_404_and_precedes_the_oracle(client, agent):
    response = client.post("/v1/intent", json=envelope_json(agent, asset="NOPE"))
    assert response.status_code == 404
    assert "CUSTOS-E303" in response.json()["errors"]


def test_an_unmapped_tenor_is_a_signed_422(client, agent, monkeypatch):
    monkeypatch.setattr(server, "oracle", NoTenorOracle())
    response = client.post("/v1/intent", json=envelope_json(agent))
    assert response.status_code == 422
    assert response.json()["errors"] == ["CUSTOS-E304"]


def test_a_forged_envelope_fails_on_its_signature_before_the_tenor_check(client, agent, monkeypatch):
    """Signature precedes everything after schema: an unauthenticated caller gets E100, not E304."""
    monkeypatch.setattr(server, "oracle", NoTenorOracle())
    payload = envelope_json(agent)
    payload["intent"]["parameters"]["amount"] = 1
    response = client.post("/v1/intent", json=payload)
    assert response.status_code == 401
    assert response.json()["errors"] == ["CUSTOS-E100"]


def test_replayed_envelope_is_409(client, agent):
    payload = envelope_json(agent)
    assert client.post("/v1/intent", json=payload).status_code == 200
    replayed = client.post("/v1/intent", json=payload)
    assert replayed.status_code == 409
    assert "CUSTOS-E102" in replayed.json()["errors"]


def test_revoked_agent_is_blocked(client, agent):
    server.revocations.revoke(agent.agent.id, SubjectType.AGENT, reason="compromised")
    response = client.post("/v1/intent", json=envelope_json(agent))
    assert response.status_code == 403
    assert "CUSTOS-E400" in response.json()["errors"]


def test_revoking_a_principal_blocks_the_agents_it_granted(client, agent):
    assert client.post("/v1/intent", json=envelope_json(agent)).status_code == 200
    assert client.post("/v1/revocations", json={
        "subject_id": "did:web:acme.com", "subject_type": "agent", "action": "revoke",
    }, headers=admin_headers()).status_code == 201
    response = client.post("/v1/intent", json=envelope_json(agent))
    assert response.status_code == 403
    assert response.json()["errors"] == ["CUSTOS-E400"]


def test_oracle_failure_fails_closed_with_503(client, agent, monkeypatch):
    monkeypatch.setattr(server, "oracle", DeadOracle())
    response = client.post("/v1/intent", json=envelope_json(agent))
    assert response.status_code == 503
    assert "CUSTOS-E500" in response.json()["errors"]


def test_read_action_needs_no_market_data(client, agent, monkeypatch):
    monkeypatch.setattr(server, "oracle", DeadOracle())
    response = client.post("/v1/intent", json=envelope_json(agent, action=Action.READ, amount=0))
    assert response.status_code == 200
    assert response.json()["tier_used"] == VerificationTier.TIER_0.value


def test_assets_endpoints(client):
    listing = client.get("/v1/assets")
    assert listing.status_code == 200
    assert len(listing.json()["assets"]) == 8

    detail = client.get("/v1/assets/TKN-UST-3M-001")
    assert detail.status_code == 200
    assert detail.json()["claim"]["asset_class"] == "treasury"
    assert detail.json()["evaluation"] is not None

    assert client.get("/v1/assets/NOPE").status_code == 404


def test_pubkey_exposes_both_encodings(client):
    body = client.get("/v1/pubkey").json()
    assert body["algorithm"] == "Ed25519"
    assert body["public_key_pem"].startswith("-----BEGIN PUBLIC KEY-----")


def test_health_reports_oracle_state(client, monkeypatch):
    assert client.get("/v1/health").json()["status"] == "ok"
    monkeypatch.setattr(server, "oracle", DeadOracle())
    degraded = client.get("/v1/health")
    assert degraded.status_code == 503
    assert degraded.json()["status"] == "degraded"


def test_demo_sync_is_absent_unless_demo_mode_is_enabled(client):
    """It rewrites every claim in the registry; it must not be exposed by default."""
    assert client.post("/v1/demo/sync").status_code == 404
    assert "/v1/demo/sync" not in client.get("/openapi.json").json()["paths"]


def test_the_demo_sync_aligns_yield_and_price_claims_to_their_own_feeds(client, monkeypatch):
    class MixedOracle:
        async def get_observation(self, feed: str) -> Observation:
            stamp = datetime.now(timezone.utc)
            value = ({"observed_price": "2000"} if feed.startswith(("spot", "ecb-fx")) else {"observed_yield_bps": -40}
                     if feed.startswith("ecb-yc") else {"observed_yield_bps": 500})
            return Observation(source="t", feed=feed, record_date=stamp.date(), fetched_at=stamp, **value)

    monkeypatch.setattr(server, "oracle", MixedOracle())
    assert asyncio.run(server.sync_live_demo_claims(None)).status_code == 200

    def evaluate(asset_id):
        evaluation = client.get(f"/v1/assets/{asset_id}").json()["evaluation"]
        return evaluation.get("code", "ok")

    assert {asset: evaluate(asset) for asset in ("TKN-UST-3M-001", "TKN-EUR-3M-001", "TKN-EURC-001", "TKN-GOLD-001")} == {
        "TKN-UST-3M-001": "ok", "TKN-EUR-3M-001": "ok", "TKN-EURC-001": "ok", "TKN-GOLD-001": "ok"}
    assert evaluate("TKN-GOLD-002") == evaluate("TKN-UST-3M-003") == "CUSTOS-E301"


# ---- Phase 2: frameworks, attestation hashes, revocations, trust ----------


def test_framework_registration_requires_admin(client):
    assert client.post("/v1/frameworks", json={"framework_id": "langchain"}).status_code == 401


def test_a_registered_framework_passes_the_attestation_check(client, agent, monkeypatch):
    passport = AgentPassport.create(
        domain="acme.com", agent_name="framework-bot", framework_id="langchain",
        allowed_actions=["borrow_against"], monetary_limit_per_txn=100000.0,
        asset_classes=["treasury"], principal_key=PRINCIPAL_KEY,
    )
    client.post("/v1/agents", json={
        "agent_id": passport.agent.id, "public_key": public_key_to_b64(passport.public_key),
    }, headers=admin_headers())

    # Unregistered: rejected.
    blocked = client.post("/v1/intent", json=envelope_json(passport))
    assert blocked.status_code == 403
    assert "CUSTOS-E306" in blocked.json()["errors"]

    reg = client.post("/v1/frameworks", json={"framework_id": "langchain"}, headers=admin_headers())
    assert reg.status_code == 201

    allowed = client.post("/v1/intent", json=envelope_json(passport))
    assert allowed.status_code == 200
    assert allowed.json()["verdict"] == "ALLOW"


def test_attestation_hash_registration_requires_admin(client):
    assert client.post("/v1/attestations/hashes", json={
        "framework_id": "langchain", "build_hash": "abc",
    }).status_code == 401


def test_attestation_hash_registration_requires_a_complete_pair(client):
    response = client.post(
        "/v1/attestations/hashes", json={"framework_id": "langchain"}, headers=admin_headers(),
    )
    assert response.status_code == 400


def test_revocation_route_requires_admin(client):
    assert client.post("/v1/revocations", json={
        "subject_id": "did:web:acme.com:agents:bot", "subject_type": "agent",
    }).status_code == 401


def test_revocation_route_blocks_and_reinstate_route_restores(client, agent):
    revoke = client.post("/v1/revocations", json={
        "subject_id": agent.agent.id, "subject_type": "agent", "reason": "compromised",
    }, headers=admin_headers())
    assert revoke.status_code == 201

    blocked = client.post("/v1/intent", json=envelope_json(agent))
    assert blocked.status_code == 403
    assert "CUSTOS-E400" in blocked.json()["errors"]

    reinstate = client.delete(f"/v1/revocations/{agent.agent.id}", headers=admin_headers())
    assert reinstate.status_code == 200

    restored = client.post("/v1/intent", json=envelope_json(agent))
    assert restored.status_code == 200


def test_reinstating_an_unknown_subject_is_404(client):
    response = client.delete("/v1/revocations/did:web:nobody.com:agents:x", headers=admin_headers())
    assert response.status_code == 404


def test_trust_score_route_returns_zero_for_an_unknown_agent(client):
    response = client.get("/v1/trust/did:web:acme.com:agents:unknown")
    assert response.status_code == 200
    body = response.json()
    assert body["score"] == 0.0
    assert body["history"]["total_intents"] == 0


def test_trust_score_route_reflects_recorded_intents(client, agent):
    client.post("/v1/intent", json=envelope_json(agent))
    response = client.get(f"/v1/trust/{agent.agent.id}")
    body = response.json()
    assert body["history"]["total_intents"] == 1
    assert body["history"]["successful_intents"] == 1
    assert body["score"] > 0.0


def test_the_configured_oracle_timeout_clears_the_measured_feed_latency(monkeypatch):
    """gateway.config supplies the timeout the server actually runs with, so a correct
    default on TreasuryOracle is not enough. Treasury's OData feed was measured at
    8.2-9.5 s cold on 2026-08-22; the former 3.0 s default cut every fetch short."""
    monkeypatch.delenv("CUSTOS_ORACLE_TIMEOUT", raising=False)
    import importlib

    from gateway import config as config_module

    reloaded = importlib.reload(config_module)
    try:
        assert reloaded.ORACLE_TIMEOUT_SECONDS >= 12.0
    finally:
        importlib.reload(config_module)


# ---- downstream forwarding: the URL is agent-supplied, so it must be allowlisted ----


class RecordingForward:
    def __init__(self) -> None:
        self.urls: list[str] = []

    async def __call__(self, url, envelope, attestation) -> dict:
        self.urls.append(url)
        return {"status_code": 200, "body": {"accepted": True}}


def downstream_json(passport, url):
    envelope = create_envelope(passport, Action.BORROW_AGAINST, "TKN-UST-3M-001",
                               {"amount": 50000, "currency": "USD", "downstream": url})
    return sign_envelope(envelope, passport.private_key).model_dump(mode="json", by_alias=True)


@pytest.fixture
def forwarded(monkeypatch):
    recorder = RecordingForward()
    monkeypatch.setattr(server, "forward", recorder)
    monkeypatch.setattr(server.config, "DOWNSTREAM_ALLOWLIST", ("http://127.0.0.1:9000",))
    return recorder


def test_an_allowlisted_downstream_is_forwarded(client, agent, forwarded):
    response = client.post("/v1/intent", json=downstream_json(agent, "http://127.0.0.1:9000/loan"))
    assert response.status_code == 200
    assert forwarded.urls == ["http://127.0.0.1:9000/loan"]


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/",   # not listed at all
    "http://127.0.0.1:9001/loan",                  # listed host, other port
    "https://127.0.0.1:9000/loan",                 # listed host, other scheme
    "http://127.0.0.1:9000@evil.test/loan",        # userinfo trick that beats a prefix match
])
def test_a_downstream_off_the_allowlist_is_never_contacted(client, agent, forwarded, url):
    response = client.post("/v1/intent", json=downstream_json(agent, url))
    assert forwarded.urls == []
    assert response.status_code == 502
    body = response.json()
    assert body["attestation"]["verdict"] == "ALLOW"
    assert body["downstream"]["errors"] == ["CUSTOS-E502"]


def test_forwarding_is_disabled_when_no_allowlist_is_configured(client, agent, forwarded, monkeypatch):
    monkeypatch.setattr(server.config, "DOWNSTREAM_ALLOWLIST", ())
    response = client.post("/v1/intent", json=downstream_json(agent, "http://127.0.0.1:9000/loan"))
    assert forwarded.urls == []
    assert response.status_code == 502


def test_a_nan_amount_cannot_switch_off_the_daily_limit(client, agent):
    payload = envelope_json(agent)
    payload["intent"]["parameters"]["amount"] = float("nan")
    response = client.post("/v1/intent", content=json.dumps(payload), headers={"content-type": "application/json"})
    assert response.status_code == 400
    assert response.json()["errors"] == ["CUSTOS-E103"]
    assert server.trust.day_total(agent.agent.id) == 0


def test_the_attestation_names_the_currency_it_approved(client, agent):
    assert client.post("/v1/intent", json=envelope_json(agent)).json()["currency"] == "USD"


def test_a_price_backed_asset_is_attested_against_its_feed(client, agent, monkeypatch):
    class GoldOracle:
        async def get_observation(self, feed: str) -> Observation:
            stamp = datetime.now(timezone.utc)
            return Observation(source="test-oracle", feed=feed, observed_price="3500.25",
                               record_date=stamp.date(), fetched_at=stamp)

    monkeypatch.setattr(server, "oracle", GoldOracle())
    treasury = server.registry.get_claim("TKN-UST-3M-001")
    server.registry.update_claim(treasury.asset_id, underlying_tenor=None, feed="spot:PAXG-USD",
                                 claimed_yield_bps=None, claimed_nav_per_token="3500",
                                 claimed_backing_usd="35000000000")
    body = client.post("/v1/intent", json=envelope_json(agent)).json()
    assert body["verdict"] == "ALLOW"
    assert body["reference"]["feed"] == "spot:PAXG-USD"
    assert body["reference"]["observed_price"] == "3500.25"
    assert verify_record(body, b64_to_public_key(client.get("/v1/pubkey").json()["public_key"]))


# ---- issuer-signed claims ----------------------------------------------------

ISSUER_KEY = Ed25519PrivateKey.generate()


def issued(**overrides) -> Claim:
    return Claim(**{"asset_id": "ACME-TBILL", "issuer": "Acme Fund", "underlying_tenor": "3M",
                    "claimed_nav_per_token": "1.00", "claimed_backing_usd": "1000", "tokens_outstanding": "1000",
                    "claimed_yield_bps": 400, "last_attested_at": datetime.now(timezone.utc),
                    "chain": "ethereum", "contract_address": "0xabc", **overrides})


def publish(client, claim: Claim, key=ISSUER_KEY, **tampered):
    body = sign_claim(claim, key).model_dump(mode="json")
    body["claim"].update(tampered)
    return client.post("/v1/claims", json=body)


@pytest.fixture
def issuer(client):
    assert client.post("/v1/issuers", json={
        "issuer": "Acme Fund", "public_key": public_key_to_b64(ISSUER_KEY.public_key()),
    }, headers=admin_headers()).status_code == 201


def test_pinning_an_issuer_requires_admin(client):
    key = public_key_to_b64(ISSUER_KEY.public_key())
    assert client.post("/v1/issuers", json={"issuer": "Acme Fund", "public_key": key}).status_code == 401


def test_an_agent_can_transact_on_a_claim_its_issuer_signed(client, agent, issuer):
    assert client.post("/v1/intent", json=envelope_json(agent, asset="ACME-TBILL")).json()["errors"] == ["CUSTOS-E303"]
    assert publish(client, issued()).status_code == 201
    assert client.post("/v1/intent", json=envelope_json(agent, asset="ACME-TBILL")).json()["verdict"] == "ALLOW"


def test_a_claim_from_an_unpinned_issuer_is_refused(client):
    assert publish(client, issued()).status_code == 401


def test_a_claim_not_signed_by_its_own_issuer_is_refused(client, issuer):
    assert publish(client, issued(), key=Ed25519PrivateKey.generate()).status_code == 401
    assert publish(client, issued(), claimed_backing_usd="999999").status_code == 401
    assert client.get("/v1/assets/ACME-TBILL").status_code == 404


def test_an_old_claim_cannot_be_replayed_over_a_newer_one(client, issuer):
    """A claim is public, so anyone could resubmit last week's better numbers."""
    older = issued(last_attested_at=datetime.now(timezone.utc) - timedelta(hours=2))
    assert publish(client, older).status_code == 201
    assert publish(client, issued(claimed_backing_usd="500")).status_code == 201
    assert publish(client, older).status_code == 409
    assert server.registry.get_claim("ACME-TBILL").claimed_backing_usd == 500


def test_a_future_dated_claim_is_refused(client, issuer):
    """Accepted, it would block every honest update until that date."""
    future = issued(last_attested_at=datetime.now(timezone.utc) + timedelta(hours=1))
    assert publish(client, future).status_code == 422


def test_an_issuer_cannot_take_over_another_issuers_asset(client, issuer):
    assert publish(client, issued(asset_id="TKN-UST-3M-001")).status_code == 409


def test_a_revoked_issuer_cannot_publish(client, issuer):
    client.post("/v1/revocations", json={"subject_id": "Acme Fund", "subject_type": "issuer", "action": "revoke"},
                headers=admin_headers())
    assert publish(client, issued()).status_code == 403


def test_a_published_claim_is_stored(client, issuer):
    publish(client, issued())
    assert Claim.model_validate(server.storage.items("claim")["ACME-TBILL"]).issuer == "Acme Fund"
