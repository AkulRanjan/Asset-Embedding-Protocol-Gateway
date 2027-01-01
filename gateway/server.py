"""HTTP surface. Parse, resolve domain inputs, verify, sign, render."""

from __future__ import annotations

import asyncio
import logging
import time
from decimal import Decimal
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ValidationError

from claims import ClaimRegistry
from custos_protocol.attestation import RecordSigner
from custos_protocol.crypto import load_private_key
from custos_protocol.delegation import DelegationConfig
from custos_protocol.envelope import VALUE_MOVING_ACTIONS, envelope_hash
from custos_protocol.errors import CustosErrorCode, http_status_for
from custos_protocol.models import AgentHistory, CustosEnvelope, TrustScore, VerificationTier
from custos_protocol.revocation import RevocationStore, SubjectType
from custos_protocol.trust import TrustEngine
from custos_protocol.verification import verify_intent
from gateway import config
from gateway.attestations import AttestationRegistry
from gateway.auth import require_admin
from gateway.keys import AgentAlreadyRegistered, AgentKeyRegistry
from gateway.proxy import forward, is_allowed
from oracle.ecb import EcbFxOracle, EcbYieldOracle
from oracle.router import OracleRouter
from oracle.spot import SpotOracle
from oracle.treasury import TreasuryOracle, UnsupportedTenor

app = FastAPI(
    title="Custos Gateway",
    version="1.0.0",
    description="Pre-transaction asset-truth attestation for autonomous agents.",
)

logger = logging.getLogger(__name__)

registry = ClaimRegistry()
oracle = OracleRouter({
    "ust": TreasuryOracle(
        timeout_seconds=config.ORACLE_TIMEOUT_SECONDS,
        cache_ttl_seconds=config.ORACLE_CACHE_TTL_SECONDS,
    ),
    "ecb-yc": EcbYieldOracle(timeout_seconds=config.ORACLE_TIMEOUT_SECONDS),
    "ecb-fx": EcbFxOracle(timeout_seconds=config.ORACLE_TIMEOUT_SECONDS),
    "spot": SpotOracle(timeout_seconds=config.ORACLE_TIMEOUT_SECONDS),
})
revocations = RevocationStore()
agent_keys = AgentKeyRegistry()
# Roots of authority. Separate from agent_keys so a registered agent can never sign a root grant.
principal_keys = AgentKeyRegistry()
trust = TrustEngine()
attestations = AttestationRegistry()
drift_config = config.load_drift_config()
def _create_signer() -> RecordSigner:
    if config.PRIVATE_KEY_PATH:
        return RecordSigner(
            load_private_key(Path(config.PRIVATE_KEY_PATH)),
            ttl_seconds=config.ATTESTATION_TTL_SECONDS,
        )
    logger.warning(
        "CUSTOS_PRIVATE_KEY is not configured; using an ephemeral gateway signing key. "
        "Attestations will become unverifiable after restart."
    )
    return RecordSigner(ttl_seconds=config.ATTESTATION_TTL_SECONDS)


signer = _create_signer()


def _render(model: Any, status_code: int = 200) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=jsonable_encoder(model))


def _deny(envelope_hash_value: str, agent_id: str, asset_id: str | None,
          errors: list[CustosErrorCode], detail: str,
          scores=None, reference=None) -> JSONResponse:
    denial = signer.sign_denial(
        envelope_hash=envelope_hash_value, agent_id=agent_id, asset_id=asset_id,
        errors=errors, detail=detail, scores=scores, reference=reference,
    )
    return _render(denial, http_status_for(errors[0]))


def _field_errors(exc: RequestValidationError) -> str:
    """Per-field loc/msg, never the submitted value — an error response must not
    echo back potentially sensitive input."""
    parts = [
        f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
        for error in exc.errors()
    ]
    return "; ".join(parts) or "Envelope failed schema validation."


@app.exception_handler(RequestValidationError)
async def _schema_error(_: Request, exc: RequestValidationError) -> JSONResponse:
    denial = signer.sign_denial(
        envelope_hash="", agent_id="", errors=[CustosErrorCode.SCHEMA_INVALID],
        detail=_field_errors(exc),
    )
    return _render(denial, http_status_for(CustosErrorCode.SCHEMA_INVALID))


class AgentRegistration(BaseModel):
    agent_id: str
    public_key: str


@app.post("/v1/agents", status_code=201)
async def register_agent(registration: AgentRegistration, _: None = Depends(require_admin)) -> dict:
    try:
        agent_keys.register(registration.agent_id, registration.public_key)
    except AgentAlreadyRegistered as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An Ed25519 public key is already registered for this agent.",
        ) from exc
    return {"registered": registration.agent_id}


class PrincipalRegistration(BaseModel):
    principal_id: str
    public_key: str


@app.post("/v1/principals", status_code=201)
async def register_principal(registration: PrincipalRegistration, _: None = Depends(require_admin)) -> dict:
    """Pins the key that must sign hop 0 of every grant naming this principal."""
    try:
        principal_keys.register(registration.principal_id, registration.public_key)
    except AgentAlreadyRegistered as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An Ed25519 public key is already registered for this principal.",
        ) from exc
    return {"registered": registration.principal_id}


class FrameworkRegistration(BaseModel):
    framework_id: str


@app.post("/v1/frameworks", status_code=201)
async def register_framework(registration: FrameworkRegistration, _: None = Depends(require_admin)) -> dict:
    attestations.register_framework(registration.framework_id)
    return {"registered": registration.framework_id}


class AttestationHashRegistration(BaseModel):
    framework_id: str | None = None
    build_hash: str | None = None
    agent_id: str | None = None
    system_prompt_hash: str | None = None


@app.post("/v1/attestations/hashes", status_code=201)
async def register_attestation_hash(
    registration: AttestationHashRegistration, _: None = Depends(require_admin),
) -> dict:
    registered: dict[str, str] = {}
    if registration.framework_id and registration.build_hash:
        attestations.register_build_hash(registration.framework_id, registration.build_hash)
        registered["build_hash"] = registration.framework_id
    if registration.agent_id and registration.system_prompt_hash:
        attestations.register_prompt_hash(registration.agent_id, registration.system_prompt_hash)
        registered["system_prompt_hash"] = registration.agent_id
    if not registered:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Supply framework_id and build_hash, and/or agent_id and system_prompt_hash.",
        )
    return {"registered": registered}


class RevocationRequest(BaseModel):
    subject_id: str
    subject_type: SubjectType
    action: str = "revoke"
    reason: str = ""
    duration_seconds: int = 1800


@app.post("/v1/revocations", status_code=201)
async def create_revocation(request: RevocationRequest, _: None = Depends(require_admin)) -> dict:
    if request.action == "suspend":
        revocations.suspend(
            request.subject_id, request.subject_type,
            duration_seconds=request.duration_seconds, reason=request.reason, revoked_by="admin",
        )
    elif request.action == "revoke":
        revocations.revoke(
            request.subject_id, request.subject_type, reason=request.reason, revoked_by="admin",
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="action must be 'revoke' or 'suspend'.",
        )
    if request.subject_type is SubjectType.AGENT:
        trust.record_revocation(request.subject_id)
    return {"subject_id": request.subject_id, "subject_type": request.subject_type.value,
            "action": request.action}


@app.delete("/v1/revocations/{subject_id}")
async def delete_revocation(subject_id: str, _: None = Depends(require_admin)) -> dict:
    if not revocations.reinstate(subject_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active revocation or suspension for that subject.",
        )
    return {"reinstated": subject_id}


@app.get("/v1/trust/{agent_id}", response_model=None)
async def get_trust_score(agent_id: str) -> dict:
    history = trust.get_history(agent_id) or AgentHistory(agent_id=agent_id)
    return _render(TrustScore(agent_id=agent_id, score=trust.score(agent_id), history=history))


async def _resolve(envelope: CustosEnvelope):
    """Returns (claim, observation, feed_error)."""
    claim = registry.get_claim(envelope.intent.target)
    if claim is None:
        return None, None, None
    try:
        observation = await oracle.get_observation(claim.market_feed)
    except UnsupportedTenor:
        return claim, None, CustosErrorCode.TENOR_UNSUPPORTED
    return claim, observation, None


def _log_decision(*, started: float, agent_id: str, asset_id: str | None,
                   tier: str, verdict: str, errors: list[CustosErrorCode]) -> None:
    latency_ms = (time.monotonic() - started) * 1000
    logger.info(
        "intent decision verdict=%s errors=%s agent_id=%s asset_id=%s tier=%s latency_ms=%.2f",
        verdict, [code.value for code in errors], agent_id, asset_id, tier, latency_ms,
    )


@app.post("/v1/intent", response_model=None)
async def post_intent(envelope: CustosEnvelope, request: Request):
    started = time.monotonic()
    digest = envelope_hash(envelope)
    tier = envelope.verification_tier.value

    public_key = agent_keys.get(envelope.agent.id)
    if public_key is None:
        _log_decision(started=started, agent_id=envelope.agent.id, asset_id=envelope.intent.target,
                      tier=tier, verdict="BLOCK", errors=[CustosErrorCode.INVALID_SIGNATURE])
        return _deny(digest, envelope.agent.id, envelope.intent.target,
                     [CustosErrorCode.INVALID_SIGNATURE],
                     f"No registered key for agent {envelope.agent.id}; signature cannot be verified.")

    # Money only moves at Tier 2: the agent declares its own tier, so without this floor
    # it could skip asset truth (Tier 1) or the signed-grant delegation check (Tier 2),
    # and its limits would be the ones it wrote for itself.
    min_tier = (VerificationTier.TIER_2 if envelope.intent.action in VALUE_MOVING_ACTIONS
                else VerificationTier.TIER_0)
    claim = observation = feed_error = None
    if (envelope.verification_tier is not VerificationTier.TIER_0
            or min_tier is not VerificationTier.TIER_0):
        claim, observation, feed_error = await _resolve(envelope)

    result = verify_intent(
        envelope, public_key,
        claim=claim, observation=observation,
        revocation_store=revocations, drift_config=drift_config,
        trust_engine=trust, min_trust_score=config.MIN_TRUST_SCORE,
        registered_frameworks=attestations.frameworks,
        known_build_hashes=attestations.build_hashes,
        known_prompt_hashes=attestations.prompt_hashes,
        request_geo=request.headers.get("X-Custos-Geo"),
        clock_skew_seconds=drift_config.clock_skew_seconds,
        delegation_config=DelegationConfig(principal_keys=principal_keys, agent_keys=agent_keys),
        min_tier=min_tier,
    )
    # An unsupported feed leaves no observation, so asset truth reports E500 — but only
    # after signature, replay, boundaries and revocation have passed. Name the real cause.
    if feed_error is not None and result.errors == [CustosErrorCode.ORACLE_UNAVAILABLE]:
        result = result.model_copy(update={
            "errors": [feed_error],
            "detail": f"This gateway does not support the market feed {claim.market_feed}.",
        })
    _log_decision(started=started, agent_id=envelope.agent.id, asset_id=envelope.intent.target,
                  tier=result.tier_used.value, verdict="ALLOW" if result.passed else "BLOCK",
                  errors=result.errors)

    if not result.passed:
        return _deny(digest, envelope.agent.id, envelope.intent.target,
                     result.errors, result.detail, result.scores, result.reference)

    attestation = signer.sign_attestation(
        envelope_hash=digest, agent_id=envelope.agent.id,
        asset_id=envelope.intent.target, action=envelope.intent.action.value,
        amount=envelope.intent.parameters.get("amount"),
        currency=envelope.currency,
        tier_used=result.tier_used, scores=result.scores, reference=result.reference,
    )

    downstream_url = envelope.intent.parameters.get("downstream")
    if not downstream_url:
        return _render(attestation)

    if not is_allowed(str(downstream_url), config.DOWNSTREAM_ALLOWLIST):
        return _downstream_failure(attestation, "The downstream host is not on this gateway's allowlist.")
    try:
        downstream = await forward(str(downstream_url), envelope, attestation)
    except ConnectionError:
        return _downstream_failure(attestation, "The downstream service could not be reached.")
    return _render({"attestation": attestation, "downstream": downstream})


def _downstream_failure(attestation, detail: str) -> JSONResponse:
    """The verdict stands; the agent keeps its attestation and can deliver it itself."""
    return _render(
        {"attestation": jsonable_encoder(attestation),
         "downstream": {"errors": [CustosErrorCode.DOWNSTREAM_UNREACHABLE.value], "detail": detail}},
        http_status_for(CustosErrorCode.DOWNSTREAM_UNREACHABLE),
    )


@app.get("/v1/assets")
async def list_assets():
    return _render({"assets": registry.list_claims()})


@app.get("/v1/assets/{asset_id}", response_model=None)
async def get_asset(asset_id: str):
    claim = registry.get_claim(asset_id)
    if claim is None:
        return _deny("", "diagnostic", asset_id, [CustosErrorCode.UNKNOWN_ASSET],
                     "The requested asset is not present in the claim registry.")
    try:
        observation = await oracle.get_observation(claim.market_feed)
    except UnsupportedTenor:
        observation = None

    from custos_protocol.drift import check_asset_truth

    evaluation = check_asset_truth(claim, observation, drift_config)
    return _render({"claim": claim, "observation": observation, "evaluation": evaluation})


@app.get("/v1/pubkey")
async def get_public_key():
    return {
        "algorithm": "Ed25519",
        "public_key": signer.public_key_b64,
        "public_key_pem": signer.public_key_pem,
    }


@app.get("/v1/health", response_model=None)
async def health():
    try:
        observation = await oracle.get_observation("ust:3M")
    except UnsupportedTenor:  # pragma: no cover - impossible unless the map changes
        observation = None
    ok = observation is not None
    return _render(
        {"status": "ok" if ok else "degraded",
         "oracle_reachable": ok,
         "observation": observation},
        200 if ok else 503,
    )


@app.get("/demo", include_in_schema=False)
async def live_demo_page():
    return FileResponse(Path(__file__).resolve().parents[1] / "demo" / "live.html")


# ---- demo-only routes, mounted only when CUSTOS_DEMO_MODE is set ----

demo_router = APIRouter()


@demo_router.post("/v1/demo/sync", response_model=None)
async def sync_live_demo_claims(_: None = Depends(require_admin)):
    """Align simulated demo claims to current observations. Never touches a real source of truth."""
    feeds = sorted({claim.market_feed for claim in registry.list_claims()})
    try:
        observations = dict(zip(feeds, await asyncio.gather(*map(oracle.get_observation, feeds))))
    except UnsupportedTenor:
        return _render({"errors": [CustosErrorCode.TENOR_UNSUPPORTED.value]}, 422)
    if None in observations.values():
        return _render({"errors": [CustosErrorCode.ORACLE_UNAVAILABLE.value]}, 503)

    updated = []
    for claim in registry.list_claims():
        price = observations[claim.market_feed].observed_price
        if price is not None:
            nav = price * Decimal("1.07") if claim.asset_id == "TKN-GOLD-002" else price
            changes = {"claimed_nav_per_token": nav, "claimed_backing_usd": nav * claim.tokens_outstanding}
        else:
            observed = observations[claim.market_feed].observed_yield_bps
            if claim.asset_id == "TKN-UST-3M-003":
                observed = max(1, observed - max(40, round(observed * 0.04)))
            changes = {"claimed_yield_bps": observed}
        if registry.update_claim(claim.asset_id, **changes):
            updated.append({"asset_id": claim.asset_id, **changes})

    return _render({
        "mode": "live-market-demo",
        "notice": "Market observations are live; claim records remain simulated in memory.",
        "observations": observations,
        "updated_claims": updated,
    })


if config.DEMO_MODE:
    app.include_router(demo_router)
