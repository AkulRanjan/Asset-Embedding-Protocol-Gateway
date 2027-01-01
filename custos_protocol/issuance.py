"""Issuer-signed claims: who says this asset is backed, and proof that they said it."""

from __future__ import annotations

from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from custos_protocol.canonical import get_signable_payload
from custos_protocol.crypto import sign_data, verify_signature
from custos_protocol.models import Claim, Proof, SignedClaim


def sign_claim(claim: Claim, issuer_key: Ed25519PrivateKey, *, now: datetime | None = None) -> SignedClaim:
    """The issuer signs the canonical claim, with every unset field present as null."""
    return SignedClaim(claim=claim, proof=Proof(
        created=(now or datetime.now(timezone.utc)).replace(microsecond=0),
        verification_method=f"{claim.issuer}#keys-1",
        proof_value=sign_data(issuer_key, get_signable_payload(claim, exclude=set())),
    ))


def verify_claim(signed: SignedClaim, issuer_key: Ed25519PublicKey) -> bool:
    """`issuer_key` must be pinned out of band for `signed.claim.issuer`."""
    return verify_signature(issuer_key, get_signable_payload(signed.claim, exclude=set()), signed.proof.proof_value)
