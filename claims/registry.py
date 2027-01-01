from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from custos_protocol.models import Claim


DEMO_SEED = Path(__file__).with_name("seed.json")


class ClaimConflict(ValueError):
    """The claim may not replace the one already published for its asset."""


class ClaimRegistry:
    """Starts with the demo claims unless `seed_path` is None; their offsets are relative to load time."""

    def __init__(self, seed_path: Path | None = DEMO_SEED) -> None:
        raw_claims = json.loads(seed_path.read_text(encoding="utf-8")) if seed_path else []
        now = datetime.now(timezone.utc)
        self._claims: dict[str, Claim] = {}
        for raw in raw_claims:
            offset = raw.pop("last_attested_offset_hours")
            raw["last_attested_at"] = now + timedelta(hours=float(offset))
            claim = Claim.model_validate(raw)
            self._claims[claim.asset_id] = claim

    def get_claim(self, asset_id: str) -> Claim | None:
        return self._claims.get(asset_id)

    def list_claims(self) -> list[Claim]:
        return list(self._claims.values())

    def publish(self, claim: Claim) -> None:
        """The caller has already authenticated the issuer's signature."""
        current = self._claims.get(claim.asset_id)
        if current is not None:
            if current.issuer != claim.issuer:
                raise ClaimConflict(f"{claim.asset_id} belongs to another issuer.")
            # Claims are public, so without this anyone could replay an older, better-looking one.
            if claim.last_attested_at <= current.last_attested_at:
                raise ClaimConflict(f"{claim.asset_id} already has a claim at least as recent.")
        self._claims[claim.asset_id] = claim

    def update_claim(self, asset_id: str, **updates: object) -> Claim | None:
        """Replace a simulated claim in memory; used only by the interactive demo sync."""
        claim = self._claims.get(asset_id)
        if claim is None:
            return None
        # model_copy(update=...) would skip validators entirely; merge into the
        # existing dump and re-validate so an update can never install a value the
        # schema itself forbids (e.g. a negative yield or zero tokens_outstanding).
        updated = Claim.model_validate({**claim.model_dump(), **updates})
        self._claims[asset_id] = updated
        return updated
