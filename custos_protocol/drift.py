"""Asset truth: is this claim plausible against the live market for its feed?

A pure function of (claim, observation, config). No I/O, no environment reads —
thresholds arrive as a value object so the layer is testable in isolation.

This is a plausibility check against market rates, not an audit of a fund's
private NAV or holdings.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from custos_protocol.errors import CustosErrorCode
from custos_protocol.models import AssetScores, Claim, Observation


@dataclass(frozen=True)
class FeedRule:
    """What differs between feeds. `None` falls back to the DriftConfig-wide value."""

    max_age_days: int
    drift_threshold: float | None = None
    max_fetch_age_seconds: float | None = None   # for live prices, where a day is far too coarse
    allow_negative: bool = False


FEED_RULES: Mapping[str, FeedRule] = {
    # Published one business day late, so the Tuesday after Easter still shows the Wednesday before.
    "ecb-yc": FeedRule(max_age_days=6, allow_negative=True),
    "ecb-fx": FeedRule(max_age_days=5, drift_threshold=0.01),
    "spot": FeedRule(max_age_days=1, max_fetch_age_seconds=300),
}


@dataclass(frozen=True)
class DriftConfig:
    staleness_threshold_hours: float = 24.0
    drift_threshold: float = 0.02
    backing_floor: float = 1.0
    max_observation_age_days: int = 4
    zero_yield_abs_tolerance_bps: int = 10
    clock_skew_seconds: int = 5
    # Keyed by feed prefix ("spot" for "spot:BTC-USD"). A feed without a rule uses the values above.
    feed_rules: Mapping[str, FeedRule] = field(default_factory=lambda: FEED_RULES)

    def rule_for(self, feed: str) -> FeedRule:
        return self.feed_rules.get(feed.partition(":")[0]) or FeedRule(self.max_observation_age_days)


@dataclass(frozen=True)
class AssetTruthFailure:
    code: CustosErrorCode
    detail: str
    scores: AssetScores | None = None
    reference: dict[str, Any] | None = None


def market_reference(claim: Claim, observation: Observation) -> dict[str, Any]:
    """What the verdict was based on. Decimals become strings so a signed record stays exact."""
    reference = {
        "source": observation.source,
        "feed": observation.market_feed,
        "record_date": observation.record_date.isoformat(),
    }
    if observation.observed_price is not None:
        return {**reference, "claimed_nav_per_token": str(claim.claimed_nav_per_token),
                "observed_price": str(observation.observed_price)}
    return {**reference, "tenor": observation.market_feed.partition(":")[2],
            "claimed_yield_bps": claim.claimed_yield_bps,
            "observed_yield_bps": observation.observed_yield_bps}


def check_asset_truth(
    claim: Claim | None,
    observation: Observation | None,
    config: DriftConfig,
    *,
    now: datetime | None = None,
) -> AssetScores | AssetTruthFailure:
    now = now or datetime.now(timezone.utc)

    # 1. Unknown asset — nothing to evaluate.
    if claim is None:
        return AssetTruthFailure(
            CustosErrorCode.UNKNOWN_ASSET,
            "The requested asset is not present in the claim registry.",
        )

    # 2. No market data — fail closed. This is the load-bearing guarantee.
    if observation is None:
        return AssetTruthFailure(
            CustosErrorCode.ORACLE_UNAVAILABLE,
            "The market oracle could not be reached; Custos fails closed.",
        )

    feed = claim.market_feed
    if observation.market_feed != feed or (observation.observed_price is None) != (claim.claimed_yield_bps is not None):
        return AssetTruthFailure(
            CustosErrorCode.ORACLE_UNAVAILABLE,
            f"The observation does not answer for the claim's feed {feed}; Custos fails closed.",
        )

    reference = market_reference(claim, observation)
    rule = config.rule_for(feed)
    drift_threshold = config.drift_threshold if rule.drift_threshold is None else rule.drift_threshold

    # 3. The observation itself is too old to be evidence.
    age_days = (now.date() - observation.record_date).days
    if age_days > rule.max_age_days:
        return AssetTruthFailure(
            CustosErrorCode.ORACLE_DATA_STALE,
            f"Market observation is {age_days} days old; maximum is {rule.max_age_days}.",
            reference=reference,
        )
    fetch_age = (now - observation.fetched_at).total_seconds()
    if rule.max_fetch_age_seconds is not None and fetch_age > rule.max_fetch_age_seconds:
        return AssetTruthFailure(
            CustosErrorCode.ORACLE_DATA_STALE,
            f"Market price is {fetch_age:.0f}s old; maximum is {rule.max_fetch_age_seconds:.0f}s.",
            reference=reference,
        )

    # 4. A future-dated claim must not defeat the staleness check.
    grace = timedelta(seconds=config.clock_skew_seconds)
    if claim.last_attested_at > now + grace:
        return AssetTruthFailure(
            CustosErrorCode.CLAIM_FUTURE_DATED,
            f"Claim is attested {(claim.last_attested_at - now).total_seconds():.0f}s in the future.",
            reference=reference,
        )

    # 5. Staleness.
    staleness_hours = max(0.0, (now - claim.last_attested_at).total_seconds() / 3600)
    scores = AssetScores(
        staleness_hours=round(staleness_hours, 2),
        staleness_threshold_hours=config.staleness_threshold_hours,
    )
    if staleness_hours > config.staleness_threshold_hours:
        return AssetTruthFailure(
            CustosErrorCode.CLAIM_STALE,
            f"Claim was last attested {staleness_hours:.2f} hours ago; "
            f"threshold is {config.staleness_threshold_hours:.1f} hours.",
            scores=scores,
            reference=reference,
        )

    # 6-7. Drift from the market. Price and yield claims differ only in what is compared.
    if observation.observed_price is not None:
        nav, price = claim.claimed_nav_per_token, observation.observed_price
        drift_value = float(abs(price - nav) / price)
        exceeded = drift_value > drift_threshold
        drift_detail = (f"Claimed NAV per token {nav} diverges {drift_value:.2%} from the observed {feed} "
                        f"price of {price}; threshold is {drift_threshold:.1%}.")
        scores = scores.model_copy(update={
            "price_drift": round(drift_value, 6), "price_drift_threshold": drift_threshold,
        })
    else:
        # A negative yield is impossible data on most feeds. Zero is legal on all of them.
        observed = observation.observed_yield_bps
        if observed < 0 and not rule.allow_negative:
            return AssetTruthFailure(
                CustosErrorCode.ORACLE_DATA_STALE,
                f"Market oracle returned a negative yield of {observed} bps.",
                scores=scores,
                reference=reference,
            )

        # Relative drift is meaningless at or below zero, so fall back to an
        # absolute basis-point comparison.
        if observed <= 0:
            drift_value = float(abs(claim.claimed_yield_bps - observed))
            threshold: float = float(config.zero_yield_abs_tolerance_bps)
            basis = "absolute"
            drift_detail = (
                f"Claimed yield {claim.claimed_yield_bps} bps differs by {drift_value:.0f} bps "
                f"from an observed {feed} yield of {observed} bps; tolerance is {threshold:.0f} bps."
            )
        else:
            drift_value = abs(observed - claim.claimed_yield_bps) / observed
            threshold = drift_threshold
            basis = "relative"
            drift_detail = (
                f"Claimed yield {claim.claimed_yield_bps} bps diverges {drift_value:.2%} from observed "
                f"{feed} yield of {observed} bps; threshold is {threshold:.1%}."
            )
        exceeded = drift_value > threshold
        scores = scores.model_copy(update={
            "yield_drift": round(drift_value, 6),
            "yield_drift_threshold": threshold,
            "yield_drift_basis": basis,
        })
    if exceeded:
        return AssetTruthFailure(
            CustosErrorCode.YIELD_DRIFT_EXCEEDED, drift_detail,
            scores=scores, reference=reference,
        )

    # 8. Backing ratio. Exact Decimal arithmetic; the float cast is for reporting only.
    #
    # This is a floor check only, by design: a ratio far above the floor (e.g. 10x)
    # signals an implausible feed exactly as loudly as a ratio below it, but the
    # 30-code CUSTOS-Exxx taxonomy is fixed (see AGENTS.md) and has no code reserved
    # for "over-backed". `backing_ratio` is still returned in `scores` so a caller
    # can apply its own ceiling policy without Custos needing a new error code.
    implied_liability = claim.tokens_outstanding * claim.claimed_nav_per_token
    ratio = float(claim.claimed_backing_usd / implied_liability)
    scores = scores.model_copy(update={
        "backing_ratio": round(ratio, 6),
        "backing_ratio_floor": config.backing_floor,
    })
    if ratio < config.backing_floor:
        return AssetTruthFailure(
            CustosErrorCode.BACKING_RATIO_BELOW_FLOOR,
            f"Backing ratio is {ratio:.4f}; floor is {config.backing_floor:.4f}.",
            scores=scores, reference=reference,
        )

    return scores
