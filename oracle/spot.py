"""Live prices from two exchanges that must agree, so one bad venue cannot set the price."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from decimal import Decimal

import httpx

from custos_protocol.models import Observation
from oracle.feed import HttpFeed, require_text
from oracle.treasury import UnsupportedTenor

# Our pair (Coinbase's spelling) -> Kraken's. PAXG is one troy ounce of gold.
KRAKEN_PAIRS = {"BTC-USD": "XBTUSD", "ETH-USD": "ETHUSD", "PAXG-USD": "PAXGUSD"}
MAX_DISAGREEMENT = Decimal("0.01")


class SpotOracle(HttpFeed):
    """`spot:BTC-USD`: the midpoint of Coinbase and Kraken."""

    cache_ttl_seconds = 30

    async def _observe(self, client: httpx.AsyncClient, symbol: str) -> Observation:
        if symbol not in KRAKEN_PAIRS:
            raise UnsupportedTenor(f"spot:{symbol}")
        first, second = await asyncio.gather(
            require_text(client, f"https://api.coinbase.com/v2/prices/{symbol}/spot"),
            require_text(client, f"https://api.kraken.com/0/public/Ticker?pair={KRAKEN_PAIRS[symbol]}"),
        )
        coinbase = Decimal(json.loads(first)["data"]["amount"])
        (ticker,) = json.loads(second)["result"].values()
        kraken = (Decimal(ticker["a"][0]) + Decimal(ticker["b"][0])) / 2
        if not (coinbase > 0 and kraken > 0 and abs(coinbase - kraken) <= MAX_DISAGREEMENT * min(coinbase, kraken)):
            raise ValueError(f"exchanges disagree: Coinbase {coinbase}, Kraken {kraken}")
        now = datetime.now(timezone.utc)
        return Observation(source="api.coinbase.com+api.kraken.com", dataset="spot", feed=f"spot:{symbol}",
                           observed_price=(coinbase + kraken) / 2, record_date=now.date(), fetched_at=now)
