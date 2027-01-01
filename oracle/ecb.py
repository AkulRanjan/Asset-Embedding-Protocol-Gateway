"""European Central Bank feeds: euro area government yields and reference exchange rates."""

from __future__ import annotations

import csv
import io
import re
from datetime import date, datetime, timezone
from decimal import Decimal

import httpx

from custos_protocol.models import Observation
from oracle.feed import HttpFeed, require_text
from oracle.treasury import UnsupportedTenor

ECB_BASE = "https://data-api.ecb.europa.eu/service/data"
YIELD_TENORS = frozenset({"3M", "6M", "1Y", "2Y", "3Y", "5Y", "7Y", "10Y", "20Y", "30Y"})


async def _latest(client: httpx.AsyncClient, series: str) -> tuple[date, Decimal]:
    text = await require_text(client, f"{ECB_BASE}/{series}?lastNObservations=1&format=csvdata")
    row = list(csv.DictReader(io.StringIO(text)))[-1]
    return date.fromisoformat(row["TIME_PERIOD"]), Decimal(row["OBS_VALUE"])


class EcbYieldOracle(HttpFeed):
    """`ecb-yc:3M`: spot rate on AAA-rated euro area government bonds. Can be negative."""

    async def _observe(self, client: httpx.AsyncClient, symbol: str) -> Observation:
        if symbol not in YIELD_TENORS:
            raise UnsupportedTenor(f"ecb-yc:{symbol}")
        day, percent = await _latest(client, f"YC/B.U2.EUR.4F.G_N_A.SV_C_YM.SR_{symbol}")
        return Observation(source="data-api.ecb.europa.eu", dataset="YC", feed=f"ecb-yc:{symbol}",
                           observed_yield_bps=round(percent * 100), record_date=day,
                           fetched_at=datetime.now(timezone.utc))


class EcbFxOracle(HttpFeed):
    """`ecb-fx:EURUSD`: how many dollars one euro buys. The ECB only quotes against the euro."""

    async def _observe(self, client: httpx.AsyncClient, symbol: str) -> Observation:
        if not re.fullmatch(r"EUR[A-Z]{3}", symbol):
            raise UnsupportedTenor(f"ecb-fx:{symbol}")
        day, rate = await _latest(client, f"EXR/D.{symbol[3:]}.EUR.SP00.A")
        return Observation(source="data-api.ecb.europa.eu", dataset="EXR", feed=f"ecb-fx:{symbol}",
                           observed_price=rate, record_date=day, fetched_at=datetime.now(timezone.utc))
