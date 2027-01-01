"""ECB and spot-price adapters, against the response shapes recorded from the live services."""

from __future__ import annotations

import asyncio
from datetime import date
from decimal import Decimal

import httpx
import pytest

from oracle.ecb import EcbFxOracle, EcbYieldOracle
from oracle.spot import SpotOracle
from oracle.treasury import UnsupportedTenor


def observe(factory, symbol, handler, *, times=1):
    requests: list[httpx.Request] = []

    def recording(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return handler(request)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(recording)) as client:
            feed = factory(client=client)
            for _ in range(times):
                observation = await feed.get_observation(symbol)
            return observation

    return asyncio.run(run()), requests


def ecb(value: str, day: str = "2026-12-29"):
    return lambda _: httpx.Response(200, text=f"KEY,FREQ,TIME_PERIOD,OBS_VALUE\nSERIES,B,{day},{value}\n")


def test_a_euro_yield_is_reported_in_basis_points():
    observation, requests = observe(EcbYieldOracle, "3M", ecb("2.8183637913"))
    assert observation.market_feed == "ecb-yc:3M"
    assert observation.observed_yield_bps == 282
    assert observation.record_date == date(2026, 12, 29)
    assert requests[0].url.path.endswith("/YC/B.U2.EUR.4F.G_N_A.SV_C_YM.SR_3M")


def test_a_negative_euro_yield_is_kept():
    observation, _ = observe(EcbYieldOracle, "3M", ecb("-0.6"))
    assert observation.observed_yield_bps == -60


def test_an_fx_rate_is_an_exact_price():
    observation, requests = observe(EcbFxOracle, "EURUSD", ecb("1.0585"))
    assert observation.market_feed == "ecb-fx:EURUSD"
    assert observation.observed_price == Decimal("1.0585")
    assert requests[0].url.path.endswith("/EXR/D.USD.EUR.SP00.A")


@pytest.mark.parametrize("factory, symbol", [
    (EcbYieldOracle, "99Q"), (EcbYieldOracle, "3M/../x"), (EcbFxOracle, "USDEUR"), (EcbFxOracle, "EUR../"),
    (EcbFxOracle, "EURusd"), (SpotOracle, "DOGE-USD"), (SpotOracle, ""),
])
def test_an_unknown_symbol_is_unsupported_and_never_requested(factory, symbol):
    """The symbol goes into a URL, so anything off the known list must not reach the network."""
    def refuse(request):
        raise AssertionError(f"requested {request.url}")

    with pytest.raises(UnsupportedTenor):
        observe(factory, symbol, refuse)


@pytest.mark.parametrize("handler", [
    lambda _: httpx.Response(404, text="No Series was returned"),
    lambda _: httpx.Response(200, text=""),
    lambda _: httpx.Response(200, text="<html>maintenance</html>"),
    ecb(""), ecb("NaN"), ecb("1.05", day="not-a-date"), ecb("0"),
])
def test_a_bad_ecb_response_fails_closed(handler):
    assert observe(EcbFxOracle, "EURUSD", handler)[0] is None


def test_a_transport_error_is_retried_once_then_fails_closed():
    def down(request):
        raise httpx.ConnectError("down", request=request)

    observation, requests = observe(EcbFxOracle, "EURUSD", down)
    assert observation is None and len(requests) == 2


def test_a_second_call_is_served_from_the_cache():
    observation, requests = observe(EcbFxOracle, "EURUSD", ecb("1.0585"), times=2)
    assert observation.cache_hit is True and len(requests) == 1


def exchanges(coinbase, kraken):
    def handler(request):
        if request.url.host == "api.coinbase.com":
            return httpx.Response(200, json={"data": {"amount": coinbase, "base": "BTC", "currency": "USD"}})
        return httpx.Response(200, json={"error": [], "result": {"XXBTZUSD": {"a": [kraken, "1"], "b": [kraken, "1"]}}})
    return handler


def test_a_spot_price_is_the_midpoint_of_two_exchanges():
    observation, requests = observe(SpotOracle, "BTC-USD", exchanges("49000", "49100"))
    assert observation.observed_price == Decimal("49050")
    assert observation.market_feed == "spot:BTC-USD"
    assert {request.url.host for request in requests} == {"api.coinbase.com", "api.kraken.com"}


def test_exchanges_that_disagree_fail_closed():
    """One bad venue must not set the price on its own."""
    assert observe(SpotOracle, "BTC-USD", exchanges("49000", "49600"))[0] is None


@pytest.mark.parametrize("coinbase, kraken", [("0", "0"), ("-1", "-1"), ("NaN", "49000"), ("49000", "NaN"), ("x", "49000")])
def test_a_nonsense_spot_price_fails_closed(coinbase, kraken):
    assert observe(SpotOracle, "BTC-USD", exchanges(coinbase, kraken))[0] is None


def test_one_exchange_down_fails_closed():
    def handler(request):
        if request.url.host == "api.kraken.com":
            return httpx.Response(200, json={"error": ["EService:Unavailable"]})
        return exchanges("49000", "49000")(request)

    assert observe(SpotOracle, "BTC-USD", handler)[0] is None
