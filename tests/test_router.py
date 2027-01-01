from __future__ import annotations

import asyncio

import pytest

from oracle.router import OracleRouter
from oracle.treasury import UnsupportedTenor


class Recorder:
    def __init__(self) -> None:
        self.symbols: list[str] = []

    async def get_observation(self, symbol: str) -> None:
        self.symbols.append(symbol)


def test_a_feed_reaches_the_adapter_for_its_prefix_without_the_prefix():
    ust, spot = Recorder(), Recorder()
    router = OracleRouter({"ust": ust, "spot": spot})
    asyncio.run(router.get_observation("spot:BTC-USD"))
    assert (ust.symbols, spot.symbols) == ([], ["BTC-USD"])


@pytest.mark.parametrize("feed", ["nope:3M", "3M", ""])
def test_a_feed_with_no_adapter_is_unsupported(feed):
    with pytest.raises(UnsupportedTenor):
        asyncio.run(OracleRouter({"ust": Recorder()}).get_observation(feed))
