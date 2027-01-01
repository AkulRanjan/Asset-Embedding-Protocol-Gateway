"""Routes a market feed such as "ust:3M" to the adapter registered for its prefix."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol

from custos_protocol.models import Observation
from oracle.treasury import UnsupportedTenor


class FeedAdapter(Protocol):
    async def get_observation(self, symbol: str, /) -> Observation | None: ...


class OracleRouter:
    def __init__(self, adapters: Mapping[str, FeedAdapter]) -> None:
        self._adapters = adapters

    async def get_observation(self, feed: str) -> Observation | None:
        prefix, _, symbol = feed.partition(":")
        adapter = self._adapters.get(prefix)
        if adapter is None:
            raise UnsupportedTenor(feed)
        return await adapter.get_observation(symbol)
