"""What every simple GET feed shares: caching, one retry, and failing closed."""

from __future__ import annotations

import logging

import httpx

from custos_protocol.models import Observation
from oracle.cache import TTLCache
from oracle.treasury import UnsupportedTenor, fetch_text

logger = logging.getLogger(__name__)

# Daily series change once a day, and the ECB takes 6-8 s to answer, so one request an
# hour is plenty. Deliberately not CUSTOS_CACHE_TTL: raising that must not age live prices.
DAILY_CACHE_TTL_SECONDS = 3600


class HttpFeed:
    cache_ttl_seconds = DAILY_CACHE_TTL_SECONDS

    def __init__(self, *, client: httpx.AsyncClient | None = None, timeout_seconds: float = 15.0) -> None:
        self._client = client
        self._timeout_seconds = timeout_seconds
        self._cache: TTLCache[Observation] = TTLCache(self.cache_ttl_seconds)

    async def _observe(self, client: httpx.AsyncClient, symbol: str) -> Observation:
        """Raises UnsupportedTenor for an unknown symbol, before any request is made."""
        raise NotImplementedError

    async def get_observation(self, symbol: str) -> Observation | None:
        cached = self._cache.get(symbol)
        if cached is not None:
            return cached.model_copy(update={"cache_hit": True})
        client = self._client or httpx.AsyncClient(timeout=self._timeout_seconds)
        try:
            observation = await self._observe(client, symbol)
        except UnsupportedTenor:
            raise
        except (httpx.HTTPError, ValueError, LookupError, TypeError, ArithmeticError) as exc:
            logger.warning("%s has no usable %s observation: %r", type(self).__name__, symbol, exc)
            return None
        finally:
            if self._client is None:
                await client.aclose()
        self._cache.set(symbol, observation)
        return observation


async def require_text(client: httpx.AsyncClient, url: str) -> str:
    body = await fetch_text(client, url)
    if body is None:
        raise ValueError(f"no response from {url}")
    return body
