"""The SDK's in-memory stores, written through to Storage so a restart forgets nothing.

Each override changes memory first. If the write then fails, the request errors and memory
is left on the stricter side: still revoked, nonce still used, amount still reserved.
"""

from __future__ import annotations

import time
from dataclasses import asdict
from datetime import datetime

from pydantic import TypeAdapter

from custos_protocol.revocation import DEFAULT_NONCE_TTL_SECONDS, RevocationRecord, RevocationStore, SubjectType
from custos_protocol.trust import TrustEngine, _MutableHistory
from gateway.storage import Storage

_RECORD = TypeAdapter(RevocationRecord)
_DAY_SECONDS = 86_400


class DurableRevocationStore(RevocationStore):
    def __init__(self, storage: Storage) -> None:
        super().__init__()
        self._storage = storage
        for subject_id, raw in storage.items("revocation").items():
            self._records[subject_id] = _RECORD.validate_python(raw)
        # The replay cache counts on the monotonic clock, which restarts with the machine.
        offset = time.monotonic() - time.time()
        for nonce, seen_at in sorted(storage.items("nonce").items(), key=lambda item: item[1]):
            self._nonces[nonce] = seen_at + offset

    def _save(self, subject_id: str) -> None:
        self._storage.put("revocation", subject_id, _RECORD.dump_python(self._records[subject_id], mode="json"))

    def revoke(self, subject_id: str, subject_type: SubjectType, *args, **kwargs) -> None:
        super().revoke(subject_id, subject_type, *args, **kwargs)
        self._save(subject_id)

    def suspend(self, subject_id: str, subject_type: SubjectType, *args, **kwargs) -> None:
        super().suspend(subject_id, subject_type, *args, **kwargs)
        self._save(subject_id)

    def reinstate(self, subject_id: str) -> bool:
        self._storage.delete("revocation", subject_id)   # first, so a failure here leaves it revoked
        return super().reinstate(subject_id)

    def check_nonce(self, nonce: str, ttl_seconds: int = DEFAULT_NONCE_TTL_SECONDS) -> bool:
        fresh = super().check_nonce(nonce, ttl_seconds)
        if fresh:
            self._storage.put("nonce", nonce, time.time(), ttl=ttl_seconds)
        return fresh


class DurableTrustEngine(TrustEngine):
    def __init__(self, storage: Storage) -> None:
        super().__init__()
        self._storage = storage
        for agent_id, raw in storage.items("history").items():
            for stamp in ("first_seen", "last_seen"):
                raw[stamp] = datetime.fromisoformat(raw[stamp])
            self._history[agent_id] = _MutableHistory(**raw)
        for token, (agent_id, at, amount) in storage.items("spend").items():
            self._ledger.setdefault(agent_id, {})[token] = (datetime.fromisoformat(at), amount)

    def _save_history(self, agent_id: str) -> None:
        self._storage.put("history", agent_id, asdict(self._history[agent_id]))

    def _save_spend(self, agent_id: str, token: str) -> None:
        at, amount = self._ledger[agent_id][token]
        self._storage.put("spend", token, [agent_id, at, amount], ttl=_DAY_SECONDS)

    # verify_intent ends every authenticated request here, after its other record_* calls,
    # so one write covers them all.
    def record_intent(self, agent_id: str, **kwargs) -> None:
        super().record_intent(agent_id, **kwargs)
        self._save_history(agent_id)

    def record_revocation(self, agent_id: str, **kwargs) -> None:
        super().record_revocation(agent_id, **kwargs)
        self._save_history(agent_id)

    def record_amount(self, agent_id: str, amount: float, **kwargs) -> str:
        token = super().record_amount(agent_id, amount, **kwargs)
        self._save_spend(agent_id, token)
        return token

    def reserve_amount(self, agent_id: str, amount: float, per_day_limit: float, **kwargs) -> tuple[str | None, float]:
        token, day_total_before = super().reserve_amount(agent_id, amount, per_day_limit, **kwargs)
        if token is not None:
            self._save_spend(agent_id, token)
        return token, day_total_before

    def release_amount(self, agent_id: str, token: str | None, **kwargs) -> None:
        super().release_amount(agent_id, token, **kwargs)
        if token is not None:
            self._storage.delete("spend", token)
