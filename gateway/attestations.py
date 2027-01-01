"""Admin-registered attestation data: known frameworks and known build/prompt
hashes. Mutable state, so it lives outside the protocol package — same
rationale as AgentKeyRegistry."""

from __future__ import annotations

import threading

from gateway.storage import Storage


class AttestationRegistry:
    def __init__(self, storage: Storage | None = None) -> None:
        self._storage = storage or Storage()
        self._frameworks: set[str] = set(self._storage.items("framework"))
        self._build_hashes: dict[str, str] = self._storage.items("build_hash")
        self._prompt_hashes: dict[str, str] = self._storage.items("prompt_hash")
        self._lock = threading.Lock()

    def register_framework(self, framework_id: str) -> None:
        with self._lock:
            self._storage.put("framework", framework_id, True)
            self._frameworks.add(framework_id)

    def register_build_hash(self, framework_id: str, build_hash: str) -> None:
        with self._lock:
            self._storage.put("build_hash", framework_id, build_hash)
            self._build_hashes[framework_id] = build_hash

    def register_prompt_hash(self, agent_id: str, system_prompt_hash: str) -> None:
        with self._lock:
            self._storage.put("prompt_hash", agent_id, system_prompt_hash)
            self._prompt_hashes[agent_id] = system_prompt_hash

    @property
    def frameworks(self) -> set[str]:
        with self._lock:
            return set(self._frameworks)

    @property
    def build_hashes(self) -> dict[str, str]:
        with self._lock:
            return dict(self._build_hashes)

    @property
    def prompt_hashes(self) -> dict[str, str]:
        with self._lock:
            return dict(self._prompt_hashes)
