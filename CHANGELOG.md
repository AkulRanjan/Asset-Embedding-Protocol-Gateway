# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **Issuer-signed claims.** `POST /v1/claims` publishes a claim signed by an issuer
  key pinned with `POST /v1/issuers` (`custos-admin register-issuer`);
  `custos_protocol.issuance.sign_claim` signs one. An older claim cannot replace a
  newer one, and an issuer cannot take over another's asset.
- **Durable state.** `CUSTOS_DB_PATH` keeps revocations, used nonces, pinned keys,
  registered hashes, claims, daily spend and trust history in a SQLite file.
  Without it a restart still forgets them, and the gateway now logs a warning.
- **Euro, currency, gold and crypto feeds**, none of which needs an API key:
  `ecb-yc:` (euro area government yields), `ecb-fx:` (reference rates) and `spot:`
  (the midpoint of Coinbase and Kraken, which must agree within 1%). Each has its
  own age limit and tolerance in `custos_protocol.drift.FEED_RULES`. Four demo
  claims cover them.
- **Market feeds other than US Treasuries.** A claim names a `feed` (or an
  `underlying_tenor`, still shorthand for `ust:<tenor>`), and may be a price claim
  whose NAV per token is checked against the feed's price. `DriftConfig.feed_rules`
  sets each feed's maximum age, tolerance and whether negative yields are legal.
  `oracle.OracleRouter` picks the adapter from the feed's prefix. An observation of
  a different feed now fails closed (`E500`). The envelope format and the 30 error
  codes are unchanged. Signed `reference` objects gain `feed`. **An oracle object
  passed to `gateway.server` now receives `ust:3M`, not `3M`.** Conformance vectors
  `G10`–`G12` are new (62 total).

### Changed

- **The gateway starts with no assets.** The demo claims, which name made-up issuers,
  now load only with `CUSTOS_DEMO_MODE=1`.

### Fixed

- **A nonce could be replayed once more after 24 hours**, in the last minutes of an
  envelope issued ahead of time with the longest lifetime. The replay cache now
  outlives every envelope.
- **Spending limits could be skipped.** Four ways, all closed: (1) a `NaN` amount
  passed every limit and poisoned the agent's per-day ledger, switching its daily
  limit off for 24 hours; non-finite numbers in an intent are now rejected (`E103`).
  (2) A value-moving action with no `amount` skipped every limit; it is now rejected
  (`E103`). (3) `currency` was never checked, so 100 KWD passed a 100 USD limit; a
  different currency now fails (`E202`), and a delegated hop may not switch it
  (`E403`). (4) `@protect` on a function taking `**kwargs` hid the amount from the
  limits. Attestations now carry `currency`, and `demo/mock_lender.py` checks it.
  **Callers that omitted `amount` on `borrow_against`, `trade` or `redeem` are now
  blocked.** Conformance vectors `D02`, `E09` and `H09` are new.

- **Revocation stopped at the acting agent.** Revoking or suspending a principal
  or an intermediate agent left every agent it had delegated to still able to get
  an `ALLOW`. `verify_intent` now checks the agent, its principal and every
  grantor in the chain (`CUSTOS-E400`/`E401`). Conformance vectors `F07` and `F08`
  are new. Cancelling one grant without revoking its grantor is not
  supported yet; use `expires_at` to bound it.

- **Self-declared authority.** An agent's limits travelled in its own envelope and
  the delegation chain was unsigned, so an agent holding only its own key could
  rewrite its limits and its principal's grant, re-sign, and get a Tier 2 `ALLOW`
  for any amount. Every `DelegationLink` now carries its grantor's signature
  (`sign_delegation`). `check_delegation` verifies hop 0 against a principal key
  pinned in `DelegationConfig.principal_keys` and later hops against `agent_keys`,
  and fails closed (`CUSTOS-E403`) when nothing is pinned; a self-sovereign agent
  must itself be a pinned principal. The gateway adds an admin-only, write-once
  `POST /v1/principals` (`custos-admin register-principal`) and raises the floor
  for value-moving actions from Tier 1 to Tier 2, so the signed chain is always
  checked before money moves. `AgentPassport.create(principal_key=...)`,
  `custos create-passport/verify --principal-key`, and `delegation_config=` on the
  shield decorators carry the key through. Conformance vectors regenerated (54;
  `H05`–`H08` are new).

- **Asset-truth bypass.** An agent could declare `tier_0` on a `borrow_against`,
  `trade` or `redeem` intent and get a signed `ALLOW` with no asset check: an
  under-backed or stale claim passed. `verify_intent` gains `min_tier` (it raises
  the declared tier, never lowers it), and the gateway sets Tier 1 for every
  value-moving action. `demo/mock_lender.py` now also rejects Tier 0
  attestations and attestations for another action.
- **Server-side request forgery via `downstream`.** The gateway POSTed to any
  agent-supplied URL and returned the response. It now forwards only to origins
  in the new `CUSTOS_DOWNSTREAM_ALLOWLIST` (exact scheme/host/port; unset means
  off). Anything else returns `CUSTOS-E502` with the signed attestation.
- **Signature before tenor lookup.** `POST /v1/intent` returned a signed `E304`
  for an envelope whose signature it had not checked. The tenor error is now
  reported only after `verify_intent` authenticates the envelope.
- **Broken `custos-admin` in a wheel install.** The wheel shipped only
  `custos_protocol`, but `custos-admin` lives in `gateway/`, which needs
  `claims/` and `oracle/`. All four packages now ship.

## [1.0.0] — 2026-09-26

The first complete release: protocol core, trust layer, and DX surfaces, all
built and shipped in one continuous line of work. Full design history is in
`docs/design/specs/`.

### Added — protocol core

- `custos_protocol/`, a standalone SDK with zero dependency on `gateway/`,
  `claims/`, or `oracle/`: `errors` (30-code `CUSTOS-Exxx` taxonomy),
  `crypto` (Ed25519 + HMAC-SHA256, base64url), `canonical` (the byte-stable
  signable payload — the interop core), `models` (every wire and domain
  model, including the JSON-LD-flavored `CustosEnvelope`), `passport`
  (DID identity + keypair + boundary cage), `envelope` (construction,
  signing, risk-relative tier selection), `boundaries` (action/monetary/
  time/geo/asset-class predicates), `drift` (the asset-truth engine —
  staleness, yield drift, backing ratio), `attestation` (signed `Attestation`
  and `Denial` records — both verdicts signed, not just approvals),
  `revocation` (kill switch + FIFO nonce replay cache, fails closed on stale
  data), and `verification` (`verify_intent()`, the only module that
  composes everything).
- `gateway/`, a thin FastAPI adapter: `POST /v1/intent`, `POST /v1/agents`,
  `GET /v1/assets`, `GET /v1/assets/{id}`, `GET /v1/pubkey`,
  `GET /v1/health`, plus a demo-mode-only sync route.
- Deliberate divergences from the AIP blueprint this design is modeled on,
  each closing a documented defect in that reference: signature verification
  before replay checking (so a forged envelope can't burn a victim's nonce),
  revocation that fails closed on stale data instead of open, a
  `passed`-only verdict with a three-valued `checks` map instead of a
  `valid`/`passed` pair that can silently disagree, required `expires_at`,
  and risk-relative (not flat-threshold) tier auto-selection.
- `conformance`-grade admin authentication: state-changing control-plane
  routes require `X-Custos-Admin-Key`, fails closed if unconfigured.

### Added — trust layer

- `custos_protocol/trust.py`: the pinned behavioral trust score formula,
  and a reservation-based rolling per-day monetary ledger
  (`reserve_amount`/`release_amount`) that closes a TOCTOU race a simpler
  read-then-write ledger would have under concurrent requests.
- `custos_protocol/delegation.py`: full delegation-chain validation —
  continuity, endpoint binding, expiry, depth limits, and **real boundary
  monotonicity** (a delegated hop can never widen the authority it was
  granted — this is enforced, not just a decorative flag).
- Real attestation-hash checking (`CUSTOS-E306`) against admin-registered
  framework and build/prompt hashes.
- Tier 2 now actually executes delegation and trust checks, and reports
  `tier_used=TIER_2` only when it genuinely did.
- New admin routes: `POST /v1/frameworks`, `POST /v1/attestations/hashes`,
  `POST /v1/revocations`, `DELETE /v1/revocations/{subject_id}`, and the
  public `GET /v1/trust/{agent_id}`.
- All 30 error codes are now live; the Phase-1 exemption list is empty.

### Added — DX surfaces

- `custos_protocol/shield.py`: `protect`/`shield`/`protect_agent` (+
  aliases), a one-liner enforcement decorator with sync and async support,
  fixing six documented bugs in the reference implementation this is
  modeled on (shared global stores, hardcoded tiers, unsafe `dir()`
  enumeration, and more — see the module docstring) while deliberately
  keeping one behavior unchanged: a class-level `@shield` leaves methods
  absent from its configuration completely unwrapped.
- `custos_protocol/observe.py`: `observe`/`observe_class`/`observe_agent`,
  a one-liner observability decorator, structurally incapable of blocking a
  call (enforced by an import-graph test) and defaulting to *not* capturing
  call arguments (a safer default than the reference implementation).
- `custos_protocol/cli.py`: the offline `custos` CLI —
  `create-passport`, `sign-intent`, `verify` (exit 0/1, CI-friendly),
  `inspect`. No network access, no environment reads.
- `gateway/admin_cli.py`: the separate, networked `custos-admin` CLI for
  the routes that need a live gateway.
- `conformance/`: 50 vectors covering every one of the 28 error codes
  `verify_intent` can reach, a deterministic generator and reference runner,
  the normative `CANONICAL_SERIALIZATION.md`, and a porting guide.
  Regenerating the vectors is verified byte-for-byte reproducible.

### Fixed

- `claims/registry.py`'s `update_claim` bypassed Pydantic validation
  (`model_copy` skips validators); it now re-validates, so a negative yield
  or zero `tokens_outstanding` can never be installed.
- The gateway's schema-error handler discarded every per-field validation
  message; it now surfaces them, without ever echoing submitted input back.
- `CustosEnvelope` had no cap on `expires_at - issued_at` for a hand-built
  envelope that bypasses the `ttl` field; now bounded to the same 86400s
  ceiling `ttl` itself enforces.
- `TimeWindow` and `DelegationLink.granted_at`/`expires_at` didn't enforce
  timezone-aware datetimes, unlike every other timestamp in the protocol — a
  naive datetime would crash a comparison with a raw `TypeError` instead of
  a clean validation error.
- Structured logging added to `gateway/` and `oracle/`: Treasury fetch
  failures now distinguish transport error / HTTP status / empty feed /
  parse error, and every `/v1/intent` decision is logged with verdict,
  codes, agent, asset, and latency.

[1.0.0]: https://github.com/AkulRanjan/APay-Gateway/releases/tag/v1.0.0
