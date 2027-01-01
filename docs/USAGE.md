# Using Custos

Custos is most useful as a mandatory policy checkpoint before an agent
borrows against, trades, or redeems a tokenized asset. It verifies market
plausibility and claim freshness before a downstream protocol ever sees the
request.

> Custos checks a claimed yield or price against a live market reference. It
> does not audit an issuer's private NAV, holdings, or legal redemption
> rights.

There are three ways to use it, depending on how much of the protocol you
want to own yourself.

## 1. As a gateway (HTTP)

Run the FastAPI server and send signed envelopes to it:

```bash
python -m pip install -r requirements.txt
export CUSTOS_ADMIN_API_KEY="replace-with-a-long-random-secret"
export CUSTOS_PRIVATE_KEY="/path/to/custos-gateway-ed25519.pem"   # optional; ephemeral if unset
export CUSTOS_DB_PATH="/path/to/custos.db"                         # optional; state is lost on restart if unset
python -m uvicorn gateway.server:app --reload
```

Open `http://127.0.0.1:8000/docs` for the interactive API, or
`http://127.0.0.1:8000/demo` for a read-only browser view (it does **not**
submit intents — a browser can't hold a signing key safely).

### Recommended flow

1. The agent creates an intent envelope with a short expiry (five minutes or
   less is typical).
2. It signs the envelope with its own Ed25519 private key.
3. It sends it to `POST /v1/intent` before contacting a lender, DEX, or
   execution service.
4. Custos validates the envelope, resolves the claim, fetches the market
   observation, and evaluates staleness, drift, and backing. A value-moving
   action (`borrow_against`, `trade`, `redeem`) always runs at Tier 2 — asset
   truth plus the signed-grant delegation check — even if the envelope declares
   a lower tier; only `read` can skip them.
5. On `ALLOW`, take the returned signed `Attestation` to the downstream
   system, or let Custos proxy it (see below).
6. On `BLOCK`, stop. Branch on the `CUSTOS-Exxx` code in the signed
   `Denial` — never treat a block as a soft warning.
7. Store every signed record with the transaction; verify it independently
   later if you need to (see "Independent verification" below).

### Publishing a claim

The gateway starts with no assets. An administrator pins each issuer's key once:

```bash
custos-admin register-issuer --issuer "Acme Fund" --public-key <b64>
```

The issuer then signs and publishes its own claims. No admin key is needed; the
signature is the authorization:

```python
from custos_protocol.issuance import sign_claim

signed = sign_claim(Claim(asset_id="ACME-TBILL", issuer="Acme Fund", feed="ust:3M", ...), issuer_key)
httpx.post(f"{gateway}/v1/claims", json=signed.model_dump(mode="json")).raise_for_status()
```

Each new claim for an asset must have a later `last_attested_at`, and only the
issuer that first published an asset can update it. Publish at least every 24
hours (`CUSTOS_STALENESS_HOURS`), and more often for volatile prices. An issuer
not using the Python SDK signs the canonical claim with every unset field present
as `null` (see `conformance/CANONICAL_SERIALIZATION.md`).

`CUSTOS_DEMO_MODE=1` loads eight made-up claims instead, for the demos.

### Registering an agent and sending an intent

An envelope from an unregistered key returns `CUSTOS-E100` — a signature
that can't be checked against anything is treated as an invalid signature,
and Custos fails closed rather than trusting an unverified claim of
identity.

Limits are only authority if the principal signed them. Register the
principal's public key once; every grant to its agents must verify against
it, so an agent holding only its own key cannot widen its limits. A
value-moving intent whose grant isn't signed by a registered principal
returns `CUSTOS-E403`.

```bash
# Pin the principal's public key (admin-gated, write-once)
curl -X POST http://127.0.0.1:8000/v1/principals \
  -H "X-Custos-Admin-Key: $CUSTOS_ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"principal_id": "did:web:acme.com", "public_key": "<base64url Ed25519 public key>"}'

# Register the agent's public key (admin-gated)
curl -X POST http://127.0.0.1:8000/v1/agents \
  -H "X-Custos-Admin-Key: $CUSTOS_ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"agent_id": "did:web:acme.com:agents:treasury-bot", "public_key": "<base64url Ed25519 public key>"}'
```

The envelope itself is JSON-LD-flavored and nested — it is **not** a flat
set of fields. Build and sign one with the SDK rather than hand-writing the
JSON:

```python
from custos_protocol.passport import AgentPassport
from custos_protocol.envelope import create_envelope, sign_envelope
from custos_protocol.crypto import generate_keypair
from custos_protocol.models import Action

principal_key, principal_public = generate_keypair()  # acme.com's root key; pin principal_public
passport = AgentPassport.create(
    domain="acme.com", agent_name="treasury-bot",
    allowed_actions=["borrow_against"], monetary_limit_per_txn=100_000.0,
    asset_classes=["treasury"], principal_key=principal_key,  # signs the grant
)
# passport.save("./my-agent") to persist it; register passport.public_key with the gateway
# In production the principal signs the grant itself: see custos_protocol.delegation.sign_delegation.

envelope = create_envelope(
    passport, Action.BORROW_AGAINST, "TKN-UST-3M-001",
    {"amount": 50_000.00, "currency": "USD"},
)
signed = sign_envelope(envelope, passport.private_key)
body = signed.model_dump(mode="json", by_alias=True)  # POST this to /v1/intent
```

An `ALLOW` response carries the asset, agent, action, computed scores, the
live-market reference used, an expiry, and a detached Ed25519 signature. The
attestation is time-limited — don't reuse it past its own `expires_at`.

For a scripted example end to end, see `demo/run_local_demo.py` (in-process,
deterministic, no server needed) or `demo/run_demo.py` (against a running
gateway). `run_local_demo.py` prints eight outcomes: `CUSTOS-E300` stale,
`CUSTOS-E301` drifted (a yield and a gold price), `CUSTOS-E302` under-backed, and
`ALLOW` for a healthy Treasury, euro, currency and gold claim.

### Market feeds

A claim names the feed it is checked against:

| Feed | Source | Checked | Oldest accepted | Tolerance |
|---|---|---|---|---|
| `ust:3M` (also `1M`…`2Y`) | US Treasury par yield curve | yield | 4 days | 2% |
| `ecb-yc:3M` (also `6M`…`30Y`) | ECB, AAA euro area government bonds | yield, may be negative | 6 days | 2% |
| `ecb-fx:EURUSD` (any `EUR` pair the ECB publishes) | ECB reference rates | price | 5 days | 1% |
| `spot:BTC-USD`, `spot:ETH-USD`, `spot:PAXG-USD` (1 oz gold) | midpoint of Coinbase and Kraken | price | 5 minutes | 2% |

For a price feed, leave out `claimed_yield_bps`; `claimed_nav_per_token` is
compared with the price, so one token must represent one unit (1 euro, 1 oz).
A spot price needs both exchanges to answer and agree within 1%. Any other feed
is `CUSTOS-E304`; a feed that cannot be read is `CUSTOS-E500`. Check each
provider's terms before commercial use.

To change a feed's rules when embedding the SDK, pass
`DriftConfig(feed_rules={**FEED_RULES, "spot": FeedRule(...)})`.

### Independent verification

```bash
python demo/verify_attestation.py attestation.json --public-key <key from GET /v1/pubkey>
```

The key is passed **out of band, on purpose**. The `public_key` field
embedded inside a record authenticates nothing — an attacker could re-sign
arbitrary content with their own key and update that field to match.
`demo/verify_attestation.py` imports nothing from `custos_protocol`; it's
the second implementation that proves the canonical form is portable, the
same role `conformance/run_conformance.py` plays at larger scale.

### Forwarding to a downstream service

Add `"downstream": "http://127.0.0.1:9000/loan"` to an intent's parameters.
Custos forwards only on `ALLOW`, and places a base64-encoded signed
attestation in the `X-Custos-Attestation` header of the forwarded request.
`demo/mock_lender.py` is a minimal receiver to try this against.

The URL comes from the agent, so Custos only forwards to origins listed in
`CUSTOS_DOWNSTREAM_ALLOWLIST` (exact scheme, host and port, e.g.
`CUSTOS_DOWNSTREAM_ALLOWLIST=http://127.0.0.1:9000`). Forwarding is off
when it is unset. A URL off the list returns `502` with `CUSTOS-E502` and the
signed attestation, which the agent can deliver itself.

A receiver must check `tier_used` is `tier_1` or `tier_2` — a Tier 0 `ALLOW`
means no asset check ran — and that `action`, `asset_id`, `amount` and `currency`
match the request it is serving. Reject an attestation whose `amount` is null.

## 2. As an embedded library (`shield` / `observe`)

If you don't want to run a separate gateway process, `custos_protocol`
works as a decorator library. **This is local policy enforcement with a
cryptographic audit trail, not remote attestation** — the same passport
signs the envelope and verifies it in the same process, so there's no
second party checking the caller's honesty. What you get: every call
produces a signed, canonically-serialized, nonce-bearing record of what was
attempted and whether it was allowed, and the boundary/revocation/trust
engines are the real gate.

```python
from custos_protocol.passport import AgentPassport
from custos_protocol.shield import protect, CustosViolation
from custos_protocol.models import Action

passport = AgentPassport.create(
    domain="acme.com", agent_name="treasury-bot",
    allowed_actions=["borrow_against"], monetary_limit_per_txn=100_000.0,
)

def borrow_against(target: str, amount: float) -> str:
    return f"borrowed {amount} against {target}"

protected = protect(borrow_against, action=Action.BORROW_AGAINST, passport=passport)

try:
    protected(target="TKN-UST-3M-001", amount=50_000.0)
except CustosViolation as violation:
    print(violation.result.errors, violation.result.detail)
```

`protect`/`shield`/`protect_agent` never have access to a claims registry or
an oracle (`custos_protocol` performs no I/O), so a value-moving action
(which auto-selects Tier 1+) fails closed with `UNKNOWN_ASSET` unless you
supply `claim_resolver`/`observation_resolver` callables — plain functions
you write, which may do I/O on your side:

```python
protected = protect(
    borrow_against, action=Action.BORROW_AGAINST, passport=passport,
    claim_resolver=lambda target: my_claims_source.get(target),
    observation_resolver=lambda claim: my_oracle.get(claim.market_feed),
)
```

For visibility without enforcement, `observe` never blocks and never
swallows an exception:

```python
from custos_protocol.observe import observe, passport as observe_passport

p = observe_passport("treasury-bot", allowed_actions=["borrow_against"])

@observe(p, log_params=True)
def borrow_against(target: str, amount: float) -> str:
    return f"borrowed {amount} against {target}"
```

`observe`'s passport is the same object `shield.protect()` consumes — moving
from visibility to enforcement is a one-line diff, not a rewrite.

## 3. From the command line (`custos`)

```bash
custos create-passport -d acme.com -n treasury-bot -a trade -a read \
  -m 100000 --daily-limit 250000 -o ./my-agent

custos sign-intent -p ./my-agent -a trade -t TKN-UST-3M-001 --amount 50000 -o envelope.json

custos verify -e envelope.json -k ./my-agent/public.pem   # exits 0/1 — CI-friendly

custos inspect ./my-agent
```

A Tier 2 envelope (one that moves more than half the per-transaction limit)
also needs the principal's key on both ends: `--principal-key principal.pem`
on `create-passport` signs the grant, `--principal-key principal.pub.pem` on
`verify` pins it. Any Ed25519 PEM works, e.g.
`openssl genpkey -algorithm ed25519 -out principal.pem` and
`openssl pkey -in principal.pem -pubout -out principal.pub.pem`.

Entirely offline — no network access, no environment reads. For operations
against a *live* gateway (registering agents, revoking, checking trust
scores), use the separate `custos-admin` CLI:

```bash
export CUSTOS_GATEWAY_URL=http://127.0.0.1:8000
export CUSTOS_ADMIN_API_KEY="replace-with-a-long-random-secret"

custos-admin register-principal --principal-id did:web:acme.com --public-key <b64>
custos-admin register-issuer --issuer "Acme Fund" --public-key <b64>
custos-admin register-agent --agent-id did:web:acme.com:agents:treasury-bot --public-key <b64>
custos-admin revoke did:web:acme.com:agents:treasury-bot --reason "compromised"   # also blocks agents it delegated to
custos-admin trust did:web:acme.com:agents:treasury-bot   # no admin key needed
```

## Configuration reference

| Variable | Purpose | Default |
|---|---|---|
| `CUSTOS_ADMIN_API_KEY` | Required for state-changing control-plane routes | none — fails closed |
| `CUSTOS_PRIVATE_KEY` | Path to the gateway's Ed25519 signing key PEM | ephemeral demo key |
| `CUSTOS_MIN_TRUST_SCORE` | Tier 2 trust gate threshold | `0.0` (inert) |
| `CUSTOS_STALENESS_HOURS` | Claim staleness threshold | `24.0` |
| `CUSTOS_DRIFT_THRESHOLD` | Relative drift threshold, for feeds without their own | `0.02` |
| `CUSTOS_BACKING_FLOOR` | Minimum backing ratio | `1.0` |
| `CUSTOS_MAX_OBS_AGE_DAYS` | Maximum age of a US Treasury observation | `4` |
| `CUSTOS_ZERO_YIELD_TOLERANCE_BPS` | Absolute tolerance at a 0.00% print | `10` |
| `CUSTOS_CLOCK_SKEW_SECONDS` | Envelope expiry grace window | `5` |
| `CUSTOS_ORACLE_TIMEOUT` | Market feed fetch timeout | `15.0`s |
| `CUSTOS_DOWNSTREAM_TIMEOUT` | Proxy forwarding timeout | `3.0`s |
| `CUSTOS_DOWNSTREAM_ALLOWLIST` | Comma-separated origins `downstream` may forward to | unset (forwarding off) |
| `CUSTOS_CACHE_TTL` | US Treasury cache TTL (ECB is 1 hour, spot prices 30 s) | `60`s |
| `CUSTOS_ATTESTATION_TTL` | Signed record validity window | `300`s |
| `CUSTOS_DB_PATH` | SQLite file for revocations, used nonces, pinned keys, claims, spend and trust history. One gateway process per file | none — kept in memory, lost on restart |
| `CUSTOS_DEMO_MODE` | Loads the demo claims and mounts `POST /v1/demo/sync` | unset (no demo claims, route absent) |
| `CUSTOS_GATEWAY_URL` | `custos-admin`'s target gateway | `http://127.0.0.1:8000` |

`POST /v1/demo/sync` is unauthenticated state mutation. It's absent from
the app and from the OpenAPI schema unless `CUSTOS_DEMO_MODE=1` — don't
enable it against a gateway holding anything you care about.
