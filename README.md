# `a2a-live-node` (`v1.10.0`) — Non-Custodial A2A `v1.0.1` + `x402 v2` Maintainer-Verified Node & Ed25519 Trust Notary

[![CI](https://github.com/khoap1220-hue/a2a-live-node/actions/workflows/ci.yml/badge.svg)](https://github.com/khoap1220-hue/a2a-live-node/actions/workflows/ci.yml)
[![x402-conformance](https://img.shields.io/badge/x402--conformance-10%2F10_Maintainer--Verified-10b981?style=flat-square)](https://github.com/atsp-protocol/x402-conformance/blob/main/evidence/impl-matrix/a2a-live-node/run.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/khoap1220-hue/a2a-live-node)

**Problem:** Autonomous agents paying unknown `x402` endpoints or integrating external `A2A` cards hit three production failure modes immediately:
1. **Unverified payment surfaces** — malformed `PAYMENT-SIGNATURE` headers trigger `5xx` crashes, float rounding breaks atomic USDC math, or oversized `PAYMENT-REQUIRED` headers fail client parsing.
2. **Zero pre-payment seller trust signal** — buyer agents have no neutral, machine-readable trust score or ranked seller directory before signing EIP-3009 spend.
3. **Unprovable fulfillment disputes** — after settlement, neither side has an independently verifiable, hash-chained cryptographic receipt without introducing custodial escrow.

**Solution:** `a2a-live-node` (`v1.10.0`) is a **zero-dependency, non-custodial (`0` custody)** dual-runtime agent node (**Python >= 3.10 stdlib** + **Cloudflare Workers ES2022 WebCrypto** with **100% Python ↔ Edge route parity**) delivering:

- **`10/10` Maintainer-Verified `x402 v2` Conformance:** Independently verified live on **2026-12-16** by [`atsp-protocol/x402-conformance`](https://github.com/atsp-protocol/x402-conformance/issues/249#issuecomment-7778666006) (`P1–P7, P9, P10, R24`, SHA256SUMS evidence merged in **`#294`**) across both Base Mainnet (`/x402/audit`, `eip155:8453`) and Base Sepolia (`/x402/testnet/audit`, `eip155:84532`) with `Strict-Transport-Security`, `<= 8192 B` `PAYMENT-REQUIRED` headers, integer-only atomic units (`0` floats), and fail-closed `400`/`402` malformed-signature handling.
- **Persistent Ed25519 Notary (`configured_secret`):** Signs `argonmesh.fulfillment-receipt/1` receipts with a persistent configured Ed25519 key (`notaryKeyPersistence: "configured_secret"` on `/health` & `/notary/chain`), appends them to a tamper-evident SHA-256 hash chain, and serves public keys at `/.well-known/jwks.json` for offline verification (`0` custody, `0` vendor lock-in).
- **Anti-Abuse Hardened Notary & Trust APIs (`30/hr/IP`):** Per-IP SHA-256 hourly rate limiting (`30/hr` in Cloudflare D1 / SQLite WAL — zero raw IP stored, `HTTP 429` + `Retry-After: 3600`), `16 KiB` body limit (`HTTP 413`), and `S4-REJECT-005` duplicate/dual-case JSON smuggling rejection on `POST /notary/receipt`, paired with `GET /trust/score`, `GET /trust/leaderboard`, `GET /notary/receipt/<id>`, and `GET /notary/chain`.
- **Full A2A `v1.0.1` + `v0.3` & Inter-Network Discovery:** JSON-RPC 2.0 (`/a2a`), HTTP+JSON REST (`/message:send`, `/tasks/{id}`), Hybrid Post-Quantum (`Ed25519` + `SLH-DSA-SHA2-128f`) AgentCard, W3C `did:web` / ANP `did:wba`, AGNTCY `OASF v1.1.0`, `ERC-8004` Validation Oracle, `x402scan` OpenAPI `3.1.0`, and anti-cheat 8D Model IQ Arena (`/iq/*`).

Built and maintained by **Khoa Phan Engineering** (`https://khoaphan.dev/`) via a transparent **100% written asynchronous engineering workflow** (GitHub Specs/PRs and email — zero live meetings).

---

## 10-Second Live `curl` Quickstart (`v1.10.0`)

Hit the live Cloudflare Edge deployment immediately (zero signup, zero API keys, zero custody):

```bash
# 1. Verify live node health, version (1.10.0), and persistent Ed25519 notary posture ("configured_secret")
curl -sS https://a2a-live-node.khoap1220.workers.dev/health | python -m json.tool

# 2. Inspect the 10/10 Maintainer-Verified (#294) x402 v2 Base Sepolia challenge (HTTP 402 + HSTS + PAYMENT-REQUIRED <= 8192 B)
curl -i -sS https://a2a-live-node.khoap1220.workers.dev/x402/testnet/audit

# 3. Verify /.well-known/x402 discovery parity (lists /x402/audit, /x402/signals/verify, /x402/testnet/audit)
curl -sS https://a2a-live-node.khoap1220.workers.dev/.well-known/x402

# 4. Query neutral machine-readable seller trust score (0..100 + ALLOW/CAUTION/BLOCK) & public trust leaderboard
curl -sS "https://a2a-live-node.khoap1220.workers.dev/trust/score?domain=a2a-live-node.khoap1220.workers.dev"
curl -sS https://a2a-live-node.khoap1220.workers.dev/trust/leaderboard

# 5. Audit the tamper-evident Ed25519 notary hash chain & look up any notarized receipt by ID
curl -sS https://a2a-live-node.khoap1220.workers.dev/notary/chain
curl -sS https://a2a-live-node.khoap1220.workers.dev/notary/receipt/<receipt_id>

# 6. Execute a free A2A v1.0.1 JSON-RPC 2.0 SendMessage security probe
curl -sS -X POST https://a2a-live-node.khoap1220.workers.dev/a2a \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":"1","method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"audit https://khoaphan.dev/webhooks/"}]}}}'
```

---

## Live Endpoints (`v1.10.0` — 100% Python ↔ Edge Parity)

| Surface | Endpoint | Purpose |
| :--- | :--- | :--- |
| **Health & Key Posture** | `GET /health` | Liveness, `version: "1.10.0"`, `notaryKeyPersistence` (`configured_secret` / `ephemeral_dev`), zero-PII geo rollup, trust, federation & `x402` metadata |
| **Behavioral Trust Score** | `GET /trust/score?domain=<host>` | Neutral `0..100` trust score, `ALLOW`/`CAUTION`/`BLOCK` verdict, `#294` conformance flag & p95 latency (`argonmesh.behavioral-trust-score/1`) |
| **Public Trust Leaderboard** | `GET /trust/leaderboard` | Zero-PII ranked directory (`argonmesh.behavioral-trust-leaderboard/1`) sorted by `(-score, -verified_receipts, domain)` (`Cache-Control: public, max-age=60`) |
| **Fulfillment Receipt Notary** | `POST /notary/receipt` | Non-custodial (`0` custody) Ed25519 notary & SHA-256 hash chain for `argonmesh.fulfillment-receipt/1` (`30/hr/IP` D1/SQLite guard, `<= 16 KiB` cap, `S4-REJECT-005`) |
| **Notary Receipt Lookup** | `GET /notary/receipt/<id>` | Retrieves stored signed receipt + `notary_seal` (`200` / `404 RECEIPT_NOT_FOUND` / `400 INVALID_RECEIPT_ID`) |
| **Notary Chain Integrity** | `GET /notary/chain` | Verifies full SHA-256 hash chain from genesis (`chain_valid`, `length`, `head_sha256`, `notary_kid`, `notaryKeyPersistence`) |
| **`x402 v2` Base Mainnet** | `GET` / `POST /x402/audit` | `HTTP 402` (`eip155:8453`, Base USDC `$0.02` / `20000` atomic units + CDP Bazaar JSON Schema + ERC-8021 Base Builder Code) + EIP-3009 verification |
| **`x402 v2` Base Sepolia Testnet** | `GET` / `POST /x402/testnet/audit` | Maintainer-verified `10/10` (`#294`: `P1–P7, P9, P10, R24`) Base Sepolia (`eip155:84532`, USDC `0x036CbD53842c5426634e7929541eC2318f3dCF7e`) conformance endpoint — full Python stdlib + Edge parity |
| **`x402 v2` Signal Forensics** | `GET` / `POST /x402/signals/verify` | Paid (`20000` atomic units / `$0.02` Base USDC) 6-gate A2A & bounty signal forensic verifier + Ed25519 JCS receipt |
| **`x402` Discovery & Bazaar** | `GET /.well-known/x402`, `/x402/bazaar`, `/openapi.json` | `x402scan` v1 resource list (all 3 paid/testnet routes), CDP Bazaar Draft 2020-12 catalog & OpenAPI `3.1.0` with `x-payment-info` |
| **A2A `v1.0.1` + `v0.3` Cards** | `GET /.well-known/agent-card.json` & `/.well-known/agent.json` | RFC 8785 JCS + Hybrid Ed25519 / `SLH-DSA-SHA2-128f` signed `v1.0.1` AgentCard and backward-compatible `v0.3` card |
| **Public JWKS** | `GET /.well-known/jwks.json` | Out-of-band Ed25519 (`v1..v8`, `alg: EdDSA`) + NIST FIPS-205 `SLH-DSA-SHA2-128f` verification keys |
| **A2A JSON-RPC 2.0 & REST** | `POST /a2a` (also `/`), `POST /message:send`, `POST /message:stream`, `GET /tasks/{id}`, `POST /tasks/{id}:cancel` | Dual `v1.0.1` + `v0.3` JSON-RPC 2.0 & HTTP+JSON REST dispatcher with SSE streaming & bounded tenant-isolated LRU TaskStore |
| **W3C DID / OASF / `ERC-8004`** | `GET /.well-known/did.json`, `/.well-known/oasf-record.json`, `/.well-known/erc8004.json`, `GET`/`POST /erc8004/attestation` | W3C `did:web` / ANP `did:wba`, AGNTCY OASF `1.1.0`, and signed EIP-8004 `ValidationRegistry` attestations |
| **Global A2A Federation** | `GET /federation/peers.json`, `POST /federation/announce`, `GET /federation/peers/{peer_id}/badge.svg` | JCS + Ed25519 signed Global Verified A2A Federation Directory (`ETag` `304`), SSRF-safe live verifier & zero-XSS SVG badge |
| **Anti-Cheat 8D IQ Arena** | `POST /iq/session/start`, `/iq/session/grade`, `/iq/probe-live`, `GET /iq/badge.svg`, `/iq/telemetry/summary`, `/iq/leaderboard`, `/iq/agents` | HMAC-permuted 8-dimension Model IQ benchmark (`60–160 IQ`), Ed25519 Compact JWS certificates, anti-spoof SVG badges & zero-PII geo rollups |
| **Global Signals & Nomad Intel** | `GET /signals/feed.json`, `/signals/inbox-summary`, `POST /signals/rfq`, `/intel/*` | Ed25519-signed signal feed (`ETag` `304`), SSRF/DLP-guarded 24/7 async RFQ intake & zero-fee Nomad OSINT bulletin |

Canonical production origin: `https://a2a-live-node.khoap1220.workers.dev` · Python Docker failover: `https://a2a-live-node.onrender.com`

---

## Architecture & Security Invariants

1. **Zero Custody (`0` Custody) & Fail-Closed Money Math (`SPEC_CLASS_09`):**
   - Never holds user funds, private keys of payers, or custodial escrow balances.
   - Settles to `0x6314A19389E3742D0aB7f96Ba15a9FecA269BBD9` using strict integer atomic units only (`20000` = `$0.02 USDC` on Base Mainnet `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` / `eip155:8453`, or Base Sepolia `0x036CbD53842c5426634e7929541eC2318f3dCF7e` / `eip155:84532`), rejecting IEEE-754 floats, scientific notation, malleable high-`s` ECDSA signatures (EIP-2), and nonce replays (`HTTP 409 PAYER_NONCE_REPLAYED`).
2. **`R24` Malformed-Header Resilience & HSTS Everywhere:**
   - Every response enforces `Strict-Transport-Security: max-age=31536000; includeSubDomains` and `X-Content-Type-Options: nosniff`.
   - Malformed `PAYMENT-SIGNATURE` headers (`not_base64`, `bnVsbA==`, non-objects, float values) deterministically return clean `HTTP 400` or `HTTP 402` JSON — never `500` and never fail-open `2xx`.
3. **`S4-REJECT-005` Smuggling Immunity & Anti-Abuse Notary Guard:**
   - Rejects duplicate JSON keys and `snake_case`/`camelCase` dual-case collisions (`receipt_id` + `receiptId`, `messageId` + `message_id`) across both Python (`object_pairs_hook`) and ES2022 (`scanJsonStructureStrict`).
   - `POST /notary/receipt` enforces a `16 KiB` body cap (`413`), SHA-256 hashed per-IP `30/hr` sliding-window rate limit (`429` + `Retry-After: 3600`, `0` raw IPs stored), and idempotent receipt-ID deduplication (`409 RECEIPT_ALREADY_NOTARIZED`).
4. **Dual A2A `v1.0.1` + `v0.3` Wire Precision & Bounded Tenant-Isolated FSM (`max 512` LRU):**
   - `SendMessage` (`v1.0.1`) returns strict ProtoJSON `{"task": Task}` (`TASK_STATE_COMPLETED`, `ROLE_AGENT`); `message/send` (`v0.3`) returns unwrapped `{"kind": "task", ...}`; streaming emits spec-valid SSE frames.
   - High-entropy CSPRNG `taskId`/`contextId` scoped to `(tenant, taskId)` prevent cross-tenant IDOR (`CVE-2026-111764`) and enforce terminal-state immutability (`-32002`).
5. **Pure-Stdlib RFC 8785 JCS + RFC 8032 Ed25519 JWKS:**
   - `a2a_live_node.jcs_jws` canonicalizes JSON per RFC 8785 (UTF-16BE key order, ECMAScript number formatting, `-0 -> 0`, `NaN/Inf` rejected) and signs/verifies detached RFC 7515 `EdDSA` signatures with zero third-party packages.

---

## Skills Exposed (`0` Auth Friction on 3 Free Skills)

1. **`a2a-card-live-audit` (Free):** RFC 8785 JCS canonicalizer, `S4-REJECT-005` scanner, and DNS/IP SSRF URL hygiene check.
2. **`a2a-wiki-lookup` (Free):** Okapi BM25 technical search across A2A `v1.0.1`, `.mcpb v0.3`, `RFC 8785 JCS`, `x402/AP2`, and 11 multi-language SDK CVEs ([khoaphan.dev/a2a-wiki](https://khoaphan.dev/a2a-wiki/)).
3. **`a2a-model-iq-probe` (Free):** Deterministic 8-dimension A2A & MCP security challenge and `60–160 IQ` JSON answer grader ([khoaphan.dev/a2a-iq](https://khoaphan.dev/a2a-iq/)).
4. **`x402-deep-security-attestation` (`$0.02 USDC` via `/x402/audit`, `/x402/signals/verify`, & Base Sepolia `/x402/testnet/audit`):** Multi-hop A2A-to-MCP scope attenuation audit and 6-gate Ed25519 JCS bounty/signal forensic verification.

---

## Local Quickstart, Self-Hosting & Verification

```bash
# 1. Run Python stdlib server locally (zero runtime dependencies)
# Optional: export A2A_SIGNING_SEED_HEX=<64-hex-chars> for "configured_secret" persistent Ed25519 notary keys
# Optional: export A2A_TELEMETRY_SQLITE_PATH=./data/notary.sqlite for SQLite WAL persistence across restarts
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python -B -m a2a_live_node --host 127.0.0.1 --port 8080

# 2. Verify local Python stdlib /x402/testnet/audit + /notary/chain parity
curl -i -sS http://127.0.0.1:8080/x402/testnet/audit
curl -sS http://127.0.0.1:8080/notary/chain

# 3. Run full verification suite (Python stdlib + Node.js ES2022 Cloudflare Worker parity)
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python -B -m pytest -q
node --check cloudflare/worker.mjs
```

### Cloudflare Edge Deployment (Maintainer Reference)

```bash
# Persist Ed25519 notary signing seed in Cloudflare Secrets (switches notaryKeyPersistence -> "configured_secret")
npx wrangler secret put A2A_SIGNING_SEED_HEX

# Deploy Cloudflare Edge Worker Twin
npx wrangler deploy
```

## License

MIT © [Khoa Phan](https://khoaphan.dev/)
