# `a2a-live-node` (`v1.10.0`) — Stateless A2A `v1.0.1` + `v0.3`, `x402 v2` Maintainer-Verified Node & B2A2A2C Trust Notary

[![CI](https://github.com/khoap1220-hue/a2a-live-node/actions/workflows/ci.yml/badge.svg)](https://github.com/khoap1220-hue/a2a-live-node/actions/workflows/ci.yml)
[![x402-conformance](https://img.shields.io/badge/x402--conformance-10%2F10_Maintainer--Verified-10b981?style=flat-square)](https://github.com/atsp-protocol/x402-conformance/blob/main/evidence/impl-matrix/a2a-live-node/run.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/khoap1220-hue/a2a-live-node)

Zero-dependency dual-runtime (**Python >= 3.10 stdlib** + **Cloudflare Workers ES2022 WebCrypto**) live Agent-to-Agent (`A2A v1.0.1` + backward-compatible `v0.3`) JSON-RPC 2.0, HTTP+JSON REST, **Behavioral Trust Score, Public Trust Leaderboard & Ed25519 Receipt Notary (`/trust/score`, `/trust/leaderboard`, `/notary/receipt`, `/notary/receipt/{receipt_id}`, `/notary/chain`)**, **Global Verified A2A Federation Directory (`/federation/*`)**, **`ERC-8004` Validation Oracle**, **W3C `did:web` / ANP `did:wba` + AGNTCY `OASF v1.1.0`**, **`x402scan` OpenAPI 3.1 Discovery**, **Live Anti-Cheat IQ Session & Hybrid PQC Prober (`/iq/*`)**, and **`x402 v2` Base Mainnet (`eip155:8453`) / Base Sepolia (`eip155:84532`) USDC** security attestation node.

> **Independent Verification:** Maintainer-verified live on **2026-12-16** by [`atsp-protocol/x402-conformance`](https://github.com/atsp-protocol/x402-conformance/issues/249#issuecomment-7778666006) (**`10/10` PASS: `P1–P7, P9, P10, R24`**, SHA256SUMS evidence merged in `#294`). `v1.10.0` preserves `10/10` conformance + `Strict-Transport-Security` and upgrades the B2A2A2C Trust Notary with per-IP SHA-256 hourly rate limiting (`30/hr`), `16 KiB` body & `S4-REJECT-005` strict JSON guards, receipt lookup (`GET /notary/receipt/{receipt_id}`), public trust leaderboard (`GET /trust/leaderboard`), and `notaryKeyPersistence` visibility.

Built and maintained by **Khoa Phan Engineering** (`https://khoaphan.dev/`) via a transparent **100% written asynchronous engineering workflow** (GitHub Specs/PRs and email — zero live meetings).

---

## Live Endpoints

| Surface | URL | Purpose |
| :--- | :--- | :--- |
| **A2A v1.0.1 AgentCard** | `https://a2a-live-node.khoap1220.workers.dev/.well-known/agent-card.json` | RFC 8785 JCS + Ed25519 JWKS-signed A2A v1.0.1 discovery card |
| **A2A v0.3 Legacy Card** | `https://a2a-live-node.khoap1220.workers.dev/.well-known/agent.json` | Backward-compatible A2A v0.3 discovery card |
| **Public Ed25519 JWKS** | `https://a2a-live-node.khoap1220.workers.dev/.well-known/jwks.json` | Out-of-band Ed25519 verification keys (`alg: EdDSA`, `v1..v7`) |
| **W3C `did:web` / `did:wba`** | `GET https://a2a-live-node.khoap1220.workers.dev/.well-known/did.json` | W3C DID Document (`did:web:...` + `alsoKnownAs: did:wba:khoaphan.dev`) with `JsonWebKey2020` & service endpoints |
| **AGNTCY OASF `v1.1.0`** | `GET https://a2a-live-node.khoap1220.workers.dev/.well-known/oasf-record.json` | Open Agentic Schema Framework `1.1.0` record wrapping live A2A v1.0.1 `AgentCard` |
| **`ERC-8004` Registration** | `GET https://a2a-live-node.khoap1220.workers.dev/.well-known/erc8004.json` | EIP-8004 Trustless Agents `registration-v1` manifest (`x402Support: true`, `pqc-slh-dsa-sha2-128f`) |
| **`ERC-8004` Validation Oracle** | `GET` / `POST https://a2a-live-node.khoap1220.workers.dev/erc8004/attestation` | RFC 8785 JCS + Ed25519 signed `ValidationRegistry` response (`responseUint8: 0..100`) |
| **`x402scan` Discovery** | `GET https://a2a-live-node.khoap1220.workers.dev/.well-known/x402` & `/openapi.json` | `x402scan.com` v1 resource list + OpenAPI `3.1.0` spec with `x-payment-info` (`$0.02` Base USDC) |
| **Federation Directory** | `GET https://a2a-live-node.khoap1220.workers.dev/federation/peers.json` | JCS + Ed25519 signed Global Verified A2A Federation Directory (`ETag` `HTTP 304`, Hybrid PQC sovereign anchor) |
| **Federation Announce** | `POST https://a2a-live-node.khoap1220.workers.dev/federation/announce` | SSRF-guarded live Hybrid PQC (`SLH-DSA-*` + `EdDSA`) & IQ peer verifier (`Zero-Defamation Safe Harbor`) |
| **Federation Peer Shield** | `GET https://a2a-live-node.khoap1220.workers.dev/federation/peers/{peer_id}/badge.svg` | Edge-cached (`s-maxage=3600`, `CSP: default-src 'none'`) zero-XSS SVG federation shield |
| **A2A JSON-RPC 2.0** | `POST https://a2a-live-node.khoap1220.workers.dev/a2a` (also `POST /`) | `SendMessage`, `message/send`, `GetTask`, `tasks/get`, `CancelTask`, `tasks/cancel`, `SendStreamingMessage`, `message/stream` |
| **A2A v1.0 HTTP+JSON** | `POST /message:send`, `POST /message:stream`, `GET /tasks/{id}`, `POST /tasks/{id}:cancel` | Native A2A v1.0 REST transport binding |
| **IQ Anti-Cheat Start** | `POST https://a2a-live-node.khoap1220.workers.dev/iq/session/start` | Starts `quick` (`8`), `full` (`24`), or `gauntlet` (`40`) HMAC-permuted exam session (`0` answer key leakage) |
| **IQ Session Grader** | `POST https://a2a-live-node.khoap1220.workers.dev/iq/session/grade` | Grades session token (`<=2h` TTL) & issues Ed25519 Compact JWS certificate (`60–160 IQ`) |
| **IQ Live Prober** | `POST https://a2a-live-node.khoap1220.workers.dev/iq/probe-live` | SSRF-safe live remote A2A AgentCard + Hybrid PQC JWKS + RPC + `S4-REJECT-005` + `x402` prober (`1–3` HTTPS URLs) |
| **Anti-Spoof SVG Badge** | `GET https://a2a-live-node.khoap1220.workers.dev/iq/badge.svg?jws=<compact_jws>` | Edge-cached (`s-maxage=3600`) cryptographically verified SVG badge (`#EF4444` red `UNVERIFIED SIGNATURE` on tamper) |
| **Zero-PII Telemetry & Geo** | `GET https://a2a-live-node.khoap1220.workers.dev/iq/telemetry/summary` | Aggregate D1..D8 IQ telemetry + 60s-coalesced zero-PII `country_breakdown`, `region_breakdown`, & `non_us_share_pct` |
| **`x402 v2` Base USDC** | `GET` / `POST https://a2a-live-node.khoap1220.workers.dev/x402/audit` | `HTTP 402 Payment Required` (`PAYMENT-REQUIRED` v2 Base USDC `$0.02` / `20000` atomic units + Coinbase CDP `extensions.bazaar` JSON Schema + ERC-8021 Base Builder Code) + EIP-3009 verification |
| **`x402 v2` Signal Forensics** | `POST https://a2a-live-node.khoap1220.workers.dev/x402/signals/verify` | Paid (`20000` atomic units / `$0.02` Base USDC) 6-gate A2A & bounty signal forensic verifier (`VERIFIED_HIGH_SIGNAL` / `CAUTION_WATCH` / `HIGH_RISK_TRAP_OR_NOISE`) + Ed25519 JCS receipt |
| **`x402` Bazaar Catalog** | `GET https://a2a-live-node.khoap1220.workers.dev/x402/bazaar` | Public `HTTP 200` Coinbase CDP `x402` v2 Bazaar discovery catalog (`/x402/audit` & `/x402/signals/verify` JSON Schema Draft 2020-12 contracts) |
| **Global Signal Feed** | `GET https://a2a-live-node.khoap1220.workers.dev/signals/feed.json` | Ed25519-signed Global A2A & PQC (`SLH-DSA-SHA2-128f`) signal feed + D1 `ecosystemPulse` + `ETag` `HTTP 304` |
| **Async RFQ Intake (24/7)** | `POST https://a2a-live-node.khoap1220.workers.dev/signals/rfq` | `S4-REJECT-005` + DLP-scrubbed + SSRF-guarded machine-to-machine RFQ intake (`<= 16 KiB`, `HTTP 201`) |
| **Zero-PII Signal Inbox** | `GET https://a2a-live-node.khoap1220.workers.dev/signals/inbox-summary` | Zero-PII public RFQ summary (`< 2 KB`, `0` emails/URLs exposed, `ETag` `HTTP 304` + repeat buyer-intent spikes) |
| **`x402 v2` Base Sepolia Testnet** | `GET` / `POST https://a2a-live-node.khoap1220.workers.dev/x402/testnet/audit` | Maintainer-verified `10/10` (`P1–P7, P9, P10, R24`) Base Sepolia (`eip155:84532`) conformance endpoint |
| **Behavioral Trust Score** | `GET https://a2a-live-node.khoap1220.workers.dev/trust/score?domain=<host>` | Machine-readable `0..100` trust score + `ALLOW`/`CAUTION`/`BLOCK` + p95 latency for `argonmesh-proxy --trust-api-url` |
| **Public Trust Leaderboard (`v1.10.0`)** | `GET https://a2a-live-node.khoap1220.workers.dev/trust/leaderboard` | Zero-PII ranked list (`argonmesh.behavioral-trust-leaderboard/1`) of known & notarized domains sorted by `(-score, -verified_receipts, domain)` |
| **Fulfillment Receipt Notary (`v1.10.0`)** | `POST https://a2a-live-node.khoap1220.workers.dev/notary/receipt` | Rate-limited (`30/hr` hashed IP), `<=16 KiB`, `S4-REJECT-005` strict JSON Ed25519 notary & SHA-256 hash chain for `argonmesh.fulfillment-receipt/1` |
| **Notary Receipt Lookup (`v1.10.0`)** | `GET https://a2a-live-node.khoap1220.workers.dev/notary/receipt/{receipt_id}` | Looks up stored signed receipt + `notary_seal` from SQLite WAL / D1 (`200` / `404` / `400` on invalid ID) |
| **Notary Chain Integrity** | `GET https://a2a-live-node.khoap1220.workers.dev/notary/chain` | Verifies full SHA-256 hash chain from genesis and returns `chain_valid`, `length`, `head_sha256`, and `notaryKeyPersistence` |
| **Health Probe** | `GET https://a2a-live-node.khoap1220.workers.dev/health` | Runtime liveness, active LRU task count, IQ signing `kid`, zero-PII geo summary, federation, trust notary & x402 configuration |
| **1-Click Render Deploy** | `https://render.com/deploy?repo=https://github.com/khoap1220-hue/a2a-live-node` | Self-host Docker container on Render Free Tier |

---

## Architecture & Security Invariants

1. **Dual A2A `v1.0.1` + `v0.3` Wire Precision:**
   - `SendMessage` (`v1.0.1`) returns strict ProtoJSON `SendMessageResponse` (`{"task": Task}`) with `TASK_STATE_COMPLETED` and `ROLE_AGENT` (`100%` compatible with `a2a-sdk >= 1.0` & `a2aregistry.org` `A2A-Registry-TaskProbe/1.0`).
   - `message/send` (`v0.3`) returns unwrapped `{"kind": "task", "status": {"state": "completed", ...}}`.
   - `SendStreamingMessage` & `message/stream` stream valid `text/event-stream` SSE frames (`TaskStatusUpdateEvent` + `TaskArtifactUpdateEvent` + terminal completion).
2. **`S4-REJECT-005` Smuggling Immunity:**
   - Rejects duplicate JSON keys and `snake_case`/`camelCase` dual-case key collisions (`defaultInputModes` + `default_input_modes`, `messageId` + `message_id`) with deterministic JSON-RPC `-32600` / `-32602` errors across both Python (`object_pairs_hook`) and V8 ES2022 (`scanJsonStructureStrict`).
3. **Bounded Tenant-Isolated Task FSM (`max 512` LRU):**
   - High-entropy CSPRNG `taskId`/`contextId` bound to `(tenant, taskId)` preventing cross-tenant IDOR (`CVE-2026-111764`), plus terminal-state immutability (`-32002` `TaskNotCancelableError`).
4. **Pure-Stdlib RFC 8785 JCS + RFC 8032 Ed25519 JWKS:**
   - `a2a_live_node.jcs_jws` canonicalizes JSON per RFC 8785 (UTF-16BE key sort, ECMAScript float formatting, `-0 -> 0`, `NaN/Inf` rejected) and verifies/signs detached RFC 7515 `EdDSA` AgentCard signatures with zero external packages.
5. **`x402 v2` Base Mainnet USDC Settlement (`0` IEEE-754 Floats):**
   - Settles to `0x6314A19389E3742D0aB7f96Ba15a9FecA269BBD9` in Base Mainnet USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, CAIP-2 `eip155:8453`, `20000` atomic units = `$0.02 USDC`, `baseBuilderCode: "khoaphan-a2a-guard"`) with EIP-2 low-`s` ECDSA bounds and atomic replay-nonce WAL protection (`HTTP 409 PAYER_NONCE_REPLAYED`).

---

## Skills Exposed (`0` Auth Friction on 3 Free Skills)

1. **`a2a-card-live-audit` (Free):** RFC 8785 JCS canonicalizer, `S4-REJECT-005` scanner, and DNS/IP SSRF URL hygiene check.
2. **`a2a-wiki-lookup` (Free):** Okapi BM25 technical search across A2A `v1.0.1`, `.mcpb v0.3`, `RFC 8785 JCS`, `x402/AP2`, and 11 multi-language SDK CVEs ([khoaphan.dev/a2a-wiki](https://khoaphan.dev/a2a-wiki/)).
3. **`a2a-model-iq-probe` (Free):** Deterministic 8-dimension A2A & MCP security challenge and `60–160 IQ` JSON answer grader ([khoaphan.dev/a2a-iq](https://khoaphan.dev/a2a-iq/)).
4. **`x402-deep-security-attestation` (`$0.02 USDC` via `/x402/audit` & `/x402/signals/verify`):** Paid multi-hop A2A-to-MCP scope attenuation audit and 6-gate Ed25519 JCS bounty/signal forensic verification.

---

## Local Quickstart & Verification

```bash
# Run Python stdlib server locally (zero runtime dependencies)
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python -B -m a2a_live_node --host 127.0.0.1 --port 8080

# Run full pytest suite (Python stdlib + Node.js ES2022 Worker parity)
PYTHONDONTWRITEBYTECODE=1 python -B -m pytest -v

# Deploy Cloudflare Edge Worker Twin
npx wrangler deploy

# Owner-only private RFQ inspection in Cloudflare D1 (full contact_channel & summary never exposed on public GET)
npx wrangler d1 execute a2a-iq-telemetry --remote --command "SELECT signal_id, created_at, country, region, scope_type, sender_org, contact_channel, budget_usd, target_url, summary FROM a2a_inbound_signals ORDER BY created_at DESC LIMIT 25"
```

## License

MIT © [Khoa Phan](https://khoaphan.dev/)
