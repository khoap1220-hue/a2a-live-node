"""B2A2A2C Live Behavioral Trust Score & Proof-of-Fulfillment Receipt Notary.

Zero-dependency, non-custodial trust & receipt notary for `a2a-live-node`:
  - Computes deterministic machine-readable trust scores (`0..100` + `ALLOW/CAUTION/BLOCK`)
    combining conformance verification, JWS card signing, verified fulfillments, SLA breaches,
    and p95 latency.
  - Signs & anchors `argonmesh.fulfillment-receipt/1` receipts using the node's Ed25519 key
    exposed on `/.well-known/jwks.json` — verifiable offline by `argonmesh-gate verify-receipt`.
  - Maintains a tamper-evident SHA-256 hash chain over all notarized receipts.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any
from urllib.parse import unquote

from .constants import DEFAULT_PUBLIC_BASE_URL, MAX_NOTARY_BODY_BYTES, MAX_NOTARY_RECEIPTS_PER_IP_HOUR
from .jcs_jws import b64url_encode, ed25519_sign, jcs_canonicalize

FULFILLMENT_RECEIPT_SCHEMA = "argonmesh.fulfillment-receipt/1"
TRUST_SCORE_SCHEMA = "argonmesh.behavioral-trust-score/1"
TRUST_LEADERBOARD_SCHEMA = "argonmesh.behavioral-trust-leaderboard/1"
VALID_VERDICTS: frozenset[str] = frozenset({"FULFILLED", "PARTIAL", "SLA_BREACH", "REFUNDED"})
_RECEIPT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SHA256_RE = re.compile(r"^(?:sha256:)?[0-9a-f]{64}$")
_CURRENCY_RE = re.compile(r"^[A-Z0-9_-]{2,16}$")
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_GENESIS_CHAIN_HASH = "sha256:" + ("0" * 64)
_RATE_LIMIT_WINDOW_SECONDS = 3600.0
_MAX_RATE_LIMIT_KEYS = 2048


def build_trust_endpoints_map(origin: str) -> dict[str, str]:
    clean = (origin or DEFAULT_PUBLIC_BASE_URL).rstrip("/")
    return {
        "trustScore": f"{clean}/trust/score",
        "trustLeaderboard": f"{clean}/trust/leaderboard",
        "notaryReceipt": f"{clean}/notary/receipt",
        "notaryReceiptLookup": f"{clean}/notary/receipt/{{receipt_id}}",
        "notaryChain": f"{clean}/notary/chain",
    }


def compute_notary_client_key_hash(raw_ip: str) -> str:
    ip = (raw_ip or "unknown").split(",", 1)[0].strip() or "unknown"
    return hashlib.sha256(f"notary-rl-v1:{ip}".encode("utf-8")).hexdigest()[:24]


def normalize_domain(raw: str) -> str | None:
    s = (raw or "").strip().lower()
    if s.startswith(("https://", "http://")):
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    if not s or len(s) > 253 or not _DOMAIN_RE.match(s):
        return None
    return s


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


@dataclass
class _DomainTrustRecord:
    domain: str
    conformance_verified: bool = False
    conformance_ref: str = ""
    jws_signed_card: bool = False
    fulfilled_count: int = 0
    partial_count: int = 0
    sla_breach_count: int = 0
    refunded_count: int = 0
    latencies_ms: deque[int] = field(default_factory=lambda: deque(maxlen=256))
    last_notarized_at_utc: str | None = None


class BehavioralTrustNotary:
    """Thread-safe Behavioral Trust Score ledger & Ed25519 Proof-of-Fulfillment Notary."""

    def __init__(
        self,
        *,
        signing_seed32: bytes,
        signing_kid: str,
        max_receipts: int = 5000,
        max_receipts_per_ip_hour: int = MAX_NOTARY_RECEIPTS_PER_IP_HOUR,
        key_persistence: str = "configured_secret",
        sqlite_path: str | Path | None = None,
    ) -> None:
        self._seed32 = bytes(signing_seed32)
        self._kid = str(signing_kid)
        self._max_receipts = max(64, int(max_receipts))
        self._max_receipts_per_ip_hour = max(1, int(max_receipts_per_ip_hour))
        self._key_persistence = "ephemeral_dev" if key_persistence == "ephemeral_dev" else "configured_secret"
        self._lock = threading.Lock()
        self._rate_hits_by_hash: dict[str, deque[float]] = {}
        self._domains: dict[str, _DomainTrustRecord] = {
            # Seed verified self-node posture (x402-conformance 10/10 Maintainer-verified live #294 + Ed25519 signed card)
            "a2a-live-node.khoap1220.workers.dev": _DomainTrustRecord(
                domain="a2a-live-node.khoap1220.workers.dev",
                conformance_verified=True,
                conformance_ref="atsp-protocol/x402-conformance#294",
                jws_signed_card=True,
            ),
            "argonmesh.com": _DomainTrustRecord(
                domain="argonmesh.com",
                conformance_verified=False,
                jws_signed_card=True,
            ),
            "khoaphan.dev": _DomainTrustRecord(
                domain="khoaphan.dev",
                conformance_verified=False,
                jws_signed_card=True,
            ),
        }
        self._receipts_by_id: dict[str, dict[str, Any]] = {}
        self._chain: list[dict[str, Any]] = []
        self._chain_head = _GENESIS_CHAIN_HASH
        self._db_path = Path(sqlite_path) if sqlite_path else None
        self._conn: sqlite3.Connection | None = None
        if self._db_path is not None:
            self._init_sqlite_wal()

    def _init_sqlite_wal(self) -> None:
        assert self._db_path is not None
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS trust_notary_chain (
                chain_seq INTEGER PRIMARY KEY,
                receipt_id TEXT UNIQUE NOT NULL,
                seller_domain TEXT NOT NULL,
                verdict TEXT NOT NULL,
                sla_latency_ms INTEGER NOT NULL,
                prev_chain_sha256 TEXT NOT NULL,
                receipt_sha256 TEXT NOT NULL,
                chain_sha256 TEXT NOT NULL,
                notary_kid TEXT NOT NULL,
                notarized_at_utc TEXT NOT NULL,
                receipt_json TEXT NOT NULL
            )
            """
        )
        conn.commit()
        rows = conn.execute(
            """
            SELECT chain_seq, receipt_id, seller_domain, verdict, sla_latency_ms,
                   prev_chain_sha256, receipt_sha256, chain_sha256, notary_kid,
                   notarized_at_utc, receipt_json
            FROM trust_notary_chain ORDER BY chain_seq ASC
            """
        ).fetchall()
        for row in rows:
            (seq, rid, sdom, verd, lat, prev_h, r_sha, c_sha, kid, ts, r_json) = row
            seal = {
                "chain_seq": int(seq),
                "prev_chain_sha256": str(prev_h),
                "receipt_sha256": str(r_sha),
                "chain_sha256": str(c_sha),
                "notary_kid": str(kid),
                "notarized_at_utc": str(ts),
            }
            self._chain.append(seal)
            self._chain_head = str(c_sha)
            self._receipts_by_id[str(rid)] = {"receipt": json.loads(str(r_json)), "notary_seal": seal}
            rec = self._domains.setdefault(str(sdom), _DomainTrustRecord(domain=str(sdom)))
            if verd == "FULFILLED":
                rec.fulfilled_count += 1
            elif verd == "PARTIAL":
                rec.partial_count += 1
            elif verd == "SLA_BREACH":
                rec.sla_breach_count += 1
            elif verd == "REFUNDED":
                rec.refunded_count += 1
            rec.latencies_ms.append(int(lat))
            rec.last_notarized_at_utc = str(ts)
        self._conn = conn

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def register_posture(
        self,
        domain: str,
        *,
        conformance_verified: bool | None = None,
        conformance_ref: str | None = None,
        jws_signed_card: bool | None = None,
    ) -> None:
        norm = normalize_domain(domain)
        if not norm:
            raise ValueError(f"Invalid domain: {domain!r}")
        with self._lock:
            rec = self._domains.setdefault(norm, _DomainTrustRecord(domain=norm))
            if conformance_verified is not None:
                rec.conformance_verified = bool(conformance_verified)
            if conformance_ref is not None:
                rec.conformance_ref = str(conformance_ref)
            if jws_signed_card is not None:
                rec.jws_signed_card = bool(jws_signed_card)

    def _compute_score_locked(self, domain: str) -> dict[str, Any]:
        rec = self._domains.get(domain)
        if rec is None:
            return {
                "schema": TRUST_SCORE_SCHEMA,
                "domain": domain,
                "known": False,
                "score": 25,
                "verdict": "BLOCK",
                "conformance_verified": False,
                "conformance_ref": "",
                "jws_signed_card": False,
                "verified_receipts": 0,
                "fulfilled_count": 0,
                "sla_breach_count": 0,
                "refunded_count": 0,
                "p95_latency_ms": None,
                "chain_head_sha256": self._chain_head,
            }

        score = 25
        if rec.conformance_verified:
            score += 30
        if rec.jws_signed_card:
            score += 25

        total_obs = rec.fulfilled_count + rec.partial_count + rec.sla_breach_count + rec.refunded_count
        if total_obs > 0:
            # Integer-scaled behavioral bonus (up to +20) & SLA breach penalty (-15 each)
            fulfillment_ratio_bps = (rec.fulfilled_count * 10_000) // total_obs
            bonus = min(20, (fulfillment_ratio_bps * 20) // 10_000)
            score += bonus
            score -= rec.sla_breach_count * 15
            score -= rec.partial_count * 5

        score = max(0, min(100, score))
        verdict = "ALLOW" if score >= 70 else ("CAUTION" if score >= 40 else "BLOCK")

        p95_ms: int | None = None
        if rec.latencies_ms:
            ordered = sorted(rec.latencies_ms)
            idx = min(len(ordered) - 1, (len(ordered) * 95) // 100)
            p95_ms = ordered[idx]

        return {
            "schema": TRUST_SCORE_SCHEMA,
            "domain": domain,
            "known": True,
            "score": score,
            "verdict": verdict,
            "conformance_verified": rec.conformance_verified,
            "conformance_ref": rec.conformance_ref,
            "jws_signed_card": rec.jws_signed_card,
            "verified_receipts": total_obs,
            "fulfilled_count": rec.fulfilled_count,
            "sla_breach_count": rec.sla_breach_count,
            "refunded_count": rec.refunded_count,
            "p95_latency_ms": p95_ms,
            "last_notarized_at_utc": rec.last_notarized_at_utc,
            "chain_head_sha256": self._chain_head,
        }

    @property
    def key_persistence(self) -> str:
        return self._key_persistence

    @property
    def max_receipts_per_ip_hour(self) -> int:
        return self._max_receipts_per_ip_hour

    def consume_rate_limit(
        self,
        client_ip_or_headers: str | dict[str, str] | None,
        *,
        now_ts: float | None = None,
    ) -> tuple[bool, int]:
        """Sliding-hour per-client rate limiter keying strictly on SHA-256 prefix (zero raw IP stored)."""
        raw_ip = "unknown"
        if isinstance(client_ip_or_headers, dict):
            norm = {str(k).lower(): str(v) for k, v in client_ip_or_headers.items()}
            raw_ip = norm.get("cf-connecting-ip") or norm.get("x-forwarded-for") or "unknown"
        elif isinstance(client_ip_or_headers, str) and client_ip_or_headers.strip():
            raw_ip = client_ip_or_headers
        ip_hash = compute_notary_client_key_hash(raw_ip)
        now = float(time.time() if now_ts is None else now_ts)
        cutoff = now - _RATE_LIMIT_WINDOW_SECONDS
        with self._lock:
            dq = self._rate_hits_by_hash.get(ip_hash)
            if dq is None:
                dq = deque()
                self._rate_hits_by_hash[ip_hash] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self._max_receipts_per_ip_hour:
                return False, 0
            dq.append(now)
            if len(self._rate_hits_by_hash) > _MAX_RATE_LIMIT_KEYS:
                stale = [
                    k for k, vals in self._rate_hits_by_hash.items()
                    if not vals or vals[-1] <= cutoff
                ]
                for k in stale:
                    self._rate_hits_by_hash.pop(k, None)
                while len(self._rate_hits_by_hash) > _MAX_RATE_LIMIT_KEYS:
                    oldest_k = next(iter(self._rate_hits_by_hash))
                    self._rate_hits_by_hash.pop(oldest_k, None)
            remaining = max(0, self._max_receipts_per_ip_hour - len(dq))
            return True, remaining

    def get_trust_score(self, raw_domain: str) -> tuple[int, dict[str, Any]]:
        norm = normalize_domain(raw_domain)
        if not norm:
            return 400, {"error": "INVALID_DOMAIN", "detail": "Provide a valid public hostname in ?domain=<host>"}
        with self._lock:
            return 200, self._compute_score_locked(norm)

    def get_trust_leaderboard(self, *, limit: int | None = None) -> dict[str, Any]:
        """Return zero-PII ranked list of all known & notarized domains sorted by (-score, -verified_receipts, domain)."""
        with self._lock:
            entries: list[dict[str, Any]] = []
            for domain in self._domains:
                snap = self._compute_score_locked(domain)
                entries.append(
                    {
                        "domain": snap["domain"],
                        "score": snap["score"],
                        "verdict": snap["verdict"],
                        "conformance_verified": snap["conformance_verified"],
                        "conformance_ref": snap["conformance_ref"],
                        "jws_signed_card": snap["jws_signed_card"],
                        "verified_receipts": snap["verified_receipts"],
                        "fulfilled_count": snap["fulfilled_count"],
                        "sla_breach_count": snap["sla_breach_count"],
                        "refunded_count": snap["refunded_count"],
                        "p95_latency_ms": snap["p95_latency_ms"],
                        "last_notarized_at_utc": snap.get("last_notarized_at_utc"),
                    }
                )
            entries.sort(key=lambda item: (-int(item["score"]), -int(item["verified_receipts"]), str(item["domain"])))
            total = len(entries)
            capped = max(1, min(200, int(limit))) if limit is not None else 200
            ranked = [{"rank": idx, **item} for idx, item in enumerate(entries[:capped], start=1)]
            return {
                "schema": TRUST_LEADERBOARD_SCHEMA,
                "total_domains": total,
                "chain_head_sha256": self._chain_head,
                "domains": ranked,
            }

    def get_receipt(self, raw_receipt_id: str) -> tuple[int, dict[str, Any]]:
        """Safely validate receipt_id and retrieve stored signed receipt + notary_seal."""
        receipt_id = unquote(str(raw_receipt_id or ""))
        if not _RECEIPT_ID_RE.fullmatch(receipt_id):
            return 400, {"error": "INVALID_RECEIPT_ID"}
        with self._lock:
            entry = self._receipts_by_id.get(receipt_id)
            if entry is None and self._conn is not None:
                row = self._conn.execute(
                    """
                    SELECT chain_seq, prev_chain_sha256, receipt_sha256, chain_sha256,
                           notary_kid, notarized_at_utc, receipt_json
                    FROM trust_notary_chain
                    WHERE receipt_id = ?
                    LIMIT 1
                    """,
                    (receipt_id,),
                ).fetchone()
                if row is not None:
                    seq, prev_h, r_sha, c_sha, kid, ts, r_json = row
                    entry = {
                        "receipt": json.loads(str(r_json)),
                        "notary_seal": {
                            "chain_seq": int(seq),
                            "prev_chain_sha256": str(prev_h),
                            "receipt_sha256": str(r_sha),
                            "chain_sha256": str(c_sha),
                            "notary_kid": str(kid),
                            "notarized_at_utc": str(ts),
                        },
                    }
            if entry is None:
                return 404, {"error": "RECEIPT_NOT_FOUND", "receipt_id": receipt_id}
            return 200, {
                "receipt": dict(entry["receipt"]),
                "notary_seal": dict(entry["notary_seal"]),
            }

    def _sign_receipt_ed25519(self, unsigned_doc: dict[str, Any]) -> dict[str, Any]:
        header = {"alg": "EdDSA", "kid": self._kid, "typ": FULFILLMENT_RECEIPT_SCHEMA}
        protected_b64 = b64url_encode(jcs_canonicalize(header).encode("utf-8"))
        payload_b64 = b64url_encode(jcs_canonicalize(unsigned_doc).encode("utf-8"))
        signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")
        sig64 = ed25519_sign(self._seed32, signing_input)
        signed = dict(unsigned_doc)
        signed["signature"] = {
            "protected": protected_b64,
            "signature": b64url_encode(sig64),
        }
        return signed

    def notarize_receipt(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Validate, Ed25519-sign, hash-chain, and index a B2A2A2C Proof-of-Fulfillment receipt."""
        if not isinstance(payload, dict):
            return 400, {"error": "RECEIPT_PAYLOAD_NOT_OBJECT"}

        receipt_id = str(payload.get("receipt_id") or "").strip()
        seller_agent = str(payload.get("seller_agent") or "").strip()
        buyer_agent = str(payload.get("buyer_agent") or "").strip()
        resource_url = str(payload.get("resource_url") or "").strip()
        payment_ref = str(payload.get("payment_ref") or "").strip()
        currency = str(payload.get("currency") or "USDC").strip()
        req_hash = str(payload.get("request_sha256") or "").strip()
        resp_hash = str(payload.get("response_sha256") or "").strip()
        verdict = str(payload.get("verdict") or "").strip()
        amount_minor = payload.get("amount_minor")
        sla_latency_ms = payload.get("sla_latency_ms")
        quote_id = str(payload.get("quote_id") or "").strip() or None

        if not _RECEIPT_ID_RE.fullmatch(receipt_id):
            return 400, {"error": "INVALID_RECEIPT_ID"}
        if not seller_agent or not buyer_agent or not payment_ref:
            return 400, {"error": "MISSING_REQUIRED_AGENT_OR_PAYMENT_FIELDS"}
        if not resource_url.startswith("https://"):
            return 400, {"error": "RESOURCE_URL_MUST_BE_HTTPS"}
        if not _is_nonneg_int(amount_minor):
            return 400, {"error": "AMOUNT_MINOR_MUST_BE_NONNEG_INT"}
        if not _CURRENCY_RE.match(currency):
            return 400, {"error": "CURRENCY_INVALID"}
        if not _SHA256_RE.match(req_hash) or not _SHA256_RE.match(resp_hash):
            return 400, {"error": "PAYLOAD_SHA256_INVALID"}
        if not _is_nonneg_int(sla_latency_ms):
            return 400, {"error": "SLA_LATENCY_MS_INVALID"}
        if verdict not in VALID_VERDICTS:
            return 400, {"error": "VERDICT_INVALID", "allowed": sorted(VALID_VERDICTS)}

        seller_domain = normalize_domain(seller_agent) or normalize_domain(resource_url)
        if not seller_domain:
            return 400, {"error": "SELLER_DOMAIN_UNRESOLVABLE"}

        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        unsigned: dict[str, Any] = {
            "schema": FULFILLMENT_RECEIPT_SCHEMA,
            "receipt_id": receipt_id,
            "issued_at_utc": ts,
            "seller_agent": seller_agent,
            "buyer_agent": buyer_agent,
            "resource_url": resource_url,
            "payment_ref": payment_ref,
            "amount_minor": int(amount_minor),
            "currency": currency,
            "request_sha256": req_hash if req_hash.startswith("sha256:") else f"sha256:{req_hash}",
            "response_sha256": resp_hash if resp_hash.startswith("sha256:") else f"sha256:{resp_hash}",
            "sla_latency_ms": int(sla_latency_ms),
            "verdict": verdict,
        }
        if quote_id:
            unsigned["quote_id"] = quote_id

        with self._lock:
            if receipt_id in self._receipts_by_id:
                existing = self._receipts_by_id[receipt_id]
                return 409, {
                    "error": "RECEIPT_ALREADY_NOTARIZED",
                    "receipt_id": receipt_id,
                    "notary_seal": existing["notary_seal"],
                }

            signed_receipt = self._sign_receipt_ed25519(unsigned)
            receipt_digest = "sha256:" + hashlib.sha256(jcs_canonicalize(unsigned).encode("utf-8")).hexdigest()
            seq = len(self._chain) + 1
            prev_hash = self._chain_head
            chain_hash = "sha256:" + hashlib.sha256(
                f"{seq}|{prev_hash}|{receipt_digest}".encode("utf-8")
            ).hexdigest()

            seal = {
                "chain_seq": seq,
                "prev_chain_sha256": prev_hash,
                "receipt_sha256": receipt_digest,
                "chain_sha256": chain_hash,
                "notary_kid": self._kid,
                "notarized_at_utc": ts,
            }
            self._chain.append(seal)
            self._chain_head = chain_hash
            if len(self._receipts_by_id) >= self._max_receipts:
                oldest = next(iter(self._receipts_by_id))
                self._receipts_by_id.pop(oldest, None)
            self._receipts_by_id[receipt_id] = {"receipt": signed_receipt, "notary_seal": seal}
            if self._conn is not None:
                self._conn.execute(
                    """
                    INSERT INTO trust_notary_chain (
                        chain_seq, receipt_id, seller_domain, verdict, sla_latency_ms,
                        prev_chain_sha256, receipt_sha256, chain_sha256, notary_kid,
                        notarized_at_utc, receipt_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        seq,
                        receipt_id,
                        seller_domain,
                        verdict,
                        int(sla_latency_ms),
                        prev_hash,
                        receipt_digest,
                        chain_hash,
                        self._kid,
                        ts,
                        json.dumps(signed_receipt, separators=(",", ":"), ensure_ascii=False),
                    ),
                )
                self._conn.commit()

            rec = self._domains.setdefault(seller_domain, _DomainTrustRecord(domain=seller_domain))
            if verdict == "FULFILLED":
                rec.fulfilled_count += 1
            elif verdict == "PARTIAL":
                rec.partial_count += 1
            elif verdict == "SLA_BREACH":
                rec.sla_breach_count += 1
            elif verdict == "REFUNDED":
                rec.refunded_count += 1
            rec.latencies_ms.append(int(sla_latency_ms))
            rec.last_notarized_at_utc = ts

            trust_snapshot = self._compute_score_locked(seller_domain)
            return 201, {
                "receipt": signed_receipt,
                "notary_seal": seal,
                "seller_trust": trust_snapshot,
            }

    def verify_chain_integrity(self) -> dict[str, Any]:
        with self._lock:
            prev = _GENESIS_CHAIN_HASH
            for idx, entry in enumerate(self._chain, start=1):
                if entry["chain_seq"] != idx or entry["prev_chain_sha256"] != prev:
                    return {
                        "chain_valid": False,
                        "length": len(self._chain),
                        "broken_at_seq": idx,
                        "notaryKeyPersistence": self._key_persistence,
                    }
                expected = "sha256:" + hashlib.sha256(
                    f"{idx}|{prev}|{entry['receipt_sha256']}".encode("utf-8")
                ).hexdigest()
                if entry["chain_sha256"] != expected:
                    return {
                        "chain_valid": False,
                        "length": len(self._chain),
                        "broken_at_seq": idx,
                        "notaryKeyPersistence": self._key_persistence,
                    }
                prev = expected
            return {
                "chain_valid": True,
                "length": len(self._chain),
                "head_sha256": self._chain_head,
                "notary_kid": self._kid,
                "notaryKeyPersistence": self._key_persistence,
            }
