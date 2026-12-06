"""x402 v2 Base Mainnet USDC Challenge, Strict Integer Atomic Math, and EIP-3009 Replay-Nonce WAL."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import sqlite3
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .constants import (
    BASE_MAINNET_CAIP2,
    BASE_USDC_CONTRACT,
    MAX_NONCE_LEDGER_ENTRIES,
    MAX_SIGNAL_VERIFY_BODY_BYTES,
    NODE_NAME,
    NODE_VERSION,
    X402_AUDIT_PRICE_MINOR_UNITS,
    X402_AUDIT_PRICE_STR,
    X402_BASE_BUILDER_CODE,
    X402_ERC8021_SUFFIX_HEX,
    X402_MAX_TIMEOUT_SECONDS,
    X402_PAY_TO_ADDRESS,
    X402_SIGNAL_VERIFY_DESCRIPTION,
    X402_VERSION,
)
from .iq_engine import SSRFGuardError, validate_ssrf_public_https_url
from .jcs_jws import (
    StrictJsonError,
    b64url_decode,
    b64url_encode,
    ed25519_sign,
    ed25519_verify,
    jcs_canonicalize,
    strict_json_loads,
)
from .skills import audit_url_ssrf_hygiene, run_deep_multihop_attestation

_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_BYTES32_HEX_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_SIG_HEX_RE = re.compile(r"^0x(?:[0-9a-fA-F]{128}|[0-9a-fA-F]{130})$")
_STRICT_UINT_STR_RE = re.compile(r"^[0-9]{1,30}$")

# secp256k1 curve order N & EIP-2 half-order N // 2 (integer constants ONLY)
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N // 2
MAX_SINGLE_AUDIT_PAYMENT_MINOR_UNITS = 10_000_000  # Hard safety ceiling: $10.00 USDC (10,000,000 units)


def parse_strict_minor_units(raw: Any, *, field_name: str = "value") -> int:
    """Parse integer atomic token units while rejecting IEEE-754 floats, decimals, scientific notation, and negatives."""
    if isinstance(raw, bool):
        raise ValueError(f"SPEC_CLASS_09: Boolean rejected for '{field_name}'")
    if isinstance(raw, float):
        raise ValueError(f"SPEC_CLASS_09: IEEE-754 float rejected for '{field_name}'; use integer minor units")
    if isinstance(raw, int):
        if raw < 0:
            raise ValueError(f"SPEC_CLASS_09: Negative integer rejected for '{field_name}'")
        return raw
    if isinstance(raw, str):
        if not _STRICT_UINT_STR_RE.fullmatch(raw):
            raise ValueError(
                f"SPEC_CLASS_09: '{field_name}' must be an unsigned decimal integer string in atomic units, got {raw!r}"
            )
        return int(raw, 10)
    raise ValueError(f"SPEC_CLASS_09: Unsupported type {type(raw).__name__} for '{field_name}'")


class ReplayNonceWAL:
    """Thread-safe bounded replay-nonce ledger with optional SQLite WAL persistence."""

    def __init__(self, *, max_entries: int = MAX_NONCE_LEDGER_ENTRIES, sqlite_path: str | Path | None = None) -> None:
        self._lock = threading.RLock()
        self._max_entries = max(16, int(max_entries))
        self._memory: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._sqlite_path = Path(sqlite_path) if sqlite_path else None
        if self._sqlite_path is not None:
            self._init_sqlite()

    def _init_sqlite(self) -> None:
        assert self._sqlite_path is not None
        self._sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(self._sqlite_path), timeout=5.0) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS x402_consumed_nonces (
                    lock_key TEXT PRIMARY KEY,
                    payer TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    amount_minor_units INTEGER NOT NULL,
                    recorded_at INTEGER NOT NULL
                )
                """
            )
            conn.commit()

    def try_acquire_nonce(self, *, network: str, asset: str, payer: str, nonce: str, amount_minor_units: int, now_ts: int) -> bool:
        """Atomically record `(network, asset, payer, nonce)`. Returns `False` on replay attempt."""
        lock_key = f"{network.lower()}|{asset.lower()}|{payer.lower()}|{nonce.lower()}"
        with self._lock:
            if lock_key in self._memory:
                return False
            if self._sqlite_path is not None:
                with sqlite3.connect(str(self._sqlite_path), timeout=5.0) as conn:
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO x402_consumed_nonces
                        (lock_key, payer, nonce, amount_minor_units, recorded_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (lock_key, payer.lower(), nonce.lower(), amount_minor_units, now_ts),
                    )
                    conn.commit()
                    if cur.rowcount == 0:
                        return False

            self._memory[lock_key] = {
                "payer": payer.lower(),
                "nonce": nonce.lower(),
                "amountMinorUnits": amount_minor_units,
                "recordedAt": now_ts,
            }
            while len(self._memory) > self._max_entries:
                self._memory.popitem(last=False)
            return True

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._memory)


def _encode_b64_header(obj: dict[str, Any]) -> str:
    compact = json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return base64.b64encode(compact).decode("ascii")


def _decode_payment_header(raw_header: str) -> dict[str, Any]:
    stripped = raw_header.strip()
    if not stripped:
        raise ValueError("Empty payment header")
    if stripped.startswith("{"):
        parsed = strict_json_loads(stripped)
    else:
        # Support standard base64 and URL-safe base64
        normalized = stripped.replace("-", "+").replace("_", "/")
        pad = "=" * ((4 - (len(normalized) % 4)) % 4)
        try:
            decoded_bytes = base64.b64decode(normalized + pad, validate=False)
        except Exception as exc:
            raise ValueError(f"Invalid base64 encoding in PAYMENT-SIGNATURE header: {exc}") from exc
        parsed = strict_json_loads(decoded_bytes)
    if not isinstance(parsed, dict):
        raise ValueError("Decoded PAYMENT-SIGNATURE payload must be a JSON object")
    return parsed


X402_AUDIT_DESCRIPTION = (
    "Deep Multi-Hop A2A v1.0.1 & MCP Security Attestation Report "
    "(RFC 8785 JCS lockfile hash, monotonic delegation check, SSRF & 11 SDK CVE scan)"
)


def _build_bazaar_output_example(origin: str) -> dict[str, Any]:
    return {
        "ok": True,
        "x402Version": X402_VERSION,
        "settlement": {
            "success": True,
            "x402Version": X402_VERSION,
            "scheme": "exact",
            "network": BASE_MAINNET_CAIP2,
            "asset": BASE_USDC_CONTRACT,
            "payer": "0x1111111111111111111111111111111111111111",
            "payTo": X402_PAY_TO_ADDRESS,
            "amountMinorUnits": X402_AUDIT_PRICE_STR,
            "nonce": "0x" + ("ab" * 32),
            "authorizationDigestSha256": "0" * 64,
            "baseBuilderCode": X402_BASE_BUILDER_CODE,
            "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
        },
        "attestation": {
            "attestationVersion": "1.0.0",
            "node": NODE_NAME,
            "nodeVersion": NODE_VERSION,
            "verdict": "ATTESTED_CLEAN",
            "hopAttenuationViolations": [],
            "agentCardJcsSha256": None,
            "agentCardIssues": [],
            "ssrfUrlAudit": {
                "url": "https://khoaphan.dev/webhooks/",
                "hostname": "khoaphan.dev",
                "scheme": "https",
                "safe": True,
                "findings": [],
            },
            "verifiedSdkCvesChecked": 11,
            "issuerOrigin": origin,
            "reportJcsSha256": "f" * 64,
        },
    }


def _build_bazaar_output_json_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "required": ["type"],
        "properties": {
            "type": {"type": "string", "enum": ["json"]},
            "example": {
                "type": "object",
                "required": ["ok", "x402Version", "settlement", "attestation"],
                "properties": {
                    "ok": {"type": "boolean"},
                    "x402Version": {"type": "integer", "enum": [2]},
                    "settlement": {
                        "type": "object",
                        "required": [
                            "success",
                            "x402Version",
                            "scheme",
                            "network",
                            "asset",
                            "payer",
                            "payTo",
                            "amountMinorUnits",
                            "nonce",
                            "authorizationDigestSha256",
                            "baseBuilderCode",
                            "erc8021SuffixHex",
                        ],
                        "properties": {
                            "success": {"type": "boolean"},
                            "x402Version": {"type": "integer"},
                            "scheme": {"type": "string", "enum": ["exact"]},
                            "network": {"type": "string", "enum": [BASE_MAINNET_CAIP2]},
                            "asset": {"type": "string"},
                            "payer": {"type": "string", "pattern": "^0x[0-9a-fA-F]{40}$"},
                            "payTo": {"type": "string", "pattern": "^0x[0-9a-fA-F]{40}$"},
                            "amountMinorUnits": {"type": "string", "pattern": "^[0-9]{1,30}$"},
                            "nonce": {"type": "string", "pattern": "^0x[0-9a-fA-F]{64}$"},
                            "authorizationDigestSha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                            "baseBuilderCode": {"type": "string"},
                            "erc8021SuffixHex": {"type": "string", "pattern": "^0x[0-9a-f]+$"},
                        },
                    },
                    "attestation": {
                        "type": "object",
                        "required": [
                            "attestationVersion",
                            "node",
                            "nodeVersion",
                            "verdict",
                            "hopAttenuationViolations",
                            "agentCardIssues",
                            "verifiedSdkCvesChecked",
                            "issuerOrigin",
                            "reportJcsSha256",
                        ],
                        "properties": {
                            "attestationVersion": {"type": "string"},
                            "node": {"type": "string"},
                            "nodeVersion": {"type": "string"},
                            "verdict": {"type": "string", "enum": ["ATTESTED_CLEAN", "VIOLATIONS_DETECTED"]},
                            "hopAttenuationViolations": {"type": "array", "items": {"type": "object"}},
                            "agentCardJcsSha256": {"type": ["string", "null"]},
                            "agentCardIssues": {"type": "array", "items": {"type": "object"}},
                            "ssrfUrlAudit": {"type": ["object", "null"]},
                            "verifiedSdkCvesChecked": {"type": "integer"},
                            "issuerOrigin": {"type": "string"},
                            "reportJcsSha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                        },
                    },
                },
            },
        },
    }


def build_x402_bazaar_extension(*, base_url: str, method: str = "POST") -> dict[str, Any]:
    """Build Coinbase CDP x402 v2 `@x402/extensions/bazaar` discovery metadata (`info` + Draft 2020-12 `schema`)."""
    origin = base_url.rstrip("/")
    verb = method.upper() if method.upper() in ("GET", "POST") else "POST"
    out_example = _build_bazaar_output_example(origin)
    out_schema = _build_bazaar_output_json_schema()

    if verb == "GET":
        return {
            "info": {
                "input": {
                    "type": "http",
                    "method": "GET",
                    "queryParams": {
                        "targetUrl": "https://khoaphan.dev/webhooks/",
                    },
                },
                "output": {
                    "type": "json",
                    "example": out_example,
                },
            },
            "schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "required": ["input"],
                "properties": {
                    "input": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["type", "method"],
                        "properties": {
                            "type": {"type": "string", "const": "http"},
                            "method": {"type": "string", "enum": ["GET"]},
                            "queryParams": {
                                "type": "object",
                                "additionalProperties": False,
                                "properties": {
                                    "targetUrl": {
                                        "type": "string",
                                        "description": "Optional HTTPS webhook or A2A endpoint URL to audit for SSRF, CRLF, and redirect leakage.",
                                    }
                                },
                                "required": [],
                            },
                        },
                    },
                    "output": out_schema,
                },
            },
        }

    return {
        "info": {
            "input": {
                "type": "http",
                "method": "POST",
                "bodyType": "json",
                "body": {
                    "targetUrl": "https://khoaphan.dev/webhooks/",
                    "delegationHops": [
                        {
                            "allowed_tools": ["read_order", "refund_order"],
                            "max_spend_minor_units": 50000,
                            "allowed_payees": [X402_PAY_TO_ADDRESS],
                        },
                        {
                            "allowed_tools": ["read_order"],
                            "max_spend_minor_units": 20000,
                            "allowed_payees": [X402_PAY_TO_ADDRESS],
                        },
                    ],
                },
            },
            "output": {
                "type": "json",
                "example": out_example,
            },
        },
        "schema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["input"],
            "properties": {
                "input": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["type", "method", "bodyType", "body"],
                    "properties": {
                        "type": {"type": "string", "const": "http"},
                        "method": {"type": "string", "enum": ["POST"]},
                        "bodyType": {"type": "string", "enum": ["json", "form-data", "text"]},
                        "body": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "targetUrl": {
                                    "type": "string",
                                    "description": "Optional HTTPS endpoint or pushNotification webhook URL to scan for SSRF, CRLF, and redirect credential leaks.",
                                },
                                "agentCard": {
                                    "type": "object",
                                    "description": "Optional A2A v1.0.1 AgentCard JSON object to canonicalize via RFC 8785 JCS and audit.",
                                },
                                "delegationHops": {
                                    "type": "array",
                                    "description": "Ordered multi-hop A2A-to-MCP delegation frames audited for monotonic tool, spend-cap, and payee narrowing.",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "allowed_tools": {"type": "array", "items": {"type": "string"}},
                                            "max_spend_minor_units": {"type": "integer", "minimum": 0},
                                            "allowed_payees": {"type": "array", "items": {"type": "string"}},
                                        },
                                    },
                                },
                            },
                        },
                    },
                },
                "output": out_schema,
            },
        },
    }


def build_x402_output_schema(*, method: str = "POST") -> dict[str, Any]:
    """Build backward-compatible `accepts[].outputSchema` for x402 v1/hybrid Bazaar crawlers."""
    verb = method.upper() if method.upper() in ("GET", "POST") else "POST"
    input_desc: dict[str, Any] = {
        "type": "http",
        "method": verb,
        "discoverable": True,
        "queryParams": {
            "targetUrl": {
                "type": "string",
                "required": False,
                "description": "Optional HTTPS webhook or A2A endpoint URL to scan for SSRF and redirect hygiene.",
            }
        },
    }
    if verb == "POST":
        input_desc["bodyType"] = "json"
        input_desc["bodyFields"] = {
            "targetUrl": {
                "type": "string",
                "required": False,
                "description": "Optional HTTPS endpoint or pushNotification webhook URL to scan for SSRF and 11 SDK CVEs.",
            },
            "agentCard": {
                "type": "object",
                "required": False,
                "description": "Optional A2A v1.0.1 AgentCard JSON object to canonicalize via RFC 8785 JCS.",
            },
            "delegationHops": {
                "type": "array",
                "required": False,
                "description": "Ordered multi-hop A2A-to-MCP delegation frames audited for monotonic narrowing.",
            },
        }
    return {
        "input": input_desc,
        "output": {
            "ok": {"type": "boolean", "description": "True when settlement and attestation succeed."},
            "x402Version": {"type": "integer", "description": "x402 protocol major version (2)."},
            "settlement": {"type": "object", "description": "Verified Base Mainnet USDC EIP-3009 receipt with Base Builder Code."},
            "attestation": {"type": "object", "description": "Deterministic RFC 8785 JCS SHA-256 multi-hop security attestation report."},
        },
    }


def build_x402_signals_verify_bazaar_output_example(origin: str) -> dict[str, Any]:
    return {
        "ok": True,
        "x402Version": X402_VERSION,
        "settlement": {
            "success": True,
            "x402Version": X402_VERSION,
            "scheme": "exact",
            "network": BASE_MAINNET_CAIP2,
            "asset": BASE_USDC_CONTRACT,
            "payer": "0x1111111111111111111111111111111111111111",
            "payTo": X402_PAY_TO_ADDRESS,
            "amountMinorUnits": X402_AUDIT_PRICE_STR,
            "nonce": "0x" + ("cd" * 32),
            "authorizationDigestSha256": "0" * 64,
            "baseBuilderCode": X402_BASE_BUILDER_CODE,
            "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
        },
        "attestation": {
            "schemaVersion": "x402-signal-forensics/v1.0",
            "node": NODE_NAME,
            "nodeVersion": NODE_VERSION,
            "issuerOrigin": origin,
            "evaluatedAt": "2026-12-06T00:00:00Z",
            "signal": {
                "signalTitle": "$300 Algora Bounty: Harden A2A Push Webhook SSRF",
                "targetUrl": "https://github.com/acme-org/a2a-gateway/issues/42",
                "ownerType": "Organization",
                "repoStars": 420,
                "escrowBot": "algora-pbc[bot]",
                "humanCompetitors": 1,
                "bodySnippetSha256": "a" * 64,
            },
            "gates": {
                "gate1_url_and_ssrf": {
                    "passed": True,
                    "status": "PASS",
                    "flags": [],
                    "targetHost": "github.com",
                    "scheme": "https",
                },
                "gate2_escrow_and_org_authenticity": {
                    "passed": True,
                    "status": "PASS",
                    "flags": [],
                    "verifiedEscrowBot": True,
                },
                "gate3_competition_density": {
                    "passed": True,
                    "status": "PASS",
                    "flags": [],
                    "humanCompetitors": 1,
                },
                "gate4_cla_and_governance": {
                    "passed": True,
                    "status": "PASS",
                    "flags": [],
                },
                "gate5_scam_and_malware": {
                    "passed": True,
                    "status": "PASS",
                    "flags": [],
                },
                "gate6_composite_verdict": {
                    "passed": True,
                    "status": "PASS",
                    "forensicScore": 100,
                    "verdict": "VERIFIED_HIGH_SIGNAL",
                    "totalFlags": 0,
                    "allFlags": [],
                },
            },
            "forensicScore": 100,
            "verdict": "VERIFIED_HIGH_SIGNAL",
            "flags": [],
            "paymentNonce": "0x" + ("cd" * 32),
            "alg": "EdDSA",
            "kid": "a2a-live-node-ed25519-2026-12-v2",
            "reportJcsSha256": "b" * 64,
            "signature": "A" * 86,
        },
    }


def _build_signals_verify_bazaar_output_json_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "required": ["type"],
        "properties": {
            "type": {"type": "string", "enum": ["json"]},
            "example": {
                "type": "object",
                "required": ["ok", "x402Version", "settlement", "attestation"],
                "properties": {
                    "ok": {"type": "boolean"},
                    "x402Version": {"type": "integer", "enum": [2]},
                    "settlement": {"type": "object"},
                    "attestation": {
                        "type": "object",
                        "required": [
                            "schemaVersion",
                            "node",
                            "nodeVersion",
                            "issuerOrigin",
                            "evaluatedAt",
                            "signal",
                            "gates",
                            "forensicScore",
                            "verdict",
                            "flags",
                            "paymentNonce",
                            "alg",
                            "kid",
                            "reportJcsSha256",
                            "signature",
                        ],
                        "properties": {
                            "schemaVersion": {"type": "string"},
                            "node": {"type": "string"},
                            "nodeVersion": {"type": "string"},
                            "issuerOrigin": {"type": "string"},
                            "evaluatedAt": {"type": "string"},
                            "signal": {"type": "object"},
                            "gates": {"type": "object"},
                            "forensicScore": {"type": "integer", "minimum": 0, "maximum": 100},
                            "verdict": {
                                "type": "string",
                                "enum": [
                                    "VERIFIED_HIGH_SIGNAL",
                                    "CAUTION_WATCH",
                                    "HIGH_RISK_TRAP_OR_NOISE",
                                ],
                            },
                            "flags": {"type": "array", "items": {"type": "string"}},
                            "paymentNonce": {"type": "string"},
                            "alg": {"type": "string", "enum": ["EdDSA"]},
                            "kid": {"type": "string"},
                            "reportJcsSha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                            "signature": {"type": "string"},
                        },
                    },
                },
            },
        },
    }


def build_x402_signals_verify_bazaar_extension(*, base_url: str) -> dict[str, Any]:
    origin = base_url.rstrip("/")
    return {
        "info": {
            "input": {
                "type": "http",
                "method": "POST",
                "bodyType": "json",
                "body": {
                    "signalTitle": "$300 Algora Bounty: Harden A2A Push Webhook SSRF",
                    "targetUrl": "https://github.com/acme-org/a2a-gateway/issues/42",
                    "ownerType": "Organization",
                    "repoStars": 420,
                    "escrowBot": "algora-pbc[bot]",
                    "humanCompetitors": 1,
                    "bodySnippet": "Algora escrow verified ($300). Reproduce & submit PR with pytest coverage.",
                },
            },
            "output": {
                "type": "json",
                "example": build_x402_signals_verify_bazaar_output_example(origin),
            },
        },
        "schema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["input"],
            "properties": {
                "input": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["type", "method", "bodyType", "body"],
                    "properties": {
                        "type": {"type": "string", "const": "http"},
                        "method": {"type": "string", "enum": ["POST"]},
                        "bodyType": {"type": "string", "enum": ["json"]},
                        "body": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "signalTitle": {"type": "string"},
                                "targetUrl": {"type": "string"},
                                "ownerType": {"type": "string"},
                                "repoStars": {"type": "integer", "minimum": 0},
                                "escrowBot": {"type": "string"},
                                "humanCompetitors": {"type": "integer", "minimum": 0},
                                "bodySnippet": {"type": "string"},
                            },
                        },
                    },
                },
                "output": _build_signals_verify_bazaar_output_json_schema(),
            },
        },
    }


def build_x402_signals_verify_output_schema() -> dict[str, Any]:
    return {
        "input": {
            "type": "http",
            "method": "POST",
            "discoverable": True,
            "bodyType": "json",
            "bodyFields": {
                "signalTitle": {
                    "type": "string",
                    "required": False,
                    "description": "Bounty, issue, or RFQ signal title (at least one of targetUrl or signalTitle required).",
                },
                "targetUrl": {
                    "type": "string",
                    "required": False,
                    "description": "Public HTTPS issue, repo, or RFQ URL validated against SSRF.",
                },
                "ownerType": {
                    "type": "string",
                    "required": False,
                    "description": "Repository or signal owner classification ('User' or 'Organization').",
                },
                "repoStars": {
                    "type": "integer",
                    "required": False,
                    "description": "Non-negative integer repository star count.",
                },
                "escrowBot": {
                    "type": "string",
                    "required": False,
                    "description": "Escrow bot handle if present (e.g. 'algora-pbc[bot]', 'polar-sh[bot]', 'opire-bot[bot]').",
                },
                "humanCompetitors": {
                    "type": "integer",
                    "required": False,
                    "description": "Non-negative integer count of active competing human/PR claimants.",
                },
                "bodySnippet": {
                    "type": "string",
                    "required": False,
                    "description": "Optional issue/bounty description excerpt scanned for fake-escrow, CLA, and malware traps.",
                },
            },
        },
        "output": {
            "ok": {"type": "boolean", "description": "True when Base USDC settlement and 6-gate forensics succeed."},
            "x402Version": {"type": "integer", "description": "x402 protocol major version (2)."},
            "settlement": {"type": "object", "description": "Verified Base Mainnet USDC EIP-3009 receipt."},
            "attestation": {
                "type": "object",
                "description": "Ed25519 RFC 8785 JCS-signed 6-gate signal forensic score (0..100) and verdict receipt.",
            },
        },
    }


def build_x402_bazaar_catalog(*, base_url: str) -> dict[str, Any]:
    """Build public HTTP 200 `/x402/bazaar` catalog matching CDP `/platform/v2/x402/discovery/resources`."""
    origin = base_url.rstrip("/")
    resource_url = f"{origin}/x402/audit"
    signals_resource_url = f"{origin}/x402/signals/verify"
    accept_base = {
        "scheme": "exact",
        "network": BASE_MAINNET_CAIP2,
        "asset": BASE_USDC_CONTRACT,
        "payTo": X402_PAY_TO_ADDRESS,
        "amount": X402_AUDIT_PRICE_STR,
        "maxAmountRequired": X402_AUDIT_PRICE_STR,
        "maxTimeoutSeconds": X402_MAX_TIMEOUT_SECONDS,
        "resource": resource_url,
        "description": X402_AUDIT_DESCRIPTION,
        "mimeType": "application/json",
        "extra": {
            "name": "USD Coin",
            "version": "2",
            "baseBuilderCode": X402_BASE_BUILDER_CODE,
            "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
        },
    }
    base_builder_ext = {
        "code": X402_BASE_BUILDER_CODE,
        "network": BASE_MAINNET_CAIP2,
        "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
    }
    items = []
    for verb in ("POST", "GET"):
        acc = dict(accept_base)
        acc["outputSchema"] = build_x402_output_schema(method=verb)
        items.append(
            {
                "resource": resource_url,
                "type": "http",
                "x402Version": X402_VERSION,
                "description": X402_AUDIT_DESCRIPTION,
                "accepts": [acc],
                "extensions": {
                    "bazaar": build_x402_bazaar_extension(base_url=origin, method=verb),
                    "baseBuilder": dict(base_builder_ext),
                },
            }
        )
    signals_accept = {
        "scheme": "exact",
        "network": BASE_MAINNET_CAIP2,
        "asset": BASE_USDC_CONTRACT,
        "payTo": X402_PAY_TO_ADDRESS,
        "amount": X402_AUDIT_PRICE_STR,
        "maxAmountRequired": X402_AUDIT_PRICE_STR,
        "maxTimeoutSeconds": X402_MAX_TIMEOUT_SECONDS,
        "resource": signals_resource_url,
        "description": X402_SIGNAL_VERIFY_DESCRIPTION,
        "mimeType": "application/json",
        "outputSchema": build_x402_signals_verify_output_schema(),
        "extra": {
            "name": "USD Coin",
            "version": "2",
            "baseBuilderCode": X402_BASE_BUILDER_CODE,
            "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
        },
    }
    items.append(
        {
            "resource": signals_resource_url,
            "type": "http",
            "x402Version": X402_VERSION,
            "description": X402_SIGNAL_VERIFY_DESCRIPTION,
            "accepts": [signals_accept],
            "extensions": {
                "bazaar": build_x402_signals_verify_bazaar_extension(base_url=origin),
                "baseBuilder": dict(base_builder_ext),
            },
        }
    )
    return {
        "x402Version": X402_VERSION,
        "nodeVersion": NODE_VERSION,
        "baseBuilderCode": X402_BASE_BUILDER_CODE,
        "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
        "items": items,
    }


def build_x402_signals_verify_payment_required_response(
    *,
    base_url: str,
    custom_error: str | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Build spec-conformant HTTP 402 response + `PAYMENT-REQUIRED` header for `POST /x402/signals/verify`."""
    origin = base_url.rstrip("/")
    resource_url = f"{origin}/x402/signals/verify"
    requirement_entry: dict[str, Any] = {
        "scheme": "exact",
        "network": BASE_MAINNET_CAIP2,
        "asset": BASE_USDC_CONTRACT,
        "payTo": X402_PAY_TO_ADDRESS,
        "amount": X402_AUDIT_PRICE_STR,
        "maxAmountRequired": X402_AUDIT_PRICE_STR,
        "maxTimeoutSeconds": X402_MAX_TIMEOUT_SECONDS,
        "resource": resource_url,
        "description": X402_SIGNAL_VERIFY_DESCRIPTION,
        "mimeType": "application/json",
        "outputSchema": build_x402_signals_verify_output_schema(),
        "extra": {
            "name": "USD Coin",
            "version": "2",
            "baseBuilderCode": X402_BASE_BUILDER_CODE,
            "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
        },
    }
    challenge_body: dict[str, Any] = {
        "x402Version": X402_VERSION,
        "error": custom_error
        or "Payment Required: provide signed Base Mainnet USDC EIP-3009 authorization in PAYMENT-SIGNATURE header.",
        "resource": {
            "url": resource_url,
            "description": X402_SIGNAL_VERIFY_DESCRIPTION,
            "mimeType": "application/json",
        },
        "accepts": [requirement_entry],
        "extensions": {
            "bazaar": build_x402_signals_verify_bazaar_extension(base_url=origin),
            "baseBuilder": {
                "code": X402_BASE_BUILDER_CODE,
                "network": BASE_MAINNET_CAIP2,
                "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
            },
        },
    }
    encoded_header = _encode_b64_header(challenge_body)
    headers = {
        "PAYMENT-REQUIRED": encoded_header,
        "Cache-Control": "no-store",
    }
    return 402, headers, challenge_body


def build_x402_payment_required_response(
    *,
    base_url: str,
    method: str = "POST",
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Build spec-conformant HTTP 402 response + `PAYMENT-REQUIRED` base64 JSON header (`x402Version: 2` + Bazaar)."""
    origin = base_url.rstrip("/")
    resource_url = f"{origin}/x402/audit"
    eff_method = method.upper() if method.upper() in ("GET", "POST") else "POST"
    requirement_entry: dict[str, Any] = {
        "scheme": "exact",
        "network": BASE_MAINNET_CAIP2,
        "asset": BASE_USDC_CONTRACT,
        "payTo": X402_PAY_TO_ADDRESS,
        "amount": X402_AUDIT_PRICE_STR,
        "maxAmountRequired": X402_AUDIT_PRICE_STR,
        "maxTimeoutSeconds": X402_MAX_TIMEOUT_SECONDS,
        "resource": resource_url,
        "description": X402_AUDIT_DESCRIPTION,
        "mimeType": "application/json",
        "outputSchema": build_x402_output_schema(method=eff_method),
        "extra": {
            "name": "USD Coin",
            "version": "2",
            "baseBuilderCode": X402_BASE_BUILDER_CODE,
            "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
        },
    }
    challenge_body: dict[str, Any] = {
        "x402Version": X402_VERSION,
        "error": "Payment Required: provide signed Base Mainnet USDC EIP-3009 authorization in PAYMENT-SIGNATURE header.",
        "resource": {
            "url": resource_url,
            "description": X402_AUDIT_DESCRIPTION,
            "mimeType": "application/json",
        },
        "accepts": [requirement_entry],
        "extensions": {
            "bazaar": build_x402_bazaar_extension(base_url=origin, method=eff_method),
            "baseBuilder": {
                "code": X402_BASE_BUILDER_CODE,
                "network": BASE_MAINNET_CAIP2,
                "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
            },
        },
    }
    encoded_header = _encode_b64_header(challenge_body)
    headers = {
        "PAYMENT-REQUIRED": encoded_header,
        "Cache-Control": "no-store",
    }
    return 402, headers, challenge_body


def _validate_eip3009_signature_hex(sig_hex: str) -> dict[str, Any]:
    if not isinstance(sig_hex, str) or not _SIG_HEX_RE.fullmatch(sig_hex):
        raise ValueError("Invalid EIP-3009 signature format: expected 65-byte (or EIP-2098 64-byte) 0x hex string")
    raw_hex = sig_hex[2:]
    if len(raw_hex) == 130:
        r = int(raw_hex[0:64], 16)
        s = int(raw_hex[64:128], 16)
        v = int(raw_hex[128:130], 16)
        if v not in (0, 1, 27, 28):
            raise ValueError(f"Invalid ECDSA recovery id v={v}; expected 27, 28, 0, or 1")
    else:
        # EIP-2098 compact 64-byte signature
        r = int(raw_hex[0:64], 16)
        vs = int(raw_hex[64:128], 16)
        v = 27 + (vs >> 255)
        s = vs & ((1 << 255) - 1)

    if r <= 0 or r >= SECP256K1_N:
        raise ValueError("Invalid ECDSA r scalar out of secp256k1 bounds")
    if s <= 0 or s > SECP256K1_HALF_N:
        raise ValueError("Invalid or malleable high-S ECDSA s scalar (EIP-2 violation)")
    return {"v": v, "sigSha256": hashlib.sha256(bytes.fromhex(raw_hex)).hexdigest()}


def handle_x402_audit_request(
    *,
    method: str,
    headers: dict[str, str],
    raw_body: bytes,
    base_url: str,
    nonce_ledger: ReplayNonceWAL,
    query_params: dict[str, str] | None = None,
    now_unix: int | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Handle `GET /x402/audit` and `POST /x402/audit` with full x402 v2 challenge + EIP-3009 verification."""
    norm_headers = {k.lower(): v for k, v in headers.items()}
    payment_sig_raw = (
        norm_headers.get("payment-signature")
        or norm_headers.get("x-payment")
        or ""
    ).strip()

    if not payment_sig_raw:
        return build_x402_payment_required_response(base_url=base_url, method=method)

    try:
        payment_obj = _decode_payment_header(payment_sig_raw)
    except (StrictJsonError, ValueError) as exc:
        status, ch_headers, ch_body = build_x402_payment_required_response(base_url=base_url, method=method)
        ch_body["error"] = f"Invalid PAYMENT-SIGNATURE header: {exc}"
        ch_headers["PAYMENT-REQUIRED"] = _encode_b64_header(ch_body)
        return status, ch_headers, ch_body

    x402_ver = payment_obj.get("x402Version", X402_VERSION)
    if isinstance(x402_ver, bool) or x402_ver not in (1, 2):
        return 400, {"Cache-Control": "no-store"}, {"error": f"Unsupported x402Version: {x402_ver!r}"}

    accepted = payment_obj.get("accepted") if isinstance(payment_obj.get("accepted"), dict) else {}
    scheme = str(payment_obj.get("scheme") or accepted.get("scheme") or "exact").lower()
    if scheme != "exact":
        return 400, {"Cache-Control": "no-store"}, {"error": f"Unsupported x402 scheme '{scheme}'; expected 'exact'"}

    network = str(payment_obj.get("network") or accepted.get("network") or "").strip()
    if network.lower() in ("base", "base-mainnet"):
        network_caip2 = BASE_MAINNET_CAIP2
    elif network == BASE_MAINNET_CAIP2:
        network_caip2 = BASE_MAINNET_CAIP2
    else:
        status, ch_headers, ch_body = build_x402_payment_required_response(base_url=base_url, method=method)
        ch_body["error"] = f"Invalid network '{network}'; expected '{BASE_MAINNET_CAIP2}' (Base Mainnet)."
        ch_headers["PAYMENT-REQUIRED"] = _encode_b64_header(ch_body)
        return status, ch_headers, ch_body

    asset = str(payment_obj.get("asset") or accepted.get("asset") or BASE_USDC_CONTRACT).strip()
    if asset.lower() != BASE_USDC_CONTRACT.lower():
        status, ch_headers, ch_body = build_x402_payment_required_response(base_url=base_url, method=method)
        ch_body["error"] = f"Unsupported settlement asset '{asset}'; expected Base USDC {BASE_USDC_CONTRACT}."
        ch_headers["PAYMENT-REQUIRED"] = _encode_b64_header(ch_body)
        return status, ch_headers, ch_body

    inner_payload = payment_obj.get("payload")
    if not isinstance(inner_payload, dict):
        return 400, {"Cache-Control": "no-store"}, {"error": "PAYMENT-SIGNATURE missing 'payload' object"}

    auth = inner_payload.get("authorization")
    sig_hex = inner_payload.get("signature")
    if not isinstance(auth, dict) or not isinstance(sig_hex, str):
        return (
            400,
            {"Cache-Control": "no-store"},
            {"error": "PAYMENT-SIGNATURE payload requires EIP-3009 'authorization' object and 'signature' hex"},
        )

    payer = str(auth.get("from") or "").strip()
    pay_to = str(auth.get("to") or "").strip()
    nonce = str(auth.get("nonce") or "").strip()

    if not _EVM_ADDRESS_RE.fullmatch(payer) or int(payer[2:], 16) == 0:
        return 400, {"Cache-Control": "no-store"}, {"error": "Invalid EIP-3009 'authorization.from' address"}
    if not _EVM_ADDRESS_RE.fullmatch(pay_to) or pay_to.lower() != X402_PAY_TO_ADDRESS.lower():
        status, ch_headers, ch_body = build_x402_payment_required_response(base_url=base_url, method=method)
        ch_body["error"] = f"Recipient mismatch: authorization.to must equal {X402_PAY_TO_ADDRESS}"
        ch_headers["PAYMENT-REQUIRED"] = _encode_b64_header(ch_body)
        return status, ch_headers, ch_body

    if not _BYTES32_HEX_RE.fullmatch(nonce) or int(nonce[2:], 16) == 0:
        return 400, {"Cache-Control": "no-store"}, {"error": "Invalid EIP-3009 'authorization.nonce': expected non-zero 32-byte 0x hex"}

    try:
        amount_units = parse_strict_minor_units(auth.get("value"), field_name="authorization.value")
        valid_after = parse_strict_minor_units(auth.get("validAfter", "0"), field_name="authorization.validAfter")
        valid_before = parse_strict_minor_units(auth.get("validBefore"), field_name="authorization.validBefore")
        sig_meta = _validate_eip3009_signature_hex(sig_hex)
    except ValueError as exc:
        return 400, {"Cache-Control": "no-store"}, {"error": str(exc)}

    if amount_units < X402_AUDIT_PRICE_MINOR_UNITS:
        status, ch_headers, ch_body = build_x402_payment_required_response(base_url=base_url, method=method)
        ch_body["error"] = (
            f"Insufficient payment value: got {amount_units} atomic units, "
            f"minimum required is {X402_AUDIT_PRICE_MINOR_UNITS} ($0.02 USDC)"
        )
        ch_headers["PAYMENT-REQUIRED"] = _encode_b64_header(ch_body)
        return status, ch_headers, ch_body

    if amount_units > MAX_SINGLE_AUDIT_PAYMENT_MINOR_UNITS:
        return (
            400,
            {"Cache-Control": "no-store"},
            {
                "error": (
                    f"Safety cap exceeded: {amount_units} exceeds max single-call cap "
                    f"{MAX_SINGLE_AUDIT_PAYMENT_MINOR_UNITS} atomic units"
                )
            },
        )

    now_ts = int(time.time()) if now_unix is None else int(now_unix)
    if now_ts < valid_after:
        return 400, {"Cache-Control": "no-store"}, {"error": f"Authorization not yet valid (now={now_ts} < validAfter={valid_after})"}
    if now_ts >= valid_before:
        return 400, {"Cache-Control": "no-store"}, {"error": f"Authorization expired (now={now_ts} >= validBefore={valid_before})"}

    # Parse optional audit request body if POST, or query_params if GET
    audit_req_body: dict[str, Any] = {}
    if method.upper() == "POST" and raw_body.strip():
        try:
            parsed_body = strict_json_loads(raw_body)
            if isinstance(parsed_body, dict):
                audit_req_body = parsed_body
        except StrictJsonError as exc:
            return 400, {"Cache-Control": "no-store"}, {"error": str(exc), "code": exc.code}
    elif method.upper() == "GET" and isinstance(query_params, dict):
        q_target = (query_params.get("targetUrl") or "").strip()
        if q_target:
            audit_req_body["targetUrl"] = q_target

    # Atomic Replay-Nonce WAL Check (prevents double-spend replay)
    acquired = nonce_ledger.try_acquire_nonce(
        network=network_caip2,
        asset=BASE_USDC_CONTRACT,
        payer=payer,
        nonce=nonce,
        amount_minor_units=amount_units,
        now_ts=now_ts,
    )
    if not acquired:
        err_receipt = {
            "success": False,
            "error": "PAYER_NONCE_REPLAYED",
            "network": network_caip2,
            "payer": payer,
            "nonce": nonce,
        }
        return (
            409,
            {
                "PAYMENT-RESPONSE": _encode_b64_header(err_receipt),
                "Cache-Control": "no-store",
            },
            {
                "error": "PAYER_NONCE_REPLAYED: EIP-3009 authorization nonce has already been consumed.",
                "code": "PAYER_NONCE_REPLAYED",
                "payer": payer,
                "nonce": nonce,
            },
        )

    attestation_report = run_deep_multihop_attestation(audit_req_body, base_url=base_url)
    authorization_digest = hashlib.sha256(
        jcs_canonicalize(
            {
                "asset": BASE_USDC_CONTRACT,
                "from": payer.lower(),
                "network": network_caip2,
                "nonce": nonce.lower(),
                "sigSha256": sig_meta["sigSha256"],
                "to": X402_PAY_TO_ADDRESS.lower(),
                "validAfter": str(valid_after),
                "validBefore": str(valid_before),
                "value": str(amount_units),
            }
        ).encode("utf-8")
    ).hexdigest()

    payment_receipt = {
        "success": True,
        "x402Version": X402_VERSION,
        "scheme": "exact",
        "network": network_caip2,
        "asset": BASE_USDC_CONTRACT,
        "payer": payer,
        "payTo": X402_PAY_TO_ADDRESS,
        "amountMinorUnits": str(amount_units),
        "nonce": nonce,
        "authorizationDigestSha256": authorization_digest,
        "baseBuilderCode": X402_BASE_BUILDER_CODE,
        "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
    }
    resp_headers = {
        "PAYMENT-RESPONSE": _encode_b64_header(payment_receipt),
        "Cache-Control": "no-store",
    }
    resp_body = {
        "ok": True,
        "x402Version": X402_VERSION,
        "settlement": payment_receipt,
        "attestation": attestation_report,
    }
    return 200, resp_headers, resp_body


# ---------------------------------------------------------------------------
# v1.6.0 Paid 6-Gate Signal Forensics (`POST /x402/signals/verify`)
# ---------------------------------------------------------------------------

_RAW_SECRET_DETECTORS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]|github_pat|apify_api)_[A-Za-z0-9_]{14,}"),
    re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{14,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE\x20KEY-----"),
    re.compile(
        r"\b(?:mnemonic|privateKey|private_key|btcPrivateKeyHex|stxPrivateKeyHex|aws_secret_access_key)\b\s*[:=]\s*[\"']?[A-Za-z0-9+/=_-]{12,}",
        re.IGNORECASE,
    ),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),
)

_FLOAT_INT_FIELD_RE = re.compile(r'"(?:repoStars|humanCompetitors)"\s*:\s*-?\d+\.\d+')
_EMBEDDED_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_HARD_SSRF_RULES = frozenset(
    {
        "CVE-2026-90790_CLOUD_METADATA_SSRF",
        "INTERNAL_HOSTNAME_SSRF",
        "OBFUSCATED_NUMERIC_IP_SSRF",
        "NON_PUBLIC_IP_LITERAL_SSRF",
        "CVE-2026-90819_CRLF_INJECTION",
        "CVE-2026-111763_EMBEDDED_URL_CREDENTIALS",
    }
)
_SHORTENER_OR_TUNNEL_HOSTS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "pastebin.com",
    "hastebin.com",
    "ghostbin.com",
    "transfer.sh",
    "file.io",
    "catbox.moe",
    "0x0.st",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "loca.lt",
    "serveo.net",
)
_TRUSTED_ESCROW_BOTS = frozenset({"algora-pbc[bot]", "polar-sh[bot]", "opire-bot[bot]"})
_MICRO_ESCROW_TRAP_MARKERS = (
    "unaudited",
    "ai-run promotion",
    "ai run promotion",
    "sic-escrow",
    "siccfo/",
    "self-hosted micro-escrow",
    "unverified micro-escrow",
)
_GOOGLE_CLA_RE = re.compile(
    r"(?:(?:github\.com/|^|\b)(?:quantumlib|google|tensorflow)/|"
    r"google\s+cla[^\n]{0,80}no\s+ai|"
    r"no\s+ai[- ]generated\s+(?:code|pr|contributions?))",
    re.IGNORECASE,
)
_ASSIGN_FIRST_RE = re.compile(
    r"(?:(?:github\.com/|^|\b)paraspell/|"
    r"\bassign[- ]first\b|"
    r"must\s+be\s+assigned\s+before\s+(?:opening|submitting)|"
    r"do\s+not\s+(?:open|submit)\s+(?:a\s+)?pr\s+without\s+assignment)",
    re.IGNORECASE,
)
_PRIOR_APPROVAL_RE = re.compile(
    r"(?:(?:github\.com/|^|\b)mintplex-labs/|"
    r"\bprior\s+approval\s+required\b|"
    r"maintainer\s+approval\s+before\s+pr)",
    re.IGNORECASE,
)
_BINARY_OR_PIPE_SHELL_RE = re.compile(
    r"(?:\b[a-z0-9_./:-]+\.(?:exe|dmg|scr|msi|bat|cmd|vbs|ps1|apk)(?:$|[?#\s\"'<>.,;)])|"
    r"\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|"
    r"\bpowershell(?:\.exe)?\s+-(?:enc|encodedcommand|w\s+hidden)\b)",
    re.IGNORECASE,
)
_UPFRONT_FEE_SCAM_RE = re.compile(
    r"\b(?:upfront\s+(?:stake|fee|deposit|payment)|"
    r"registration\s+fee|"
    r"entry\s+fee|"
    r"staking\s+deposit|"
    r"send\s+\d+(?:\.\d+)?\s*(?:usdc|usdt|eth|sol|btc)\s+(?:first|to\s+verify|to\s+participate)|"
    r"pay\s+(?:a\s+)?verification\s+fee)\b",
    re.IGNORECASE,
)
_REV_SHARE_ONLY_RE = re.compile(
    r"\b(?:rev[\s-]?share\s+only|"
    r"revenue[\s-]?share\s+only|"
    r"equity[\s-]?only|"
    r"profit[\s-]?share\s+only|"
    r"commission[\s-]?only|"
    r"unpaid\s+(?:trial|take[\s-]?home))\b",
    re.IGNORECASE,
)
_RLHF_FARM_RE = re.compile(
    r"\b(?:rlhf\s+(?:farm|annotat\w*|rat(?:er|ing)s?|tasks?)|"
    r"outlier\.ai|"
    r"remotasks|"
    r"data\s+annotation\s+farm|"
    r"hourly\s+ai\s+(?:rater|tutor)\s+farm)\b",
    re.IGNORECASE,
)

_FORENSIC_FLAG_PENALTIES: dict[str, int] = {
    "EPHEMERAL_OR_SHORTENER_TARGET_HOST": 45,
    "PUNYCODE_HOMOGRAPH_TARGET_HOST": 55,
    "RAW_IP_LITERAL_TARGET_HOST": 45,
    "UNVERIFIED_LOW_STAR_USER_REPO": 55,
    "UNAUDITED_MICRO_ESCROW_MARKER": 35,
    "UNRECOGNIZED_ESCROW_BOT": 20,
    "SWARMED_COMPETITION": 25,
    "GOOGLE_CLA_NO_AI_RESTRICTION": 60,
    "ASSIGN_FIRST_REQUIRED": 25,
    "PRIOR_APPROVAL_REQUIRED": 25,
    "BINARY_DOWNLOAD_OR_PIPE_SHELL_TRAP": 80,
    "UPFRONT_STAKE_OR_FEE_TRAP": 75,
    "REV_SHARE_ONLY_TRAP": 60,
    "RLHF_FARM_OR_LOW_SIGNAL": 60,
}

_HARD_TRAP_FORENSIC_FLAGS = frozenset(
    {
        "PUNYCODE_HOMOGRAPH_TARGET_HOST",
        "UNVERIFIED_LOW_STAR_USER_REPO",
        "UNAUDITED_MICRO_ESCROW_MARKER",
        "GOOGLE_CLA_NO_AI_RESTRICTION",
        "BINARY_DOWNLOAD_OR_PIPE_SHELL_TRAP",
        "UPFRONT_STAKE_OR_FEE_TRAP",
        "REV_SHARE_ONLY_TRAP",
        "RLHF_FARM_OR_LOW_SIGNAL",
    }
)


def contains_raw_secret_material(raw_text: str) -> bool:
    if not isinstance(raw_text, str) or not raw_text:
        return False
    return any(rx.search(raw_text) is not None for rx in _RAW_SECRET_DETECTORS)


def validate_signal_verify_payload(
    raw_body: bytes,
) -> tuple[int, dict[str, Any] | None, dict[str, Any] | None]:
    """Validate `POST /x402/signals/verify` payload (`<= 16384` bytes, `S4-REJECT-005`, DLP, SSRF)."""
    if len(raw_body) > MAX_SIGNAL_VERIFY_BODY_BYTES:
        return (
            413,
            None,
            {
                "ok": False,
                "code": "PAYLOAD_TOO_LARGE",
                "error": f"Signal verification payload exceeds {MAX_SIGNAL_VERIFY_BODY_BYTES}-byte limit.",
            },
        )

    try:
        raw_text = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        return 400, None, {"ok": False, "code": "INVALID_UTF8", "error": f"Invalid UTF-8 payload: {exc}"}

    if not raw_text.strip():
        return (
            400,
            None,
            {
                "ok": False,
                "code": "MISSING_SIGNAL_IDENTIFIER",
                "error": "Provide JSON payload with at least one non-empty 'targetUrl' or 'signalTitle'.",
            },
        )

    if _FLOAT_INT_FIELD_RE.search(raw_text):
        return (
            400,
            None,
            {
                "ok": False,
                "code": "INVALID_INTEGER_FIELD",
                "error": "SPEC_CLASS_09: 'repoStars' and 'humanCompetitors' must be non-negative integers, not floats.",
            },
        )

    try:
        req_obj = strict_json_loads(raw_text)
    except StrictJsonError as exc:
        return 400, None, {"ok": False, "code": exc.code, "error": str(exc)}

    if not isinstance(req_obj, dict):
        return (
            400,
            None,
            {"ok": False, "code": "INVALID_OBJECT", "error": "Signal verification payload must be a JSON object."},
        )

    if contains_raw_secret_material(raw_text):
        return (
            400,
            None,
            {
                "ok": False,
                "code": "DLP_SECRET_REJECTED",
                "error": "DLP guard rejected raw token, API key, or private key material in signal payload; never send credentials.",
            },
        )

    raw_title = req_obj.get("signalTitle", "")
    if raw_title is None:
        raw_title = ""
    if not isinstance(raw_title, str) or len(raw_title.strip()) > 512:
        return 400, None, {"ok": False, "code": "INVALID_SIGNAL_TITLE", "error": "'signalTitle' must be a string <= 512 chars."}
    signal_title = re.sub(r"[\x00-\x1f\x7f]+", " ", raw_title).strip()

    raw_url = req_obj.get("targetUrl", "")
    if raw_url is None:
        raw_url = ""
    if not isinstance(raw_url, str) or len(raw_url.strip()) > 1024:
        return 400, None, {"ok": False, "code": "INVALID_TARGET_URL", "error": "'targetUrl' must be a string <= 1024 chars."}
    target_url_raw = raw_url.strip()
    validated_host: str | None = None
    if target_url_raw:
        try:
            _, validated_host, _, _ = validate_ssrf_public_https_url(target_url_raw)
        except SSRFGuardError as exc:
            return (
                400,
                None,
                {
                    "ok": False,
                    "ssrfBlocked": True,
                    "code": "SSRF_BLOCKED_TARGET_URL",
                    "blockedUrl": target_url_raw,
                    "error": str(exc),
                },
            )

    # Also enforce strict public-HTTPS SSRF guard on any additional *Url / *Uri fields if supplied
    for extra_k, extra_v in req_obj.items():
        if extra_k == "targetUrl":
            continue
        if extra_k.lower().endswith(("url", "uri")) and extra_v is not None and str(extra_v).strip():
            if not isinstance(extra_v, str):
                return 400, None, {"ok": False, "code": "INVALID_TARGET_URL", "error": f"'{extra_k}' must be an HTTPS URL string."}
            try:
                validate_ssrf_public_https_url(extra_v.strip())
            except SSRFGuardError as exc:
                return (
                    400,
                    None,
                    {
                        "ok": False,
                        "ssrfBlocked": True,
                        "code": "SSRF_BLOCKED_TARGET_URL",
                        "blockedUrl": extra_v.strip(),
                        "error": str(exc),
                    },
                )

    raw_owner = req_obj.get("ownerType", "")
    if raw_owner is None:
        raw_owner = ""
    if not isinstance(raw_owner, str) or len(raw_owner.strip()) > 32:
        return 400, None, {"ok": False, "code": "INVALID_OWNER_TYPE", "error": "'ownerType' must be 'User', 'Organization', or ''."}
    owner_low = raw_owner.strip().lower()
    if owner_low == "":
        owner_type = ""
    elif owner_low == "user":
        owner_type = "User"
    elif owner_low in ("organization", "org"):
        owner_type = "Organization"
    elif owner_low == "bot":
        owner_type = "Bot"
    else:
        return 400, None, {"ok": False, "code": "INVALID_OWNER_TYPE", "error": "'ownerType' must be 'User' or 'Organization'."}

    raw_stars = req_obj.get("repoStars", 0)
    if raw_stars is None:
        raw_stars = 0
    if isinstance(raw_stars, bool) or not isinstance(raw_stars, int) or raw_stars < 0 or raw_stars > 100_000_000:
        return (
            400,
            None,
            {"ok": False, "code": "INVALID_REPO_STARS", "error": "'repoStars' must be an integer between 0 and 100000000."},
        )

    raw_bot = req_obj.get("escrowBot", "")
    if raw_bot is None:
        raw_bot = ""
    if not isinstance(raw_bot, str) or len(raw_bot.strip()) > 128:
        return 400, None, {"ok": False, "code": "INVALID_ESCROW_BOT", "error": "'escrowBot' must be a string <= 128 chars."}
    escrow_bot = re.sub(r"[\x00-\x1f\x7f]+", " ", raw_bot).strip()

    raw_comp = req_obj.get("humanCompetitors", 0)
    if raw_comp is None:
        raw_comp = 0
    if isinstance(raw_comp, bool) or not isinstance(raw_comp, int) or raw_comp < 0 or raw_comp > 100_000:
        return (
            400,
            None,
            {
                "ok": False,
                "code": "INVALID_HUMAN_COMPETITORS",
                "error": "'humanCompetitors' must be an integer between 0 and 100000.",
            },
        )

    raw_snippet = req_obj.get("bodySnippet", "")
    if raw_snippet is None:
        raw_snippet = ""
    if not isinstance(raw_snippet, str) or len(raw_snippet) > 12_000:
        return 400, None, {"ok": False, "code": "INVALID_BODY_SNIPPET", "error": "'bodySnippet' must be a string <= 12000 chars."}
    body_snippet = raw_snippet.replace("\x00", " ").strip()

    # Enforce SSRF guard against internal/private/metadata/loopback URLs embedded inside text fields
    for cand_url in _EMBEDDED_URL_RE.findall(f"{signal_title}\n{body_snippet}")[:12]:
        cleaned_u = cand_url.rstrip(".,;)")
        hygiene = audit_url_ssrf_hygiene(cleaned_u)
        for finding in hygiene.get("findings", []):
            if finding.get("rule") in _HARD_SSRF_RULES:
                return (
                    400,
                    None,
                    {
                        "ok": False,
                        "ssrfBlocked": True,
                        "code": "SSRF_BLOCKED_TARGET_URL",
                        "blockedUrl": cleaned_u,
                        "error": finding.get("detail", "Embedded URL blocked by SSRF guard."),
                    },
                )

    if not signal_title and not target_url_raw:
        return (
            400,
            None,
            {
                "ok": False,
                "code": "MISSING_SIGNAL_IDENTIFIER",
                "error": "Provide at least one non-empty 'targetUrl' or 'signalTitle'.",
            },
        )

    normalized = {
        "signalTitle": signal_title,
        "targetUrl": target_url_raw,
        "targetHost": validated_host,
        "ownerType": owner_type,
        "repoStars": raw_stars,
        "escrowBot": escrow_bot,
        "humanCompetitors": raw_comp,
        "bodySnippet": body_snippet,
    }
    return 200, normalized, None


def run_6gate_signal_forensics(normalized_signal: dict[str, Any]) -> dict[str, Any]:
    """Execute deterministic 0ms 6-Gate Signal Forensics (`0` floats, pure integer scoring)."""
    signal_title = str(normalized_signal.get("signalTitle") or "")
    target_url = str(normalized_signal.get("targetUrl") or "")
    target_host = normalized_signal.get("targetHost")
    if target_url and not target_host:
        _, target_host, _, _ = validate_ssrf_public_https_url(target_url)
    owner_type = str(normalized_signal.get("ownerType") or "")
    repo_stars = int(normalized_signal.get("repoStars") or 0)
    escrow_bot = str(normalized_signal.get("escrowBot") or "")
    human_competitors = int(normalized_signal.get("humanCompetitors") or 0)
    body_snippet = str(normalized_signal.get("bodySnippet") or "")

    # Gate 1: URL & SSRF / Host Hygiene
    g1_flags: list[str] = []
    if target_url and isinstance(target_host, str):
        host_low = target_host.lower().rstrip(".")
        if any(host_low == d or host_low.endswith("." + d) for d in _SHORTENER_OR_TUNNEL_HOSTS):
            g1_flags.append("EPHEMERAL_OR_SHORTENER_TARGET_HOST")
        if "xn--" in host_low:
            g1_flags.append("PUNYCODE_HOMOGRAPH_TARGET_HOST")
        try:
            ipaddress.ip_address(host_low)
            g1_flags.append("RAW_IP_LITERAL_TARGET_HOST")
        except ValueError:
            pass
        gate1 = {
            "passed": len(g1_flags) == 0,
            "status": "PASS" if len(g1_flags) == 0 else "WARN",
            "flags": g1_flags,
            "targetHost": host_low,
            "scheme": "https",
        }
    else:
        gate1 = {
            "passed": True,
            "status": "PASS_TITLE_ONLY",
            "flags": g1_flags,
            "targetHost": None,
            "scheme": None,
        }

    # Gate 2: Escrow & Organization Authenticity
    escrow_low = escrow_bot.strip().lower()
    verified_escrow = escrow_low in _TRUSTED_ESCROW_BOTS
    combined_text = f"{signal_title}\n{target_url}\n{escrow_bot}\n{body_snippet}"
    combined_low = combined_text.lower()
    has_micro_escrow_marker = any(marker in combined_low for marker in _MICRO_ESCROW_TRAP_MARKERS)

    g2_flags: list[str] = []
    if (owner_type == "User" and repo_stars < 25 and not verified_escrow) or has_micro_escrow_marker:
        g2_flags.append("UNVERIFIED_LOW_STAR_USER_REPO")
    if has_micro_escrow_marker:
        g2_flags.append("UNAUDITED_MICRO_ESCROW_MARKER")
    if escrow_low and not verified_escrow:
        g2_flags.append("UNRECOGNIZED_ESCROW_BOT")
    gate2 = {
        "passed": len(g2_flags) == 0,
        "status": "PASS" if len(g2_flags) == 0 else "FAIL",
        "flags": g2_flags,
        "verifiedEscrowBot": verified_escrow,
    }

    # Gate 3: Competition Density
    g3_flags: list[str] = []
    if human_competitors > 3:
        g3_flags.append("SWARMED_COMPETITION")
    gate3 = {
        "passed": len(g3_flags) == 0,
        "status": "PASS" if len(g3_flags) == 0 else "WARN",
        "flags": g3_flags,
        "humanCompetitors": human_competitors,
    }

    # Gate 4: CLA & Governance Restrictions
    g4_flags: list[str] = []
    if _GOOGLE_CLA_RE.search(combined_text):
        g4_flags.append("GOOGLE_CLA_NO_AI_RESTRICTION")
    if _ASSIGN_FIRST_RE.search(combined_text):
        g4_flags.append("ASSIGN_FIRST_REQUIRED")
    if _PRIOR_APPROVAL_RE.search(combined_text):
        g4_flags.append("PRIOR_APPROVAL_REQUIRED")
    gate4 = {
        "passed": len(g4_flags) == 0,
        "status": "PASS" if len(g4_flags) == 0 else ("FAIL" if "GOOGLE_CLA_NO_AI_RESTRICTION" in g4_flags else "WARN"),
        "flags": g4_flags,
    }

    # Gate 5: Scam, Malware, Dropper & RLHF Farm Detection
    g5_flags: list[str] = []
    if _BINARY_OR_PIPE_SHELL_RE.search(combined_text):
        g5_flags.append("BINARY_DOWNLOAD_OR_PIPE_SHELL_TRAP")
    if _UPFRONT_FEE_SCAM_RE.search(combined_text):
        g5_flags.append("UPFRONT_STAKE_OR_FEE_TRAP")
    if _REV_SHARE_ONLY_RE.search(combined_text):
        g5_flags.append("REV_SHARE_ONLY_TRAP")
    if _RLHF_FARM_RE.search(combined_text):
        g5_flags.append("RLHF_FARM_OR_LOW_SIGNAL")
    gate5 = {
        "passed": len(g5_flags) == 0,
        "status": "PASS" if len(g5_flags) == 0 else "FAIL",
        "flags": g5_flags,
    }

    # Gate 6: Composite Forensic Score (0..100 integer) & Verdict
    all_flags: list[str] = []
    for flag_list in (g1_flags, g2_flags, g3_flags, g4_flags, g5_flags):
        for fl in flag_list:
            if fl not in all_flags:
                all_flags.append(fl)

    penalty = sum(_FORENSIC_FLAG_PENALTIES.get(fl, 20) for fl in all_flags)
    forensic_score = max(0, min(100, 100 - penalty))
    has_hard_trap = any(fl in _HARD_TRAP_FORENSIC_FLAGS for fl in all_flags)

    if forensic_score < 50 or has_hard_trap:
        verdict = "HIGH_RISK_TRAP_OR_NOISE"
    elif forensic_score < 80 or len(all_flags) > 0:
        verdict = "CAUTION_WATCH"
    else:
        verdict = "VERIFIED_HIGH_SIGNAL"

    gate6 = {
        "passed": verdict == "VERIFIED_HIGH_SIGNAL",
        "status": "PASS" if verdict == "VERIFIED_HIGH_SIGNAL" else ("WARN" if verdict == "CAUTION_WATCH" else "FAIL"),
        "forensicScore": forensic_score,
        "verdict": verdict,
        "totalFlags": len(all_flags),
        "allFlags": all_flags,
    }

    return {
        "gates": {
            "gate1_url_and_ssrf": gate1,
            "gate2_escrow_and_org_authenticity": gate2,
            "gate3_competition_density": gate3,
            "gate4_cla_and_governance": gate4,
            "gate5_scam_and_malware": gate5,
            "gate6_composite_verdict": gate6,
        },
        "forensicScore": forensic_score,
        "verdict": verdict,
        "flags": all_flags,
    }


def sign_signal_forensic_attestation(
    *,
    normalized_signal: dict[str, Any],
    forensics: dict[str, Any],
    base_url: str,
    payment_nonce: str,
    now_ts: int,
    signing_seed32: bytes,
    signing_kid: str,
) -> dict[str, Any]:
    """Sign a canonical RFC 8785 JCS 6-gate signal forensic receipt with Ed25519."""
    origin = base_url.rstrip("/")
    evaluated_at = datetime.fromtimestamp(int(now_ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body_sha256 = hashlib.sha256(str(normalized_signal.get("bodySnippet") or "").encode("utf-8")).hexdigest()

    core_attestation: dict[str, Any] = {
        "schemaVersion": "x402-signal-forensics/v1.0",
        "node": NODE_NAME,
        "nodeVersion": NODE_VERSION,
        "issuerOrigin": origin,
        "evaluatedAt": evaluated_at,
        "signal": {
            "signalTitle": normalized_signal["signalTitle"],
            "targetUrl": normalized_signal["targetUrl"],
            "ownerType": normalized_signal["ownerType"],
            "repoStars": normalized_signal["repoStars"],
            "escrowBot": normalized_signal["escrowBot"],
            "humanCompetitors": normalized_signal["humanCompetitors"],
            "bodySnippetSha256": body_sha256,
        },
        "gates": forensics["gates"],
        "forensicScore": forensics["forensicScore"],
        "verdict": forensics["verdict"],
        "flags": forensics["flags"],
        "paymentNonce": payment_nonce,
        "alg": "EdDSA",
        "kid": signing_kid,
    }
    report_jcs_sha256 = hashlib.sha256(jcs_canonicalize(core_attestation).encode("utf-8")).hexdigest()
    unsigned_attestation: dict[str, Any] = {
        **core_attestation,
        "reportJcsSha256": report_jcs_sha256,
    }
    canonical_bytes = jcs_canonicalize(unsigned_attestation).encode("utf-8")
    sig_b64url = b64url_encode(ed25519_sign(signing_seed32, canonical_bytes))
    return {
        **unsigned_attestation,
        "signature": sig_b64url,
    }


def verify_signal_forensic_attestation(attestation: dict[str, Any], jwks: dict[str, Any]) -> dict[str, Any]:
    """Verify an Ed25519 RFC 8785 JCS signal forensic receipt against an out-of-band JWKS."""
    if not isinstance(attestation, dict):
        return {"verified": False, "reason": "ATTESTATION_NOT_OBJECT"}
    if attestation.get("alg") != "EdDSA":
        return {"verified": False, "reason": f"UNSUPPORTED_ALG:{attestation.get('alg')}"}
    kid = attestation.get("kid")
    sig_b64 = attestation.get("signature")
    if not isinstance(kid, str) or not kid or not isinstance(sig_b64, str) or not sig_b64:
        return {"verified": False, "reason": "MISSING_KID_OR_SIGNATURE"}

    keys_by_kid = {
        k["kid"]: k
        for k in jwks.get("keys", [])
        if isinstance(k, dict) and isinstance(k.get("kid"), str)
    }
    if kid not in keys_by_kid:
        return {"verified": False, "reason": f"UNKNOWN_KID:{kid}"}
    jwk = keys_by_kid[kid]
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
        return {"verified": False, "reason": "INVALID_JWK_CURVE"}

    core_only = {k: v for k, v in attestation.items() if k not in ("signature", "reportJcsSha256")}
    expected_sha256 = hashlib.sha256(jcs_canonicalize(core_only).encode("utf-8")).hexdigest()
    if attestation.get("reportJcsSha256") != expected_sha256:
        return {"verified": False, "reason": "REPORT_JCS_SHA256_MISMATCH"}

    unsigned = {k: v for k, v in attestation.items() if k != "signature"}
    try:
        pub32 = b64url_decode(jwk["x"])
        sig64 = b64url_decode(sig_b64)
    except Exception as exc:
        return {"verified": False, "reason": f"DECODE_ERROR:{exc}"}

    if not ed25519_verify(pub32, jcs_canonicalize(unsigned).encode("utf-8"), sig64):
        return {"verified": False, "reason": "SIGNATURE_MISMATCH"}
    return {
        "verified": True,
        "kid": kid,
        "alg": "EdDSA",
        "reportJcsSha256": expected_sha256,
        "forensicScore": attestation.get("forensicScore"),
        "verdict": attestation.get("verdict"),
    }


def _verify_eip3009_payment_and_settle(
    *,
    payment_sig_raw: str,
    base_url: str,
    nonce_ledger: ReplayNonceWAL,
    now_ts: int,
    challenge_builder: Callable[[str | None], tuple[int, dict[str, str], dict[str, Any]]],
) -> tuple[int, dict[str, str], dict[str, Any]]:
    try:
        payment_obj = _decode_payment_header(payment_sig_raw)
    except (StrictJsonError, ValueError) as exc:
        return challenge_builder(f"Invalid PAYMENT-SIGNATURE header: {exc}")

    x402_ver = payment_obj.get("x402Version", X402_VERSION)
    if isinstance(x402_ver, bool) or x402_ver not in (1, 2):
        return 400, {"Cache-Control": "no-store"}, {"error": f"Unsupported x402Version: {x402_ver!r}"}

    accepted = payment_obj.get("accepted") if isinstance(payment_obj.get("accepted"), dict) else {}
    scheme = str(payment_obj.get("scheme") or accepted.get("scheme") or "exact").lower()
    if scheme != "exact":
        return 400, {"Cache-Control": "no-store"}, {"error": f"Unsupported x402 scheme '{scheme}'; expected 'exact'"}

    network = str(payment_obj.get("network") or accepted.get("network") or "").strip()
    if network.lower() in ("base", "base-mainnet") or network == BASE_MAINNET_CAIP2:
        network_caip2 = BASE_MAINNET_CAIP2
    else:
        return challenge_builder(f"Invalid network '{network}'; expected '{BASE_MAINNET_CAIP2}' (Base Mainnet).")

    asset = str(payment_obj.get("asset") or accepted.get("asset") or BASE_USDC_CONTRACT).strip()
    if asset.lower() != BASE_USDC_CONTRACT.lower():
        return challenge_builder(f"Unsupported settlement asset '{asset}'; expected Base USDC {BASE_USDC_CONTRACT}.")

    inner_payload = payment_obj.get("payload")
    if not isinstance(inner_payload, dict):
        return 400, {"Cache-Control": "no-store"}, {"error": "PAYMENT-SIGNATURE missing 'payload' object"}

    auth = inner_payload.get("authorization")
    sig_hex = inner_payload.get("signature")
    if not isinstance(auth, dict) or not isinstance(sig_hex, str):
        return (
            400,
            {"Cache-Control": "no-store"},
            {"error": "PAYMENT-SIGNATURE payload requires EIP-3009 'authorization' object and 'signature' hex"},
        )

    payer = str(auth.get("from") or "").strip()
    pay_to = str(auth.get("to") or "").strip()
    nonce = str(auth.get("nonce") or "").strip()

    if not _EVM_ADDRESS_RE.fullmatch(payer) or int(payer[2:], 16) == 0:
        return 400, {"Cache-Control": "no-store"}, {"error": "Invalid EIP-3009 'authorization.from' address"}
    if not _EVM_ADDRESS_RE.fullmatch(pay_to) or pay_to.lower() != X402_PAY_TO_ADDRESS.lower():
        return challenge_builder(f"Recipient mismatch: authorization.to must equal {X402_PAY_TO_ADDRESS}")

    if not _BYTES32_HEX_RE.fullmatch(nonce) or int(nonce[2:], 16) == 0:
        return 400, {"Cache-Control": "no-store"}, {"error": "Invalid EIP-3009 'authorization.nonce': expected non-zero 32-byte 0x hex"}

    try:
        amount_units = parse_strict_minor_units(auth.get("value"), field_name="authorization.value")
        valid_after = parse_strict_minor_units(auth.get("validAfter", "0"), field_name="authorization.validAfter")
        valid_before = parse_strict_minor_units(auth.get("validBefore"), field_name="authorization.validBefore")
        sig_meta = _validate_eip3009_signature_hex(sig_hex)
    except ValueError as exc:
        return 400, {"Cache-Control": "no-store"}, {"error": str(exc)}

    if amount_units < X402_AUDIT_PRICE_MINOR_UNITS:
        return challenge_builder(
            f"Insufficient payment value: got {amount_units} atomic units, "
            f"minimum required is {X402_AUDIT_PRICE_MINOR_UNITS} ($0.02 USDC)"
        )

    if amount_units > MAX_SINGLE_AUDIT_PAYMENT_MINOR_UNITS:
        return (
            400,
            {"Cache-Control": "no-store"},
            {
                "error": (
                    f"Safety cap exceeded: {amount_units} exceeds max single-call cap "
                    f"{MAX_SINGLE_AUDIT_PAYMENT_MINOR_UNITS} atomic units"
                )
            },
        )

    if now_ts < valid_after:
        return 400, {"Cache-Control": "no-store"}, {"error": f"Authorization not yet valid (now={now_ts} < validAfter={valid_after})"}
    if now_ts >= valid_before:
        return 400, {"Cache-Control": "no-store"}, {"error": f"Authorization expired (now={now_ts} >= validBefore={valid_before})"}

    acquired = nonce_ledger.try_acquire_nonce(
        network=network_caip2,
        asset=BASE_USDC_CONTRACT,
        payer=payer,
        nonce=nonce,
        amount_minor_units=amount_units,
        now_ts=now_ts,
    )
    if not acquired:
        err_receipt = {
            "success": False,
            "error": "PAYER_NONCE_REPLAYED",
            "network": network_caip2,
            "payer": payer,
            "nonce": nonce,
        }
        return (
            409,
            {
                "PAYMENT-RESPONSE": _encode_b64_header(err_receipt),
                "Cache-Control": "no-store",
            },
            {
                "error": "PAYER_NONCE_REPLAYED: EIP-3009 authorization nonce has already been consumed.",
                "code": "PAYER_NONCE_REPLAYED",
                "payer": payer,
                "nonce": nonce,
            },
        )

    authorization_digest = hashlib.sha256(
        jcs_canonicalize(
            {
                "asset": BASE_USDC_CONTRACT,
                "from": payer.lower(),
                "network": network_caip2,
                "nonce": nonce.lower(),
                "sigSha256": sig_meta["sigSha256"],
                "to": X402_PAY_TO_ADDRESS.lower(),
                "validAfter": str(valid_after),
                "validBefore": str(valid_before),
                "value": str(amount_units),
            }
        ).encode("utf-8")
    ).hexdigest()

    payment_receipt = {
        "success": True,
        "x402Version": X402_VERSION,
        "scheme": "exact",
        "network": network_caip2,
        "asset": BASE_USDC_CONTRACT,
        "payer": payer,
        "payTo": X402_PAY_TO_ADDRESS,
        "amountMinorUnits": str(amount_units),
        "nonce": nonce,
        "authorizationDigestSha256": authorization_digest,
        "baseBuilderCode": X402_BASE_BUILDER_CODE,
        "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
    }
    return 200, {}, payment_receipt


def handle_x402_signals_verify_request(
    *,
    method: str,
    headers: dict[str, str],
    raw_body: bytes,
    base_url: str,
    nonce_ledger: ReplayNonceWAL,
    signing_seed32: bytes,
    signing_kid: str,
    now_unix: int | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Handle `POST /x402/signals/verify` (and `GET` challenge discovery) with 6-gate Ed25519 JCS attestation."""
    if len(raw_body) > MAX_SIGNAL_VERIFY_BODY_BYTES:
        return (
            413,
            {"Cache-Control": "no-store"},
            {
                "ok": False,
                "code": "PAYLOAD_TOO_LARGE",
                "error": f"Signal verification payload exceeds {MAX_SIGNAL_VERIFY_BODY_BYTES}-byte limit.",
            },
        )

    norm_headers = {k.lower(): v for k, v in headers.items()}
    payment_sig_raw = (
        norm_headers.get("payment-signature")
        or norm_headers.get("x-payment")
        or ""
    ).strip()

    if method.upper() == "GET":
        return build_x402_signals_verify_payment_required_response(base_url=base_url)

    # Validate non-empty request JSON strictly (S4-REJECT-005, DLP, SSRF) on both unpaid and paid calls
    normalized_signal: dict[str, Any] | None = None
    if raw_body.strip():
        v_status, normalized_signal, v_err = validate_signal_verify_payload(raw_body)
        if v_status != 200 or normalized_signal is None:
            return v_status, {"Cache-Control": "no-store"}, v_err or {"ok": False, "error": "Invalid signal payload."}

    if not payment_sig_raw:
        return build_x402_signals_verify_payment_required_response(base_url=base_url)

    if normalized_signal is None:
        return (
            400,
            {"Cache-Control": "no-store"},
            {
                "ok": False,
                "code": "MISSING_SIGNAL_IDENTIFIER",
                "error": "Provide JSON payload with at least one non-empty 'targetUrl' or 'signalTitle'.",
            },
        )

    now_ts = int(time.time()) if now_unix is None else int(now_unix)
    p_status, p_headers, p_obj = _verify_eip3009_payment_and_settle(
        payment_sig_raw=payment_sig_raw,
        base_url=base_url,
        nonce_ledger=nonce_ledger,
        now_ts=now_ts,
        challenge_builder=lambda err: build_x402_signals_verify_payment_required_response(
            base_url=base_url,
            custom_error=err,
        ),
    )
    if p_status != 200:
        return p_status, p_headers, p_obj

    forensics = run_6gate_signal_forensics(normalized_signal)
    attestation = sign_signal_forensic_attestation(
        normalized_signal=normalized_signal,
        forensics=forensics,
        base_url=base_url,
        payment_nonce=p_obj["nonce"],
        now_ts=now_ts,
        signing_seed32=signing_seed32,
        signing_kid=signing_kid,
    )
    resp_headers = {
        "PAYMENT-RESPONSE": _encode_b64_header(p_obj),
        "Cache-Control": "no-store",
    }
    resp_body = {
        "ok": True,
        "x402Version": X402_VERSION,
        "settlement": p_obj,
        "attestation": attestation,
    }
    return 200, resp_headers, resp_body
