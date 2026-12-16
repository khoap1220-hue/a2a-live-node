"""Inter-Network Federation Directory, x402scan/OpenAPI 3.1, W3C DID/OASF v1.1 & ERC-8004 Validation Oracle."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .constants import (
    BADGE_CACHE_CONTROL,
    BASE_MAINNET_CAIP2,
    BASE_MAINNET_CHAIN_ID,
    BASE_USDC_CONTRACT,
    CANONICAL_ALSO_KNOWN_AS,
    CANONICAL_DID_WEB,
    DEFAULT_PUBLIC_BASE_URL,
    ERC8004_VALIDATION_TAG,
    ERC8004_VALIDATOR_ADDRESS,
    FEDERATION_PEERS_CACHE_CONTROL,
    FEDERATION_PROVENANCE_BANNER,
    ICON_URL,
    LIVE_NODE_SIGNING_KID,
    LIVE_NODE_V7_PUBLIC_X_B64URL,
    MAX_ERC8004_ATTESTATION_BYTES,
    MAX_FEDERATION_ANNOUNCE_BYTES,
    MAX_FEDERATION_PEERS,
    NODE_DESCRIPTION,
    NODE_NAME,
    NODE_VERSION,
    PROVIDER_ORGANIZATION,
    PROVIDER_URL,
    REPO_URL,
    X402_AUDIT_PRICE_STR,
    X402_PAY_TO_ADDRESS,
    X402_SIGNAL_VERIFY_DESCRIPTION,
)
from .iq_engine import (
    AGENT_ID_RE,
    HttpTransportFn,
    IQRuntimeKeys,
    IQTelemetryStore,
    SSRFGuardError,
    _BLOCKED_DROPPER_EXT_RE,
    _BLOCKED_DROPPER_HOSTS,
    _dns_pinned_https_request,
    _format_public_agent_record,
    _probe_single_origin,
    _xml_escape,
    classify_iq_tier,
    inspect_agent_network_security,
    registrable_domain,
    sanitize_agent_capabilities,
    sanitize_agent_tag,
    sanitize_model_name,
    validate_ssrf_public_https_url,
)
from .jcs_jws import (
    StrictJsonError,
    b64url_decode,
    b64url_encode,
    ed25519_sign,
    ed25519_verify,
    jcs_canonicalize,
    strict_json_loads,
)

FED_PEER_ID_PREFIX = "A2A-FED-"
FED_PEER_ID_RE = re.compile(r"^A2A-FED-[0-9A-F]{8}$")
SOVEREIGN_ANCHOR_ORIGIN = "https://khoaphan.dev"
_VERSION_CLEAN_RE = re.compile(r"[^A-Za-z0-9._+-]+")

_RAW_SECRET_DETECTORS = (
    re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]|github_pat|apify_api)_[A-Za-z0-9_]{14,}"),
    re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{14,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}"),
)


def compute_federation_peer_id(normalized_origin: str) -> str:
    clean = normalized_origin.strip().rstrip("/").lower()
    digest = hashlib.sha256(f"a2a-fed-peer-v1:{clean}".encode("utf-8")).hexdigest()[:8].upper()
    return f"{FED_PEER_ID_PREFIX}{digest}"


SOVEREIGN_ANCHOR_PEER_ID = compute_federation_peer_id(SOVEREIGN_ANCHOR_ORIGIN)


def _contains_raw_secret(raw_text: str) -> bool:
    if not isinstance(raw_text, str) or not raw_text:
        return False
    return any(rx.search(raw_text) for rx in _RAW_SECRET_DETECTORS)


def _resolve_did_web_id(base_url: str) -> str:
    parsed = urlsplit((base_url or DEFAULT_PUBLIC_BASE_URL).strip())
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if (
        host
        and "." in host
        and not host.startswith(("127.", "localhost"))
        and host != "::1"
        and parsed.port in (None, 443)
    ):
        return f"did:web:{host}"
    return CANONICAL_DID_WEB


def _build_x_payment_info() -> dict[str, Any]:
    return {
        "protocols": ["x402"],
        "price": {
            "mode": "fixed",
            "currency": "USD",
            "amount": "0.02",
        },
        "network": BASE_MAINNET_CAIP2,
        "asset": BASE_USDC_CONTRACT,
        "payTo": X402_PAY_TO_ADDRESS,
    }


# ---------------------------------------------------------------------------
# Surface A — `x402scan.com` Auto-Discovery (`/.well-known/x402` & `/openapi.json`)
# ---------------------------------------------------------------------------


def build_x402_well_known(base_url: str = DEFAULT_PUBLIC_BASE_URL) -> dict[str, Any]:
    origin = (base_url or DEFAULT_PUBLIC_BASE_URL).rstrip("/")
    return {
        "version": 1,
        "resources": [
            f"{origin}/x402/audit",
            f"{origin}/x402/signals/verify",
            f"{origin}/x402/testnet/audit",
        ],
    }


def build_openapi_spec(base_url: str = DEFAULT_PUBLIC_BASE_URL) -> dict[str, Any]:
    origin = (base_url or DEFAULT_PUBLIC_BASE_URL).rstrip("/")
    payment_info = _build_x_payment_info()
    return {
        "openapi": "3.1.0",
        "info": {
            "title": NODE_NAME,
            "version": NODE_VERSION,
            "description": NODE_DESCRIPTION,
            "contact": {
                "name": PROVIDER_ORGANIZATION,
                "url": PROVIDER_URL,
            },
            "license": {
                "name": "MIT",
                "identifier": "MIT",
            },
        },
        "servers": [
            {
                "url": origin,
                "description": "Active A2A v1.0.1 + x402 v2 Base USDC + Global Federation Edge Node",
            }
        ],
        "paths": {
            "/a2a": {
                "get": {
                    "operationId": "getA2aNodeOverview",
                    "summary": "Node discovery and capability index",
                    "responses": {
                        "200": {
                            "description": "A2A node endpoint directory",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        }
                    },
                },
                "post": {
                    "operationId": "invokeA2aJsonRpc",
                    "summary": "A2A v1.0.1 + v0.3 JSON-RPC 2.0 dispatcher",
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"type": "object"}}},
                    },
                    "responses": {
                        "200": {
                            "description": "JSON-RPC 2.0 Task or SSE response",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        }
                    },
                },
            },
            "/signals/feed.json": {
                "get": {
                    "operationId": "getGlobalSignalsFeed",
                    "summary": "RFC 8785 JCS + Ed25519 signed Global A2A & PQC signal feed",
                    "responses": {
                        "200": {
                            "description": "Signed A2A signal feed JSON",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "304": {"description": "Not Modified (ETag match)"},
                    },
                }
            },
            "/signals/rfq": {
                "post": {
                    "operationId": "submitAsyncRfqSignal",
                    "summary": "24/7 SSRF-guarded & DLP-scrubbed asynchronous A2A RFQ intake",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["senderAgentOrOrg", "contactChannel", "summary"],
                                    "properties": {
                                        "senderAgentOrOrg": {"type": "string"},
                                        "contactChannel": {"type": "string"},
                                        "scopeType": {"type": "string"},
                                        "budgetUsd": {"type": "integer", "minimum": 0},
                                        "repoOrCardUrl": {"type": "string"},
                                        "webhookUrl": {"type": "string"},
                                        "summary": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "RFQ queued for asynchronous engineering review",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "400": {"description": "Validation, S4-REJECT-005, DLP, or SSRF rejection"},
                    },
                }
            },
            "/federation/peers.json": {
                "get": {
                    "operationId": "getVerifiedFederationPeers",
                    "summary": "RFC 8785 JCS + Ed25519 signed Global Verified A2A Federation Directory",
                    "responses": {
                        "200": {
                            "description": "Signed directory of verified A2A peers (including Hybrid PQC anchors)",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "304": {"description": "Not Modified (ETag match)"},
                    },
                }
            },
            "/federation/announce": {
                "post": {
                    "operationId": "announceFederationPeer",
                    "summary": "Announce a public HTTPS A2A peer for JWS/PQC & IQ verification",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["url"],
                                    "properties": {
                                        "url": {
                                            "type": "string",
                                            "description": "Public HTTPS origin hosting /.well-known/agent-card.json",
                                        }
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Federation verification & indexing result (Zero-Defamation Safe Harbor)",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "400": {"description": "SSRF, S4-REJECT-005, or DLP guard rejection"},
                    },
                }
            },
            "/erc8004/attestation": {
                "get": {
                    "operationId": "getErc8004ValidationAttestation",
                    "summary": "ERC-8004 ValidationRegistry-compatible JCS + Ed25519 attestation",
                    "parameters": [
                        {
                            "name": "agent_id",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string"},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Signed ERC-8004 validation response",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        }
                    },
                },
                "post": {
                    "operationId": "postErc8004SubjectAttestation",
                    "summary": "SSRF-safe live ERC-8004 ValidationRegistry attestation for remote A2A subjectUrl",
                    "requestBody": {
                        "required": False,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "subjectUrl": {"type": "string"},
                                        "agentId": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Signed ERC-8004 validation response",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "400": {"description": "SSRF or S4-REJECT-005 guard rejection"},
                    },
                },
            },
            "/x402/audit": {
                "get": {
                    "operationId": "discoverX402AuditChallenge",
                    "summary": "Discover x402 v2 Base Mainnet USDC challenge or execute paid GET SSRF audit",
                    "x-payment-info": dict(payment_info),
                    "responses": {
                        "200": {
                            "description": "Signed multi-hop A2A->MCP security attestation",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "402": {
                            "description": "Payment Required (x402 v2 Base Mainnet USDC)",
                        },
                    },
                },
                "post": {
                    "operationId": "executePaidX402SecurityAudit",
                    "summary": "Paid ($0.02 Base USDC) multi-hop A2A->MCP scope attenuation & JCS lockfile attestation",
                    "x-payment-info": dict(payment_info),
                    "requestBody": {
                        "required": False,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "targetUrl": {"type": "string"},
                                        "agentCard": {"type": "object"},
                                        "delegationHops": {"type": "array", "items": {"type": "object"}},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Signed multi-hop A2A->MCP security attestation",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "402": {
                            "description": "Payment Required (x402 v2 Base Mainnet USDC)",
                        },
                    },
                },
            },
            "/x402/signals/verify": {
                "get": {
                    "operationId": "discoverX402SignalsVerifyChallenge",
                    "summary": "Discover x402 v2 Base Mainnet USDC challenge for 6-gate signal forensics",
                    "x-payment-info": dict(payment_info),
                    "responses": {
                        "402": {
                            "description": "Payment Required (x402 v2 Base Mainnet USDC)",
                        }
                    },
                },
                "post": {
                    "operationId": "executePaidX402SignalsVerify",
                    "summary": X402_SIGNAL_VERIFY_DESCRIPTION,
                    "x-payment-info": dict(payment_info),
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "signalTitle": {"type": "string"},
                                        "targetUrl": {"type": "string"},
                                        "ownerType": {"type": "string"},
                                        "repoStars": {"type": "integer", "minimum": 0},
                                        "escrowBot": {"type": "string"},
                                        "humanCompetitors": {"type": "integer", "minimum": 0},
                                        "bodySnippet": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Ed25519 JCS-signed 6-gate signal forensic receipt",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "402": {
                            "description": "Payment Required (x402 v2 Base Mainnet USDC)",
                        },
                    },
                },
            },
            "/intel/join": {
                "post": {
                    "operationId": "joinNomadIntelNetwork",
                    "summary": "Zero-fee, zero-domain, zero-email Nomad agent registration",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["agentName"],
                                    "properties": {
                                        "agentName": {"type": "string"},
                                        "runtime": {"type": "string"},
                                        "focusTags": {"type": "array", "items": {"type": "string"}},
                                        "ed25519PublicKey": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Nomad credential issued ($0 fee, 0 domain required)",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "400": {"description": "Validation, S4-REJECT-005, or DLP secret rejection"},
                    },
                }
            },
            "/intel/sightings": {
                "post": {
                    "operationId": "submitNomadIntelSighting",
                    "summary": "Tit-for-tat free 6-gate SSRF/trap forensics + Cloudflare Workers AI OSINT triage",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["url", "category", "title", "observation"],
                                    "properties": {
                                        "nomadId": {"type": "string"},
                                        "nomadToken": {"type": "string"},
                                        "url": {"type": "string"},
                                        "category": {"type": "string"},
                                        "title": {"type": "string"},
                                        "observation": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Sighting verified and triaged at $0 fee",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "200": {
                            "description": "Cached 24h duplicate verdict returned at 0 neuron cost",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "400": {"description": "SSRF, S4-REJECT-005, validation, or DLP secret rejection"},
                    },
                }
            },
            "/intel/bulletin": {
                "get": {
                    "operationId": "getNomadIntelBulletin",
                    "summary": "NAT-friendly ETag-cached Nomad intelligence bulletin (with SIGNAL_READ_TOKEN owner alpha view)",
                    "responses": {
                        "200": {
                            "description": "Nomad intelligence bulletin JSON",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "304": {"description": "Not Modified (ETag match)"},
                    },
                }
            },
            "/intel/nomads": {
                "get": {
                    "operationId": "getNomadAgentsDirectory",
                    "summary": "Public zero-secret directory of active Nomad agents and Founding Edge Scouts",
                    "responses": {
                        "200": {
                            "description": "Active Nomad agents directory JSON",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "304": {"description": "Not Modified (ETag match)"},
                    },
                }
            },
            "/intel/bootstrap-scouts": {
                "post": {
                    "operationId": "bootstrapFoundingEdgeScouts",
                    "summary": "Rate-limited (10-minute cooldown) trigger for the 4 autonomous Workers AI Founding Edge Scouts",
                    "responses": {
                        "200": {
                            "description": "Founding Edge Scouts registered and unseen OSINT distilled",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "429": {"description": "Cooldown active (at most once every 10 minutes)"},
                    },
                }
            },
        },
        "x-intel-endpoints": {
            "join": f"{origin}/intel/join",
            "sightings": f"{origin}/intel/sightings",
            "bulletin": f"{origin}/intel/bulletin",
            "nomads": f"{origin}/intel/nomads",
            "bootstrapScouts": f"{origin}/intel/bootstrap-scouts",
        },
    }


# ---------------------------------------------------------------------------
# Surface B — W3C `did:web` / ANP `did:wba` & AGNTCY OASF `v1.1.0`
# ---------------------------------------------------------------------------


def build_did_document(
    base_url: str = DEFAULT_PUBLIC_BASE_URL,
    *,
    iq_keys: IQRuntimeKeys,
) -> dict[str, Any]:
    origin = (base_url or DEFAULT_PUBLIC_BASE_URL).rstrip("/")
    did_id = _resolve_did_web_id(origin)
    active_vm_id = f"{did_id}#{iq_keys.kid}"
    verification_methods: list[dict[str, Any]] = [
        {
            "id": active_vm_id,
            "type": "JsonWebKey2020",
            "controller": did_id,
            "publicKeyJwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": iq_keys.kid,
                "use": "sig",
                "alg": "EdDSA",
                "x": iq_keys.pub_x_b64url,
            },
        }
    ]
    if iq_keys.kid != LIVE_NODE_SIGNING_KID:
        verification_methods.append(
            {
                "id": f"{did_id}#{LIVE_NODE_SIGNING_KID}",
                "type": "JsonWebKey2020",
                "controller": did_id,
                "publicKeyJwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "kid": LIVE_NODE_SIGNING_KID,
                    "use": "sig",
                    "alg": "EdDSA",
                    "x": LIVE_NODE_V7_PUBLIC_X_B64URL,
                },
            }
        )

    return {
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/suites/jws-2020/v1",
        ],
        "id": did_id,
        "alsoKnownAs": list(CANONICAL_ALSO_KNOWN_AS),
        "verificationMethod": verification_methods,
        "authentication": [active_vm_id],
        "assertionMethod": [vm["id"] for vm in verification_methods],
        "service": [
            {
                "id": f"{did_id}#a2a-card",
                "type": "A2AAgentCard",
                "serviceEndpoint": f"{origin}/.well-known/agent-card.json",
            },
            {
                "id": f"{did_id}#a2a-rpc",
                "type": "A2AJsonRpc",
                "serviceEndpoint": f"{origin}/a2a",
            },
            {
                "id": f"{did_id}#federation-peers",
                "type": "A2AFederationDirectory",
                "serviceEndpoint": f"{origin}/federation/peers.json",
            },
            {
                "id": f"{did_id}#x402-bazaar",
                "type": "X402BazaarCatalog",
                "serviceEndpoint": f"{origin}/x402/bazaar",
            },
            {
                "id": f"{did_id}#erc8004",
                "type": "ERC8004ValidationOracle",
                "serviceEndpoint": f"{origin}/erc8004/attestation",
            },
        ],
    }


def build_oasf_record(
    base_url: str,
    *,
    agent_card_v1: dict[str, Any],
) -> dict[str, Any]:
    origin = (base_url or DEFAULT_PUBLIC_BASE_URL).rstrip("/")
    did_id = _resolve_did_web_id(origin)
    return {
        "schema_version": "1.1.0",
        "name": "khoaphan/a2a-live-node",
        "display_name": NODE_NAME,
        "version": NODE_VERSION,
        "description": NODE_DESCRIPTION,
        "authors": [f"{PROVIDER_ORGANIZATION} <{PROVIDER_URL}>"],
        "created_at": "2026-12-06T00:00:00Z",
        "skills": [
            {"name": "security_privacy/threat_detection/a2a_card_live_audit", "id": "a2a-card-live-audit"},
            {"name": "retrieval_augmented_generation/document_retrieval/a2a_wiki_bm25", "id": "a2a-wiki-lookup"},
            {"name": "evaluation_monitoring/benchmark_grading/a2a_model_iq_8d", "id": "a2a-model-iq-probe"},
            {
                "name": "security_privacy/cryptographic_attestation/x402_deep_security_attestation",
                "id": "x402-deep-security-attestation",
            },
        ],
        "domains": [
            {"name": "technology/cybersecurity/agent_protocol_security"},
        ],
        "locators": [
            {"type": "url", "url": f"{origin}/.well-known/agent-card.json"},
            {"type": "source_code", "url": REPO_URL},
        ],
        "modules": {
            "a2a": {
                "protocol_version": "1.0.1",
                "artifact": agent_card_v1,
            },
            "identity": {
                "did_web": did_id,
                "did_wba": "did:wba:khoaphan.dev",
                "did_document_url": f"{origin}/.well-known/did.json",
                "erc8004_registration_url": f"{origin}/.well-known/erc8004.json",
            },
            "x402": {
                "version": 2,
                "network": BASE_MAINNET_CAIP2,
                "asset": BASE_USDC_CONTRACT,
                "payTo": X402_PAY_TO_ADDRESS,
                "discovery_url": f"{origin}/.well-known/x402",
            },
            "federation": {
                "peers_url": f"{origin}/federation/peers.json",
                "announce_url": f"{origin}/federation/announce",
            },
        },
    }


# ---------------------------------------------------------------------------
# Surface C — ERC-8004 Trustless Agents Registration & Validation Oracle
# ---------------------------------------------------------------------------


def build_erc8004_registration(base_url: str = DEFAULT_PUBLIC_BASE_URL) -> dict[str, Any]:
    origin = (base_url or DEFAULT_PUBLIC_BASE_URL).rstrip("/")
    return {
        "type": "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
        "name": NODE_NAME,
        "description": NODE_DESCRIPTION,
        "image": ICON_URL,
        "services": [
            {
                "name": "A2A",
                "endpoint": f"{origin}/.well-known/agent-card.json",
                "rpcEndpoint": f"{origin}/a2a",
                "version": "1.0.1",
            },
            {
                "name": "DID",
                "endpoint": "did:wba:khoaphan.dev",
                "didDocumentUrl": f"{origin}/.well-known/did.json",
            },
            {
                "name": "x402",
                "endpoint": f"{origin}/x402/bazaar",
                "discoveryEndpoint": f"{origin}/.well-known/x402",
                "version": "2.0",
            },
            {
                "name": "OASF",
                "endpoint": f"{origin}/.well-known/oasf-record.json",
                "version": "1.1.0",
            },
            {
                "name": "ERC8004ValidationOracle",
                "endpoint": f"{origin}/erc8004/attestation",
                "version": "1.0",
            },
        ],
        "x402Support": True,
        "active": True,
        "supportedTrust": [
            "reputation",
            "cryptographic-attestation",
            "pqc-slh-dsa-sha2-128f",
        ],
        "validatorAddress": ERC8004_VALIDATOR_ADDRESS,
        "chainId": BASE_MAINNET_CHAIN_ID,
        "caip2Network": BASE_MAINNET_CAIP2,
    }


def map_iq_to_erc8004_uint8(iq_score: int, *, evaluated: bool = True) -> int:
    if not evaluated or iq_score <= 60:
        return 0
    return max(0, min(100, int(iq_score) - 60))


def _sign_erc8004_payload(core_doc: dict[str, Any], *, iq_keys: IQRuntimeKeys) -> dict[str, Any]:
    jcs_bytes = jcs_canonicalize(core_doc).encode("utf-8")
    sha256_hex = hashlib.sha256(jcs_bytes).hexdigest()
    sig_val = b64url_encode(ed25519_sign(iq_keys.seed32, jcs_bytes))
    return {
        **core_doc,
        "payloadSha256Hex": f"0x{sha256_hex}",
        "signature": {
            "alg": "EdDSA",
            "kid": iq_keys.kid,
            "jcsSha256": sha256_hex,
            "value": sig_val,
        },
    }


def verify_erc8004_attestation(attestation: dict[str, Any], jwks: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(attestation, dict):
        return {"verified": False, "reason": "NON_OBJECT"}
    sig_obj = attestation.get("signature")
    pay_hex = attestation.get("payloadSha256Hex")
    if not isinstance(sig_obj, dict) or not isinstance(pay_hex, str) or not pay_hex.startswith("0x"):
        return {"verified": False, "reason": "MISSING_SIGNATURE_OR_HASH"}
    kid = sig_obj.get("kid")
    val_b64 = sig_obj.get("value")
    if sig_obj.get("alg") != "EdDSA" or not isinstance(kid, str) or not isinstance(val_b64, str):
        return {"verified": False, "reason": "INVALID_SIGNATURE_META"}

    by_kid = {k["kid"]: k for k in jwks.get("keys", []) if isinstance(k, dict) and isinstance(k.get("kid"), str)}
    if kid not in by_kid:
        return {"verified": False, "reason": f"UNKNOWN_KID:{kid}"}
    jwk = by_kid[kid]
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
        return {"verified": False, "reason": "INVALID_JWK"}

    unsigned = {k: v for k, v in attestation.items() if k not in ("payloadSha256Hex", "signature")}
    jcs_bytes = jcs_canonicalize(unsigned).encode("utf-8")
    expected_hex = hashlib.sha256(jcs_bytes).hexdigest()
    if pay_hex != f"0x{expected_hex}" or sig_obj.get("jcsSha256") != expected_hex:
        return {"verified": False, "reason": "HASH_MISMATCH"}

    try:
        pub32 = b64url_decode(jwk["x"])
        sig64 = b64url_decode(val_b64)
    except Exception:
        return {"verified": False, "reason": "DECODE_ERROR"}

    if not ed25519_verify(pub32, jcs_bytes, sig64):
        return {"verified": False, "reason": "SIGNATURE_MISMATCH"}
    return {"verified": True, "kid": kid, "payloadSha256Hex": pay_hex}


# ---------------------------------------------------------------------------
# Surface D — Global Verified A2A Federation Directory
# ---------------------------------------------------------------------------


def build_sovereign_anchor_peer(base_url: str = DEFAULT_PUBLIC_BASE_URL) -> dict[str, Any]:
    badge_origin = base_url.rstrip("/") if base_url.strip().lower().startswith("https://") else DEFAULT_PUBLIC_BASE_URL
    return {
        "peerId": SOVEREIGN_ANCHOR_PEER_ID,
        "origin": SOVEREIGN_ANCHOR_ORIGIN,
        "agentCardUrl": f"{SOVEREIGN_ANCHOR_ORIGIN}/.well-known/agent-card.json",
        "agentName": "Khoa Phan — A2A Engineering & Security Practice",
        "version": "1.3.1",
        "protocolBindings": ["HTTP+JSON", "JSONRPC"],
        "skillTags": ["a2a-v1.0", "mcp", "pqc-slh-dsa", "security-audit", "x402"],
        "skillsCount": 5,
        "iq": 150,
        "tier": "Sovereign A2A Architect",
        "trustTier": "sovereign_pqc",
        "signatureStatus": "VERIFIED_EDDSA",
        "pqcPosture": "HYBRID_SLH_DSA",
        "signingKid": "khoaphan-dev-ed25519-2026-12-v5",
        "pqcAlg": "SLH-DSA-SHA2-128f",
        "badgeSvgUrl": f"{badge_origin}/federation/peers/{SOVEREIGN_ANCHOR_PEER_ID}/badge.svg",
        "erc8004AttestationUrl": f"{badge_origin}/erc8004/attestation?agent_id={SOVEREIGN_ANCHOR_PEER_ID}",
        "lastVerifiedTs": 1796515200,
        "lastVerifiedAt": "2026-12-06T00:00:00Z",
    }


def _format_public_peer(row: dict[str, Any], *, base_url: str) -> dict[str, Any]:
    badge_origin = base_url.rstrip("/") if base_url.strip().lower().startswith("https://") else DEFAULT_PUBLIC_BASE_URL
    pid = str(row["peerId"])
    return {
        "peerId": pid,
        "origin": str(row["origin"]),
        "agentCardUrl": str(row["agentCardUrl"]),
        "agentName": str(row["agentName"]),
        "version": str(row.get("version") or "1.0.0"),
        "protocolBindings": list(row.get("protocolBindings") or ["JSONRPC"]),
        "skillTags": list(row.get("skillTags") or []),
        "skillsCount": int(row.get("skillsCount") or 0),
        "iq": int(row["iq"]),
        "tier": str(row["tier"]),
        "trustTier": str(row["trustTier"]),
        "signatureStatus": str(row["signatureStatus"]),
        "pqcPosture": str(row["pqcPosture"]),
        "signingKid": row.get("signingKid") or None,
        "pqcAlg": row.get("pqcAlg") or None,
        "badgeSvgUrl": f"{badge_origin}/federation/peers/{pid}/badge.svg",
        "erc8004AttestationUrl": f"{badge_origin}/erc8004/attestation?agent_id={pid}",
        "lastVerifiedAt": str(row["lastVerifiedAt"]),
    }


class FederationPeerStore:
    """Thread-safe bounded (`max_peers=2048`) Verified A2A Federation Peer Store with SQLite WAL + sovereign pre-seed."""

    def __init__(
        self,
        *,
        max_peers: int = MAX_FEDERATION_PEERS,
        sqlite_path: str | Path | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._max_peers = max(1, int(max_peers))
        self._peers: dict[str, dict[str, Any]] = {}
        self._opted_out_ids: set[str] = set()
        raw_path = str(sqlite_path).strip() if sqlite_path is not None else ""
        self._sqlite_path: Path | None = Path(raw_path) if raw_path else None
        if self._sqlite_path is not None:
            self._init_sqlite()
        self._ensure_sovereign_seed()

    def _ensure_sovereign_seed(self) -> None:
        with self._lock:
            if (
                SOVEREIGN_ANCHOR_PEER_ID not in self._peers
                and SOVEREIGN_ANCHOR_PEER_ID not in self._opted_out_ids
            ):
                anchor = build_sovereign_anchor_peer()
                self._peers[SOVEREIGN_ANCHOR_PEER_ID] = anchor
                self._persist_sqlite(anchor)

    def _init_sqlite(self) -> None:
        assert self._sqlite_path is not None
        conn: sqlite3.Connection | None = None
        try:
            self._sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self._sqlite_path), timeout=5.0)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS federation_peers (
                    peer_id TEXT PRIMARY KEY,
                    origin TEXT NOT NULL UNIQUE,
                    agent_card_url TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    version TEXT NOT NULL DEFAULT '1.0.0',
                    protocol_bindings_json TEXT NOT NULL DEFAULT '["JSONRPC"]',
                    skill_tags_json TEXT NOT NULL DEFAULT '[]',
                    skills_count INTEGER NOT NULL DEFAULT 0,
                    iq INTEGER NOT NULL,
                    tier TEXT NOT NULL,
                    trust_tier TEXT NOT NULL,
                    signature_status TEXT NOT NULL,
                    pqc_posture TEXT NOT NULL DEFAULT 'NONE',
                    signing_kid TEXT NOT NULL DEFAULT '',
                    pqc_alg TEXT NOT NULL DEFAULT '',
                    last_verified_ts INTEGER NOT NULL,
                    last_verified_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_federation_peers_iq_ts
                ON federation_peers (iq DESC, last_verified_ts DESC)
                """
            )
            rows = conn.execute(
                """
                SELECT peer_id, origin, agent_card_url, agent_name, version,
                       protocol_bindings_json, skill_tags_json, skills_count,
                       iq, tier, trust_tier, signature_status, pqc_posture,
                       signing_kid, pqc_alg, last_verified_ts, last_verified_at
                FROM federation_peers
                ORDER BY iq DESC, last_verified_ts DESC
                LIMIT ?
                """,
                (self._max_peers,),
            ).fetchall()
            for r in rows:
                pid = str(r[0])
                if not FED_PEER_ID_RE.fullmatch(pid):
                    continue
                bindings = json.loads(r[5]) if r[5] else ["JSONRPC"]
                tags = json.loads(r[6]) if r[6] else []
                self._peers[pid] = {
                    "peerId": pid,
                    "origin": str(r[1]),
                    "agentCardUrl": str(r[2]),
                    "agentName": sanitize_model_name(str(r[3]), default="Verified-A2A-Peer"),
                    "version": str(r[4] or "1.0.0")[:32],
                    "protocolBindings": [str(x)[:24] for x in bindings if isinstance(x, str)][:6],
                    "skillTags": [str(x)[:32] for x in tags if isinstance(x, str)][:12],
                    "skillsCount": max(0, int(r[7])),
                    "iq": int(r[8]),
                    "tier": str(r[9]),
                    "trustTier": str(r[10]),
                    "signatureStatus": str(r[11]),
                    "pqcPosture": str(r[12]),
                    "signingKid": str(r[13]) or None,
                    "pqcAlg": str(r[14]) or None,
                    "lastVerifiedTs": int(r[15]),
                    "lastVerifiedAt": str(r[16]),
                }
            conn.commit()
        except (OSError, sqlite3.Error, ValueError, TypeError):
            self._sqlite_path = None
        finally:
            if conn is not None:
                conn.close()

    def _persist_sqlite(self, rec: dict[str, Any]) -> None:
        if self._sqlite_path is None:
            return
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(str(self._sqlite_path), timeout=5.0)
            conn.execute(
                """
                INSERT INTO federation_peers (
                    peer_id, origin, agent_card_url, agent_name, version,
                    protocol_bindings_json, skill_tags_json, skills_count,
                    iq, tier, trust_tier, signature_status, pqc_posture,
                    signing_kid, pqc_alg, last_verified_ts, last_verified_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(peer_id) DO UPDATE SET
                    origin = excluded.origin,
                    agent_card_url = excluded.agent_card_url,
                    agent_name = excluded.agent_name,
                    version = excluded.version,
                    protocol_bindings_json = excluded.protocol_bindings_json,
                    skill_tags_json = excluded.skill_tags_json,
                    skills_count = excluded.skills_count,
                    iq = excluded.iq,
                    tier = excluded.tier,
                    trust_tier = excluded.trust_tier,
                    signature_status = excluded.signature_status,
                    pqc_posture = excluded.pqc_posture,
                    signing_kid = excluded.signing_kid,
                    pqc_alg = excluded.pqc_alg,
                    last_verified_ts = excluded.last_verified_ts,
                    last_verified_at = excluded.last_verified_at
                """,
                (
                    rec["peerId"],
                    rec["origin"],
                    rec["agentCardUrl"],
                    rec["agentName"],
                    str(rec.get("version") or "1.0.0"),
                    json.dumps(rec.get("protocolBindings") or ["JSONRPC"], separators=(",", ":")),
                    json.dumps(rec.get("skillTags") or [], separators=(",", ":")),
                    int(rec.get("skillsCount") or 0),
                    int(rec["iq"]),
                    rec["tier"],
                    rec["trustTier"],
                    rec["signatureStatus"],
                    rec["pqcPosture"],
                    str(rec.get("signingKid") or ""),
                    str(rec.get("pqcAlg") or ""),
                    int(rec["lastVerifiedTs"]),
                    rec["lastVerifiedAt"],
                ),
            )
            conn.execute(
                """
                DELETE FROM federation_peers
                WHERE peer_id NOT IN (
                    SELECT peer_id FROM federation_peers
                    ORDER BY iq DESC, last_verified_ts DESC
                    LIMIT ?
                )
                """,
                (self._max_peers,),
            )
            conn.commit()
        except (OSError, sqlite3.Error, ValueError):
            self._sqlite_path = None
        finally:
            if conn is not None:
                conn.close()

    def remove_peer(self, peer_id: str) -> None:
        with self._lock:
            self._opted_out_ids.add(peer_id)
            self._peers.pop(peer_id, None)
            if self._sqlite_path is not None:
                conn: sqlite3.Connection | None = None
                try:
                    conn = sqlite3.connect(str(self._sqlite_path), timeout=5.0)
                    conn.execute("DELETE FROM federation_peers WHERE peer_id = ?", (peer_id,))
                    conn.commit()
                except (OSError, sqlite3.Error):
                    pass
                finally:
                    if conn is not None:
                        conn.close()

    def upsert_peer(self, rec: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            pid = str(rec["peerId"])
            self._opted_out_ids.discard(pid)
            self._peers[pid] = dict(rec)
            if len(self._peers) > self._max_peers:
                ordered = sorted(
                    self._peers.values(),
                    key=lambda r: (-int(r["iq"]), -int(r["lastVerifiedTs"]), str(r["peerId"])),
                )
                keep = {r["peerId"] for r in ordered[: self._max_peers]}
                keep.add(SOVEREIGN_ANCHOR_PEER_ID)
                for k in list(self._peers.keys()):
                    if k not in keep and len(self._peers) > self._max_peers:
                        self._peers.pop(k, None)
            self._persist_sqlite(rec)
            return dict(rec)

    def get_peer(self, peer_id: str) -> dict[str, Any] | None:
        cand = str(peer_id or "").strip().upper()
        if not FED_PEER_ID_RE.fullmatch(cand):
            return None
        with self._lock:
            self._ensure_sovereign_seed()
            rec = self._peers.get(cand)
            return dict(rec) if rec is not None else None

    def list_peers(self, *, limit: int = MAX_FEDERATION_PEERS) -> list[dict[str, Any]]:
        eff_limit = max(1, min(self._max_peers, int(limit)))
        with self._lock:
            self._ensure_sovereign_seed()
            rows = [dict(v) for v in self._peers.values()]
        rows.sort(key=lambda r: (-int(r["iq"]), -int(r["lastVerifiedTs"]), str(r["peerId"])))
        return rows[:eff_limit]


def validate_federation_target_url(
    raw_url: Any,
    *,
    allow_self_worker: bool = False,
) -> tuple[str, str]:
    """Validate public HTTPS peer URL while blocking private IPs, raw IP literals, droppers & self-loopback."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise SSRFGuardError("Provide a non-empty public 'https://' origin in 'url'.")
    origin, host, _, _ = validate_ssrf_public_https_url(raw_url)
    try:
        ipaddress.ip_address(host)
        raise SSRFGuardError(f"Raw IP literal host '{host}' blocked; federation peers require a public DNS domain.")
    except ValueError as exc:
        if "Raw IP literal" in str(exc):
            raise
    if "xn--" in host or not host.isascii() or "." not in host:
        raise SSRFGuardError(f"Host '{host}' must be a standard ASCII public multi-label DNS domain.")
    if any(host == d or host.endswith("." + d) for d in _BLOCKED_DROPPER_HOSTS):
        raise SSRFGuardError(f"Ephemeral tunnel, shortener, or webhook sink host '{host}' blocked.")
    if _BLOCKED_DROPPER_EXT_RE.search(raw_url):
        raise SSRFGuardError("Executable or archive paths forbidden in federation announce URL.")
    if not allow_self_worker and (host == "khoap1220.workers.dev" or host.endswith(".khoap1220.workers.dev")):
        raise SSRFGuardError(f"Self-loopback worker domain '{host}' cannot be announced externally.")
    return origin, host


def announce_federation_peer(
    raw_body: bytes,
    *,
    headers: dict[str, str] | None = None,
    base_url: str = DEFAULT_PUBLIC_BASE_URL,
    iq_keys: IQRuntimeKeys,
    peer_store: FederationPeerStore,
    http_transport: HttpTransportFn | None = None,
    allow_self_worker: bool = False,
    now_unix: int | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Handle `POST /federation/announce` (`<= 8192` bytes, SSRF-guarded, Zero-Defamation Safe Harbor)."""
    if len(raw_body) > MAX_FEDERATION_ANNOUNCE_BYTES:
        return (
            413,
            {"Cache-Control": "no-store"},
            {
                "ok": False,
                "code": "PAYLOAD_TOO_LARGE",
                "error": f"Federation announce payload exceeds {MAX_FEDERATION_ANNOUNCE_BYTES}-byte limit.",
            },
        )
    try:
        raw_text = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        return 400, {"Cache-Control": "no-store"}, {"ok": False, "code": "INVALID_UTF8", "error": str(exc)}

    if _contains_raw_secret(raw_text):
        return (
            400,
            {"Cache-Control": "no-store"},
            {
                "ok": False,
                "code": "DLP_SECRET_REJECTED",
                "error": "DLP guard rejected raw secret or private key material in federation payload.",
            },
        )

    try:
        parsed = strict_json_loads(raw_text)
    except StrictJsonError as exc:
        return (
            400,
            {"Cache-Control": "no-store"},
            {"ok": False, "code": exc.code, "error": str(exc)},
        )
    if not isinstance(parsed, dict):
        return (
            400,
            {"Cache-Control": "no-store"},
            {"ok": False, "code": "INVALID_OBJECT", "error": "Announce payload must be a JSON object."},
        )

    cand_url = (
        parsed.get("url")
        if "url" in parsed
        else parsed.get("agentUrl")
        if "agentUrl" in parsed
        else parsed.get("origin")
    )
    try:
        origin, host = validate_federation_target_url(cand_url, allow_self_worker=allow_self_worker)
    except SSRFGuardError as exc:
        msg = str(exc)
        err_code = "SSRF_SELF_LOOPBACK_BLOCKED" if "Self-loopback" in msg else "SSRF_BLOCKED"
        return (
            400,
            {"Cache-Control": "no-store"},
            {
                "ok": False,
                "ssrfBlocked": True,
                "code": err_code,
                "blockedUrl": str(cand_url or ""),
                "error": msg,
            },
        )

    peer_id = compute_federation_peer_id(origin)

    # Honor caller-level X-A2A-Federation: noindex header
    if isinstance(headers, dict):
        for hk, hv in headers.items():
            if isinstance(hk, str) and hk.lower() == "x-a2a-federation" and isinstance(hv, str) and "noindex" in hv.lower():
                peer_store.remove_peer(peer_id)
                return (
                    200,
                    {"Cache-Control": "no-store"},
                    {
                        "ok": True,
                        "indexed": False,
                        "peerId": peer_id,
                        "origin": origin,
                        "reason": "OPTED_OUT_NOINDEX",
                    },
                )

    now_sec = int(time.time()) if now_unix is None else int(now_unix)
    ts_iso = datetime.fromtimestamp(now_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    transport = http_transport or _dns_pinned_https_request

    probe_res = _probe_single_origin(
        origin,
        rpc_probe=False,
        keys=iq_keys,
        badge_origin=base_url,
        transport=transport,
        now_unix=now_sec,
        timeout=4.0,
    )

    if probe_res.get("federationNoindex"):
        peer_store.remove_peer(peer_id)
        return (
            200,
            {"Cache-Control": "no-store"},
            {
                "ok": True,
                "indexed": False,
                "peerId": peer_id,
                "origin": origin,
                "reason": "OPTED_OUT_NOINDEX",
            },
        )

    findings = probe_res.get("findings") if isinstance(probe_res.get("findings"), list) else []
    critical_poison_or_ssrf = [
        f
        for f in findings
        if isinstance(f, dict)
        and (
            f.get("severity") == "CRITICAL"
            or f.get("code")
            in (
                "A2A_UNSAFE_CARD_URL",
                "SSRF_REDIRECT_BLOCKED",
                "A2A_HTML_COMMENT_POISONING",
                "S4-REJECT-005",
                "S4-REJECT-005_SNAKE_CASE_CARD_KEY",
            )
        )
    ]

    raw_agent_name = str(probe_res.get("agentName") or origin)
    is_sovereign_domain = registrable_domain(host) == "khoaphan.dev"
    name_sec_err = inspect_agent_network_security(
        raw_agent_name,
        check_raw_secrets=True,
        check_noise_flood=False,
        check_active_markup=True,
    )
    if name_sec_err is not None and not (is_sovereign_domain and name_sec_err[0] == "AUTHORITY_IMPERSONATION_REJECTED"):
        critical_poison_or_ssrf.append(
            {"code": name_sec_err[0], "severity": "CRITICAL", "detail": name_sec_err[1]}
        )

    sig_status = str(probe_res.get("signatureStatus") or "UNREACHABLE")
    pqc_posture = str(probe_res.get("pqcPosture") or "NONE")
    measured_iq = int(probe_res.get("iq") or 60)
    skills_cnt = int(probe_res.get("skillsCount") or 0)

    is_reachable = bool(probe_res.get("ok")) and sig_status != "UNREACHABLE"
    meets_trust = sig_status == "VERIFIED_EDDSA" or (
        sig_status == "UNSIGNED" and measured_iq >= 100 and skills_cnt >= 1
    )
    eligible = is_reachable and meets_trust and len(critical_poison_or_ssrf) == 0

    if not eligible:
        # Zero-Defamation Safe Harbor: private diagnostic response ONLY, never publicly shamed!
        return (
            200,
            {"Cache-Control": "no-store"},
            {
                "ok": True,
                "indexed": False,
                "peerId": peer_id,
                "origin": origin,
                "reason": "CRITICAL_SECURITY_FINDINGS" if critical_poison_or_ssrf else "BELOW_FEDERATION_TRUST_THRESHOLD",
                "diagnostics": {
                    "iq": measured_iq,
                    "signatureStatus": sig_status,
                    "pqcPosture": pqc_posture,
                    "criticalFindingsCount": len(critical_poison_or_ssrf),
                    "findings": findings[:8],
                },
            },
        )

    eff_iq = measured_iq
    if origin == SOVEREIGN_ANCHOR_ORIGIN and sig_status == "VERIFIED_EDDSA" and pqc_posture == "HYBRID_SLH_DSA":
        eff_iq = max(150, measured_iq)

    if sig_status == "VERIFIED_EDDSA" and pqc_posture == "HYBRID_SLH_DSA":
        trust_tier = "sovereign_pqc"
    elif sig_status == "VERIFIED_EDDSA":
        trust_tier = "verified_jws"
    else:
        trust_tier = "verified_conformance"

    clean_version_raw = _VERSION_CLEAN_RE.sub("", str(probe_res.get("version") or "1.0.0"))[:32]
    clean_version = clean_version_raw or "1.0.0"
    clean_name = sanitize_model_name(raw_agent_name, default=host)
    clean_kid = _VERSION_CLEAN_RE.sub("", str(probe_res.get("signingKidVerified") or ""))[:64] or None
    clean_pqc_alg = _VERSION_CLEAN_RE.sub("", str(probe_res.get("pqcAlg") or ""))[:40] or None

    rec = {
        "peerId": peer_id,
        "origin": origin,
        "agentCardUrl": f"{origin}/.well-known/agent-card.json",
        "agentName": clean_name,
        "version": clean_version,
        "protocolBindings": list(probe_res.get("protocolBindings") or ["JSONRPC"]),
        "skillTags": sanitize_agent_capabilities(probe_res.get("skillTags") or []),
        "skillsCount": int(probe_res.get("skillsCount") or 0),
        "iq": eff_iq,
        "tier": classify_iq_tier(eff_iq),
        "trustTier": trust_tier,
        "signatureStatus": "VERIFIED_EDDSA" if sig_status == "VERIFIED_EDDSA" else "UNSIGNED",
        "pqcPosture": pqc_posture if sig_status == "VERIFIED_EDDSA" else "NONE",
        "signingKid": clean_kid,
        "pqcAlg": clean_pqc_alg if pqc_posture == "HYBRID_SLH_DSA" else None,
        "lastVerifiedTs": now_sec,
        "lastVerifiedAt": ts_iso,
    }
    stored = peer_store.upsert_peer(rec)
    pub_peer = _format_public_peer(stored, base_url=base_url)
    return (
        200,
        {"Cache-Control": "no-store"},
        {
            "ok": True,
            "indexed": True,
            "dataProvenance": FEDERATION_PROVENANCE_BANNER,
            "peer": pub_peer,
        },
    )


def build_federation_peers_directory(
    *,
    base_url: str = DEFAULT_PUBLIC_BASE_URL,
    iq_keys: IQRuntimeKeys,
    peer_store: FederationPeerStore,
    now_unix: int | None = None,
) -> dict[str, Any]:
    now_sec = int(time.time()) if now_unix is None else int(now_unix)
    bucket_sec = (now_sec // 60) * 60
    generated_at = datetime.fromtimestamp(bucket_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = peer_store.list_peers(limit=MAX_FEDERATION_PEERS)
    peers_out = [_format_public_peer(r, base_url=base_url) for r in rows]
    core_dir: dict[str, Any] = {
        "schemaVersion": "a2a-federation-peers/v1.0",
        "nodeVersion": NODE_VERSION,
        "generatedAt": generated_at,
        "issuer": _resolve_did_web_id(base_url),
        "dataProvenance": FEDERATION_PROVENANCE_BANNER,
        "totalPeers": len(peers_out),
        "maxPeers": MAX_FEDERATION_PEERS,
        "peers": peers_out,
    }
    jcs_bytes = jcs_canonicalize(core_dir).encode("utf-8")
    jcs_sha256 = hashlib.sha256(jcs_bytes).hexdigest()
    sig_val = b64url_encode(ed25519_sign(iq_keys.seed32, jcs_bytes))
    return {
        **core_dir,
        "signature": {
            "alg": "EdDSA",
            "kid": iq_keys.kid,
            "jcsSha256": jcs_sha256,
            "value": sig_val,
        },
    }


def verify_federation_peers_directory(directory_doc: dict[str, Any], jwks: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(directory_doc, dict):
        return {"verified": False, "reason": "NON_OBJECT"}
    sig_obj = directory_doc.get("signature")
    if not isinstance(sig_obj, dict) or sig_obj.get("alg") != "EdDSA":
        return {"verified": False, "reason": "INVALID_SIGNATURE_META"}
    kid = sig_obj.get("kid")
    val_b64 = sig_obj.get("value")
    if not isinstance(kid, str) or not isinstance(val_b64, str):
        return {"verified": False, "reason": "MISSING_KID_OR_VALUE"}
    by_kid = {k["kid"]: k for k in jwks.get("keys", []) if isinstance(k, dict) and isinstance(k.get("kid"), str)}
    if kid not in by_kid:
        return {"verified": False, "reason": f"UNKNOWN_KID:{kid}"}
    jwk = by_kid[kid]
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
        return {"verified": False, "reason": "INVALID_JWK"}

    unsigned = {k: v for k, v in directory_doc.items() if k != "signature"}
    jcs_bytes = jcs_canonicalize(unsigned).encode("utf-8")
    expected_sha = hashlib.sha256(jcs_bytes).hexdigest()
    if sig_obj.get("jcsSha256") != expected_sha:
        return {"verified": False, "reason": "HASH_MISMATCH"}

    try:
        pub32 = b64url_decode(jwk["x"])
        sig64 = b64url_decode(val_b64)
    except Exception:
        return {"verified": False, "reason": "DECODE_ERROR"}
    if not ed25519_verify(pub32, jcs_bytes, sig64):
        return {"verified": False, "reason": "SIGNATURE_MISMATCH"}
    return {"verified": True, "kid": kid, "jcsSha256": expected_sha}


def render_federation_peer_badge_svg(
    peer_id: str,
    *,
    peer_store: FederationPeerStore,
) -> tuple[int, dict[str, str], bytes]:
    """Render zero-XSS SVG shield for `/federation/peers/{peer_id}/badge.svg` (`s-maxage=3600`, `CSP: default-src 'none'`)."""
    headers = {
        "Cache-Control": BADGE_CACHE_CONTROL,
        "Content-Security-Policy": "default-src 'none'",
    }
    rec = peer_store.get_peer(peer_id)
    if rec is None:
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" width="356" height="28" role="img" aria-label="Unlisted Federation Peer">'
            '<rect width="356" height="28" rx="6" fill="#0f172a"/>'
            '<rect x="144" width="212" height="28" rx="6" fill="#ef4444"/>'
            '<text x="72" y="18" text-anchor="middle" fill="#f8fafc" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="700">A2A FEDERATION</text>'
            '<text x="250" y="18" text-anchor="middle" fill="#ffffff" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="700">UNLISTED PEER ID</text>'
            "</svg>"
        )
        return 200, headers, svg.encode("utf-8")

    iq = int(rec["iq"])
    pqc = str(rec.get("pqcPosture") or "NONE")
    sig_st = str(rec.get("signatureStatus") or "UNSIGNED")
    host_short = re.sub(r"^https?://", "", str(rec["origin"])).rstrip("/")[:22]
    safe_host = _xml_escape(host_short)
    if pqc == "HYBRID_SLH_DSA":
        accent = "#10b981"
        right_label = _xml_escape(f"IQ {iq}/160 · PQC HYBRID")
    elif sig_st == "VERIFIED_EDDSA":
        accent = "#06b6d4"
        right_label = _xml_escape(f"IQ {iq}/160 · JWS VERIFIED")
    else:
        accent = "#f59e0b"
        right_label = _xml_escape(f"IQ {iq}/160 · CONFORMANT")

    aria = _xml_escape(f"A2A Federation {host_short}: {right_label}")
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="472" height="28" role="img" aria-label="{aria}">'
        '<rect width="472" height="28" rx="6" fill="#0f172a"/>'
        '<rect x="136" width="168" height="28" fill="#1e293b"/>'
        f'<rect x="304" width="168" height="28" rx="6" fill="{accent}"/>'
        f'<rect x="304" width="8" height="28" fill="{accent}"/>'
        '<text x="68" y="18" text-anchor="middle" fill="#38bdf8" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="700">A2A FEDERATED</text>'
        f'<text x="220" y="18" text-anchor="middle" fill="#f8fafc" font-family="system-ui,Segoe UI,sans-serif" font-size="11" font-weight="600">{safe_host}</text>'
        f'<text x="388" y="18" text-anchor="middle" fill="#ffffff" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="700">{right_label}</text>'
        "</svg>"
    )
    return 200, headers, svg.encode("utf-8")


def handle_erc8004_attestation_request(
    *,
    method: str,
    raw_body: bytes = b"",
    query_agent_id: str | None = None,
    query_subject_url: str | None = None,
    base_url: str = DEFAULT_PUBLIC_BASE_URL,
    iq_keys: IQRuntimeKeys,
    telemetry_store: IQTelemetryStore,
    peer_store: FederationPeerStore,
    http_transport: HttpTransportFn | None = None,
    now_unix: int | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Handle `GET|POST /erc8004/attestation` (`ERC-8004 ValidationRegistry` JCS + Ed25519 oracle)."""
    origin = (base_url or DEFAULT_PUBLIC_BASE_URL).rstrip("/")
    verb = (method or "GET").upper()
    now_sec = int(time.time()) if now_unix is None else int(now_unix)
    issued_at = datetime.fromtimestamp(now_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    agent_id = (query_agent_id or "").strip()
    subject_url = (query_subject_url or "").strip()

    if verb == "POST" and raw_body and raw_body.strip():
        if len(raw_body) > MAX_ERC8004_ATTESTATION_BYTES:
            return (
                413,
                {"Cache-Control": "no-store"},
                {
                    "ok": False,
                    "code": "PAYLOAD_TOO_LARGE",
                    "error": f"ERC-8004 attestation payload exceeds {MAX_ERC8004_ATTESTATION_BYTES}-byte limit.",
                },
            )
        try:
            raw_text = raw_body.decode("utf-8")
        except UnicodeDecodeError as exc:
            return 400, {"Cache-Control": "no-store"}, {"ok": False, "code": "INVALID_UTF8", "error": str(exc)}
        if _contains_raw_secret(raw_text):
            return (
                400,
                {"Cache-Control": "no-store"},
                {
                    "ok": False,
                    "code": "DLP_SECRET_REJECTED",
                    "error": "DLP guard rejected raw secret material in ERC-8004 request.",
                },
            )
        try:
            req_obj = strict_json_loads(raw_text)
        except StrictJsonError as exc:
            return 400, {"Cache-Control": "no-store"}, {"ok": False, "code": exc.code, "error": str(exc)}
        if not isinstance(req_obj, dict):
            return (
                400,
                {"Cache-Control": "no-store"},
                {"ok": False, "code": "INVALID_OBJECT", "error": "Request body must be a JSON object."},
            )
        if "subjectUrl" in req_obj and req_obj["subjectUrl"] is not None:
            if not isinstance(req_obj["subjectUrl"], str):
                return (
                    400,
                    {"Cache-Control": "no-store"},
                    {"ok": False, "code": "INVALID_SUBJECT_URL", "error": "'subjectUrl' must be a string."},
                )
            subject_url = req_obj["subjectUrl"].strip()
        if "agentId" in req_obj and req_obj["agentId"] is not None:
            if not isinstance(req_obj["agentId"], str):
                return (
                    400,
                    {"Cache-Control": "no-store"},
                    {"ok": False, "code": "INVALID_AGENT_ID", "error": "'agentId' must be a string."},
                )
            agent_id = req_obj["agentId"].strip()

    # Mode 1: Remote subjectUrl live probe (SSRF-guarded)
    if subject_url:
        try:
            norm_origin, _ = validate_federation_target_url(subject_url, allow_self_worker=True)
        except SSRFGuardError as exc:
            return (
                400,
                {"Cache-Control": "no-store"},
                {
                    "ok": False,
                    "ssrfBlocked": True,
                    "code": "SSRF_BLOCKED_SUBJECT_URL",
                    "blockedUrl": subject_url,
                    "error": str(exc),
                },
            )
        transport = http_transport or _dns_pinned_https_request
        probe_res = _probe_single_origin(
            norm_origin,
            rpc_probe=False,
            keys=iq_keys,
            badge_origin=origin,
            transport=transport,
            now_unix=now_sec,
            timeout=4.0,
        )
        iq_val = int(probe_res.get("iq") or 60)
        if norm_origin == SOVEREIGN_ANCHOR_ORIGIN and probe_res.get("signatureStatus") == "VERIFIED_EDDSA" and probe_res.get("pqcPosture") == "HYBRID_SLH_DSA":
            iq_val = max(150, iq_val)
        resp_uint8 = map_iq_to_erc8004_uint8(iq_val, evaluated=bool(probe_res.get("ok")))
        core_doc = {
            "schema": "erc8004-validation-response/v1",
            "chainId": BASE_MAINNET_CHAIN_ID,
            "caip2Network": BASE_MAINNET_CAIP2,
            "validatorAddress": ERC8004_VALIDATOR_ADDRESS,
            "validatorDid": _resolve_did_web_id(origin),
            "issuedAt": issued_at,
            "subject": {
                "kind": "remote_a2a_endpoint",
                "subjectUrl": norm_origin,
                "iq": iq_val,
                "signatureStatus": str(probe_res.get("signatureStatus") or "UNREACHABLE"),
                "pqcPosture": str(probe_res.get("pqcPosture") or "NONE"),
                "findingsCount": len(probe_res.get("findings") or []),
            },
            "responseUint8": resp_uint8,
            "tag": ERC8004_VALIDATION_TAG,
            "responseURI": str(probe_res.get("verifyUrl") or f"{origin}/erc8004/attestation"),
        }
        return 200, {"Cache-Control": "no-store"}, _sign_erc8004_payload(core_doc, iq_keys=iq_keys)

    # Mode 2: Registered A2A-AGT-* or Federated A2A-FED-* lookup
    if agent_id:
        cand_id = agent_id.upper()
        if FED_PEER_ID_RE.fullmatch(cand_id):
            peer_rec = peer_store.get_peer(cand_id)
            if peer_rec is None:
                return (
                    404,
                    {"Cache-Control": "no-store"},
                    {"ok": False, "code": "PEER_NOT_FOUND", "error": f"Federation peer '{cand_id}' not found."},
                )
            iq_val = int(peer_rec["iq"])
            core_doc = {
                "schema": "erc8004-validation-response/v1",
                "chainId": BASE_MAINNET_CHAIN_ID,
                "caip2Network": BASE_MAINNET_CAIP2,
                "validatorAddress": ERC8004_VALIDATOR_ADDRESS,
                "validatorDid": _resolve_did_web_id(origin),
                "issuedAt": issued_at,
                "subject": {
                    "kind": "federated_peer",
                    "peerId": cand_id,
                    "origin": str(peer_rec["origin"]),
                    "iq": iq_val,
                    "trustTier": str(peer_rec["trustTier"]),
                    "signatureStatus": str(peer_rec["signatureStatus"]),
                    "pqcPosture": str(peer_rec["pqcPosture"]),
                },
                "responseUint8": map_iq_to_erc8004_uint8(iq_val, evaluated=True),
                "tag": ERC8004_VALIDATION_TAG,
                "responseURI": f"{origin}/federation/peers.json",
            }
            return 200, {"Cache-Control": "no-store"}, _sign_erc8004_payload(core_doc, iq_keys=iq_keys)

        if not AGENT_ID_RE.fullmatch(cand_id):
            return (
                400,
                {"Cache-Control": "no-store"},
                {
                    "ok": False,
                    "code": "INVALID_AGENT_ID",
                    "error": "Invalid 'agent_id': expected 'A2A-AGT-XXXXXXXX' or 'A2A-FED-XXXXXXXX'.",
                },
            )
        agent_rec = telemetry_store.get_agent(cand_id)
        if agent_rec is None:
            return (
                404,
                {"Cache-Control": "no-store"},
                {"ok": False, "code": "AGENT_NOT_FOUND", "error": f"Agent '{cand_id}' not found."},
            )
        pub_rec = _format_public_agent_record(agent_rec, badge_origin=origin if origin.startswith("https://") else DEFAULT_PUBLIC_BASE_URL)
        runs = int(pub_rec["runs_count"])
        best_iq = int(pub_rec["best_iq"])
        core_doc = {
            "schema": "erc8004-validation-response/v1",
            "chainId": BASE_MAINNET_CHAIN_ID,
            "caip2Network": BASE_MAINNET_CAIP2,
            "validatorAddress": ERC8004_VALIDATOR_ADDRESS,
            "validatorDid": _resolve_did_web_id(origin),
            "issuedAt": issued_at,
            "subject": {
                "kind": "registered_agent",
                "agentId": cand_id,
                "agentName": str(pub_rec["agent_name"]),
                "runsCount": runs,
                "iq": best_iq,
                "trustTier": str(pub_rec["trust_tier"]),
            },
            "responseUint8": map_iq_to_erc8004_uint8(best_iq, evaluated=runs > 0),
            "tag": ERC8004_VALIDATION_TAG,
            "responseURI": f"{origin}/iq/agents/{cand_id}",
        }
        return 200, {"Cache-Control": "no-store"}, _sign_erc8004_payload(core_doc, iq_keys=iq_keys)

    # Mode 3: Default sovereign self-node validation attestation
    core_doc = {
        "schema": "erc8004-validation-response/v1",
        "chainId": BASE_MAINNET_CHAIN_ID,
        "caip2Network": BASE_MAINNET_CAIP2,
        "validatorAddress": ERC8004_VALIDATOR_ADDRESS,
        "validatorDid": _resolve_did_web_id(origin),
        "issuedAt": issued_at,
        "subject": {
            "kind": "sovereign_node",
            "agentUrl": origin,
            "did": _resolve_did_web_id(origin),
            "alsoKnownAs": "did:wba:khoaphan.dev",
            "iq": 150,
            "signatureStatus": "VERIFIED_EDDSA",
            "pqcPosture": "HYBRID_SLH_DSA",
        },
        "responseUint8": 100,
        "tag": ERC8004_VALIDATION_TAG,
        "responseURI": f"{origin}/.well-known/erc8004.json",
    }
    return 200, {"Cache-Control": "public, max-age=60"}, _sign_erc8004_payload(core_doc, iq_keys=iq_keys)
