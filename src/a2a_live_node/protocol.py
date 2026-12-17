"""Dual-Version A2A v1.0.1 + v0.3 JSON-RPC 2.0 & HTTP+JSON Dispatcher + Bounded Tenant-Isolated TaskStore."""

from __future__ import annotations

import copy
import os
import secrets
import threading
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .constants import (
    AGENT_SKILLS,
    BASE_MAINNET_CAIP2,
    BASE_USDC_CONTRACT,
    DEFAULT_PUBLIC_BASE_URL,
    DOCUMENTATION_URL,
    FEDERATION_PEERS_CACHE_CONTROL,
    ICON_URL,
    JWKS_DOCUMENT,
    LIVE_NODE_SIGNING_KID,
    MAX_LEADERBOARD_ENTRIES,
    MAX_LRU_TASKS,
    MAX_NOTARY_RECEIPTS_PER_IP_HOUR,
    MAX_RECENT_TELEMETRY,
    NODE_DESCRIPTION,
    NODE_NAME,
    NODE_VERSION,
    PINNED_CARD_SIGNATURES,
    UNIFIED_CARD_DESCRIPTION,
    UNIFIED_CARD_EXTENSIONS,
    UNIFIED_CARD_NAME,
    UNIFIED_CARD_PROVIDER_ORG,
    UNIFIED_CARD_SECURITY_SCHEMES,
    UNIFIED_CARD_VERSION,
    UNIFIED_V1_CARD_SKILLS,
    PROTOCOL_VERSION_V03,
    PROTOCOL_VERSION_V1,
    PROVIDER_ORGANIZATION,
    PROVIDER_URL,
    SIGNAL_LIVE_CAPABILITIES,
    X402_AUDIT_PRICE_STR,
    X402_BASE_BUILDER_CODE,
    X402_ERC8021_SUFFIX_HEX,
    X402_PAY_TO_ADDRESS,
)
from .federation import (
    FederationPeerStore,
    announce_federation_peer,
    build_did_document,
    build_erc8004_registration,
    build_federation_peers_directory,
    build_oasf_record,
    build_openapi_spec,
    build_x402_well_known,
    handle_erc8004_attestation_request,
    render_federation_peer_badge_svg,
)
from .iq_engine import (
    HttpTransportFn,
    IQTelemetryStore,
    SSRFGuardError,
    build_iq_runtime_keys,
    extract_zero_pii_edge_geo,
    get_network_agent_profile,
    grade_iq_session,
    list_network_agents,
    parse_telemetry_query,
    probe_live_endpoints,
    register_network_agent,
    render_iq_badge_svg,
    render_network_agent_badge_svg,
    start_iq_session,
    validate_ssrf_public_https_url,
)
from .jcs_jws import StrictJsonError, b64url_encode, ed25519_sign, jcs_canonicalize, sign_agent_card, strict_json_loads
from .nomad_intel import (
    NomadIntelStore,
    WorkersAiRunnerFn,
    build_intel_endpoints_map,
    handle_intel_bulletin_get,
    handle_intel_join,
    handle_intel_nomads_get,
    handle_intel_sighting_post,
    run_founding_scouts_sweep,
)
from .skills import dispatch_skill_execution
from .trust import BehavioralTrustNotary, build_trust_endpoints_map
from .x402 import (
    ReplayNonceWAL,
    build_x402_bazaar_catalog,
    handle_x402_audit_request,
    handle_x402_signals_verify_request,
)

TERMINAL_V1_STATES = frozenset(
    {
        "TASK_STATE_COMPLETED",
        "TASK_STATE_CANCELED",
        "TASK_STATE_FAILED",
        "TASK_STATE_REJECTED",
    }
)

_V1_TO_V03_STATE = {
    "TASK_STATE_SUBMITTED": "submitted",
    "TASK_STATE_WORKING": "working",
    "TASK_STATE_INPUT_REQUIRED": "input-required",
    "TASK_STATE_AUTH_REQUIRED": "auth-required",
    "TASK_STATE_COMPLETED": "completed",
    "TASK_STATE_CANCELED": "canceled",
    "TASK_STATE_FAILED": "failed",
    "TASK_STATE_REJECTED": "rejected",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_csprng_id() -> str:
    return secrets.token_hex(16)


class A2ARpcError(Exception):
    """Structured A2A JSON-RPC 2.0 / REST protocol error."""

    def __init__(
        self,
        code: int,
        message: str,
        *,
        reason: str = "A2A_ERROR",
        http_status: int = 400,
        metadata: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.reason = reason
        self.http_status = http_status
        self.metadata = metadata or {}


def build_jsonrpc_error_obj(
    request_id: str | int | None,
    *,
    code: int,
    message: str,
    reason: str,
    metadata: dict[str, str] | None = None,
) -> dict[str, Any]:
    data_entry: dict[str, Any] = {
        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
        "reason": reason,
        "domain": "a2a-protocol.org",
    }
    if metadata:
        data_entry["metadata"] = {str(k): str(v) for k, v in metadata.items()}
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": code,
            "message": message,
            "data": [data_entry],
        },
    }


_HTTP_TO_A2A_GRPC_STATUS: dict[int, str] = {
    400: "INVALID_ARGUMENT",
    401: "UNAUTHENTICATED",
    403: "PERMISSION_DENIED",
    404: "NOT_FOUND",
    409: "FAILED_PRECONDITION",
    413: "INVALID_ARGUMENT",
    415: "INVALID_ARGUMENT",
    429: "RESOURCE_EXHAUSTED",
    500: "INTERNAL",
    501: "UNIMPLEMENTED",
    503: "UNAVAILABLE",
}


def _a2a_http_json_error_payload(
    http_status: int,
    message: str,
    *,
    reason: str = "INTERNAL_ERROR",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    info: dict[str, Any] = {
        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
        "reason": reason or "INTERNAL_ERROR",
        "domain": "a2a-protocol.org",
    }
    if metadata:
        info["metadata"] = {str(k): str(v) for k, v in metadata.items()}
    return {
        "error": {
            "code": int(http_status),
            "status": _HTTP_TO_A2A_GRPC_STATUS.get(int(http_status), "UNKNOWN"),
            "message": message,
            "details": [info],
        }
    }


class TaskStore:
    """Thread-safe bounded LRU TaskStore (`max_tasks=512`) isolated strictly by `(tenant, task_id)`."""

    def __init__(self, *, max_tasks: int = MAX_LRU_TASKS) -> None:
        self._lock = threading.RLock()
        self._max_tasks = max(1, int(max_tasks))
        self._store: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()

    def put(self, tenant: str, task: dict[str, Any]) -> dict[str, Any]:
        key = (tenant, task["id"])
        stored = copy.deepcopy(task)
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = stored
            while len(self._store) > self._max_tasks:
                self._store.popitem(last=False)
        return copy.deepcopy(stored)

    def get(self, tenant: str, task_id: str, *, history_length: int | None = None) -> dict[str, Any]:
        key = (tenant, task_id)
        with self._lock:
            if key not in self._store:
                raise A2ARpcError(
                    -32001,
                    f"Task not found: '{task_id}'",
                    reason="TASK_NOT_FOUND",
                    http_status=404,
                )
            self._store.move_to_end(key)
            task = copy.deepcopy(self._store[key])

        if history_length is not None and isinstance(task.get("history"), list):
            if history_length <= 0:
                task.pop("history", None)
            else:
                task["history"] = task["history"][-history_length:]
        return task

    def cancel(self, tenant: str, task_id: str) -> dict[str, Any]:
        key = (tenant, task_id)
        with self._lock:
            if key not in self._store:
                raise A2ARpcError(
                    -32001,
                    f"Task not found: '{task_id}'",
                    reason="TASK_NOT_FOUND",
                    http_status=404,
                )
            task = self._store[key]
            cur_state = task.get("status", {}).get("state", "")
            if cur_state in TERMINAL_V1_STATES:
                raise A2ARpcError(
                    -32002,
                    f"Task '{task_id}' cannot be canceled from terminal state '{cur_state}'",
                    reason="TASK_NOT_CANCELABLE",
                    http_status=409,
                    metadata={"state": str(cur_state)},
                )
            task["status"] = {
                "state": "TASK_STATE_CANCELED",
                "message": {
                    "messageId": new_csprng_id(),
                    "role": "ROLE_AGENT",
                    "parts": [{"text": f"Task '{task_id}' canceled by caller request."}],
                },
                "timestamp": utc_now_iso(),
            }
            self._store.move_to_end(key)
            return copy.deepcopy(task)

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._store)


def _convert_v1_part_to_v03(part: dict[str, Any]) -> dict[str, Any]:
    if "text" in part:
        return {"kind": "text", "text": part["text"]}
    if "data" in part:
        out: dict[str, Any] = {"kind": "data", "data": part["data"]}
        if "metadata" in part:
            out["metadata"] = part["metadata"]
        return out
    if "url" in part:
        return {
            "kind": "file",
            "file": {
                "uri": part["url"],
                **({"mimeType": part["mediaType"]} if "mediaType" in part else {}),
                **({"name": part["filename"]} if "filename" in part else {}),
            },
        }
    return {"kind": "text", "text": ""}


def _convert_v1_message_to_v03(msg: dict[str, Any]) -> dict[str, Any]:
    role_raw = msg.get("role", "ROLE_AGENT")
    role_v03 = "user" if role_raw in ("ROLE_USER", "user") else "agent"
    out: dict[str, Any] = {
        "kind": "message",
        "messageId": msg.get("messageId") or new_csprng_id(),
        "role": role_v03,
        "parts": [_convert_v1_part_to_v03(p) for p in msg.get("parts", [])],
    }
    if "taskId" in msg:
        out["taskId"] = msg["taskId"]
    if "contextId" in msg:
        out["contextId"] = msg["contextId"]
    return out


def convert_v1_task_to_v03(task_v1: dict[str, Any]) -> dict[str, Any]:
    """Convert canonical internal v1.0 Task into spec-valid A2A v0.3 Task."""
    status_v1 = task_v1.get("status", {})
    state_v03 = _V1_TO_V03_STATE.get(status_v1.get("state", "TASK_STATE_COMPLETED"), "completed")
    status_v03: dict[str, Any] = {
        "state": state_v03,
        "timestamp": status_v1.get("timestamp") or utc_now_iso(),
    }
    if isinstance(status_v1.get("message"), dict):
        status_v03["message"] = _convert_v1_message_to_v03(status_v1["message"])

    artifacts_v03: list[dict[str, Any]] = []
    for art in task_v1.get("artifacts", []):
        artifacts_v03.append(
            {
                "artifactId": art["artifactId"],
                "name": art.get("name", "result"),
                "description": art.get("description", ""),
                "parts": [_convert_v1_part_to_v03(p) for p in art.get("parts", [])],
            }
        )

    out: dict[str, Any] = {
        "kind": "task",
        "id": task_v1["id"],
        "contextId": task_v1["contextId"],
        "status": status_v03,
        "artifacts": artifacts_v03,
    }
    if isinstance(task_v1.get("history"), list):
        out["history"] = [_convert_v1_message_to_v03(m) for m in task_v1["history"]]
    return out


def _normalize_incoming_message(raw_msg: Any) -> tuple[dict[str, Any], str, Any]:
    """Validate incoming A2A `message` in BOTH v1.0 flat `{'text': ...}` and v0.3 `{'kind': 'text', ...}` shapes."""
    if not isinstance(raw_msg, dict):
        raise A2ARpcError(
            -32602,
            "Invalid params: 'message' must be a JSON object",
            reason="INVALID_PARAMS",
            metadata={"parseError": "message must be an object"},
        )

    parts = raw_msg.get("parts")
    if not isinstance(parts, list) or len(parts) == 0:
        raise A2ARpcError(
            -32602,
            "Invalid params: 'message.parts' must be a non-empty array",
            reason="INVALID_PARAMS",
            metadata={"parseError": "message.parts must be a non-empty list"},
        )

    role_raw = raw_msg.get("role", "ROLE_USER")
    if not isinstance(role_raw, str) or role_raw not in ("ROLE_USER", "ROLE_AGENT", "user", "agent"):
        raise A2ARpcError(
            -32602,
            f"Invalid params: unsupported message.role '{role_raw}'",
            reason="INVALID_PARAMS",
            metadata={"parseError": "invalid message.role"},
        )
    norm_role = "ROLE_USER" if role_raw in ("ROLE_USER", "user") else "ROLE_AGENT"

    msg_id = raw_msg.get("messageId")
    if msg_id is not None and (not isinstance(msg_id, str) or not msg_id.strip()):
        raise A2ARpcError(
            -32602,
            "Invalid params: 'message.messageId' must be a non-empty string when provided",
            reason="INVALID_PARAMS",
        )
    eff_msg_id = msg_id.strip() if isinstance(msg_id, str) and msg_id.strip() else new_csprng_id()

    v1_parts: list[dict[str, Any]] = []
    text_chunks: list[str] = []
    first_data: Any = None

    for idx, part in enumerate(parts):
        if not isinstance(part, dict):
            raise A2ARpcError(
                -32602,
                f"Invalid params: message.parts[{idx}] must be an object",
                reason="INVALID_PARAMS",
            )
        kind = part.get("kind")
        if "text" in part:
            if not isinstance(part["text"], str):
                raise A2ARpcError(
                    -32602,
                    f"Invalid params: message.parts[{idx}].text must be a string",
                    reason="INVALID_PARAMS",
                )
            v1_parts.append({"text": part["text"]})
            text_chunks.append(part["text"])
        elif "data" in part:
            v1_parts.append({"data": part["data"], "mediaType": "application/json"})
            if first_data is None:
                first_data = part["data"]
        elif kind == "file" and isinstance(part.get("file"), dict):
            fobj = part["file"]
            uri = fobj.get("uri") or ""
            if isinstance(uri, str) and uri:
                v1_parts.append({"url": uri})
                text_chunks.append(uri)
            elif isinstance(fobj.get("bytes"), str):
                v1_parts.append({"raw": fobj["bytes"]})
            else:
                raise A2ARpcError(-32602, f"Invalid file part at index {idx}", reason="INVALID_PARAMS")
        elif "url" in part and isinstance(part["url"], str):
            v1_parts.append({"url": part["url"]})
            text_chunks.append(part["url"])
        elif "raw" in part and isinstance(part["raw"], str):
            v1_parts.append({"raw": part["raw"]})
        else:
            raise A2ARpcError(
                -32602,
                f"Invalid params: message.parts[{idx}] must contain 'text', 'data', 'url', or 'raw'",
                reason="INVALID_PARAMS",
            )

    norm_msg: dict[str, Any] = {
        "messageId": eff_msg_id,
        "role": norm_role,
        "parts": v1_parts,
    }
    if isinstance(raw_msg.get("contextId"), str) and raw_msg["contextId"].strip():
        norm_msg["contextId"] = raw_msg["contextId"].strip()
    if isinstance(raw_msg.get("taskId"), str) and raw_msg["taskId"].strip():
        norm_msg["taskId"] = raw_msg["taskId"].strip()
    if isinstance(raw_msg.get("metadata"), dict):
        norm_msg["metadata"] = raw_msg["metadata"]

    combined_text = "\n".join(text_chunks).strip()
    return norm_msg, combined_text, first_data


def build_v1_agent_card(
    base_url: str,
    *,
    signing_seed32: bytes | None = None,
    signing_kid: str = LIVE_NODE_SIGNING_KID,
) -> dict[str, Any]:
    """Construct unified Dual-Hybrid A2A v1.0.1 AgentCard (`/.well-known/agent-card.json`)."""
    origin = base_url.rstrip("/")
    card: dict[str, Any] = {
        "capabilities": {
            "extendedAgentCard": False,
            "extensions": copy.deepcopy(UNIFIED_CARD_EXTENSIONS),
            "pushNotifications": False,
            "streaming": True,
        },
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/markdown"],
        "description": UNIFIED_CARD_DESCRIPTION,
        "documentationUrl": DOCUMENTATION_URL,
        "iconUrl": ICON_URL,
        "name": UNIFIED_CARD_NAME,
        "provider": {
            "organization": UNIFIED_CARD_PROVIDER_ORG,
            "url": f"{origin}/",
        },
        "securitySchemes": copy.deepcopy(UNIFIED_CARD_SECURITY_SCHEMES),
        "skills": copy.deepcopy(UNIFIED_V1_CARD_SKILLS),
        "supportedInterfaces": [
            {
                "protocolBinding": "HTTP+JSON",
                "protocolVersion": PROTOCOL_VERSION_V1,
                "url": origin,
            },
            {
                "protocolBinding": "JSONRPC",
                "protocolVersion": PROTOCOL_VERSION_V1,
                "url": f"{origin}/a2a",
            },
        ],
        "version": NODE_VERSION if signing_seed32 is not None else UNIFIED_CARD_VERSION,
    }

    if signing_seed32 is not None:
        card["signatures"] = [sign_agent_card(card, seed32=signing_seed32, kid=signing_kid)]
    elif origin in PINNED_CARD_SIGNATURES:
        card["signatures"] = copy.deepcopy(PINNED_CARD_SIGNATURES[origin])
    return card


def build_v03_agent_card(base_url: str) -> dict[str, Any]:
    """Construct backward-compatible A2A v0.3 AgentCard (`/.well-known/agent.json`)."""
    origin = base_url.rstrip("/")
    return {
        "name": NODE_NAME,
        "description": NODE_DESCRIPTION,
        "url": f"{origin}/a2a",
        "protocolVersion": PROTOCOL_VERSION_V03,
        "preferredTransport": "JSONRPC",
        "version": NODE_VERSION,
        "documentationUrl": DOCUMENTATION_URL,
        "iconUrl": ICON_URL,
        "provider": {
            "organization": PROVIDER_ORGANIZATION,
            "url": f"{origin}/",
        },
        "capabilities": {
            "streaming": True,
            "pushNotifications": False,
            "stateTransitionHistory": False,
        },
        "defaultInputModes": ["text/plain", "application/json"],
        "defaultOutputModes": ["text/markdown", "application/json"],
        "skills": copy.deepcopy(AGENT_SKILLS),
    }


class A2ALiveNodeEngine:
    """Stateless/LRU Dual-Protocol A2A v1.0.1 + v0.3 Engine + x402 v2 Base Mainnet Verifier."""

    def __init__(
        self,
        *,
        public_base_url: str = DEFAULT_PUBLIC_BASE_URL,
        max_tasks: int = MAX_LRU_TASKS,
        signing_seed32: bytes | None = None,
        iq_signing_seed32: bytes | None = None,
        nonce_sqlite_path: str | Path | None = None,
        telemetry_sqlite_path: str | Path | None = None,
        max_notary_receipts_per_ip_hour: int | None = None,
    ) -> None:
        self.public_base_url = public_base_url.rstrip("/")
        self.task_store = TaskStore(max_tasks=max_tasks)
        self.nonce_ledger = ReplayNonceWAL(sqlite_path=nonce_sqlite_path)
        eff_telemetry_path = telemetry_sqlite_path
        if eff_telemetry_path is None:
            env_tpath = os.environ.get("A2A_TELEMETRY_SQLITE_PATH", "").strip()
            eff_telemetry_path = env_tpath or None
        self.telemetry_store = IQTelemetryStore(sqlite_path=eff_telemetry_path)
        self.federation_store = FederationPeerStore(sqlite_path=eff_telemetry_path)
        self.nomad_intel_store = NomadIntelStore(sqlite_path=eff_telemetry_path)
        self._signing_seed32 = signing_seed32

        eff_iq_seed = iq_signing_seed32 or signing_seed32
        if eff_iq_seed is None:
            raw_hex = (
                os.environ.get("IQ_SIGNING_SEED_HEX")
                or os.environ.get("A2A_SIGNING_SEED_HEX")
                or ""
            ).strip()
            if len(raw_hex) == 64:
                eff_iq_seed = bytes.fromhex(raw_hex)
        self._iq_keys = build_iq_runtime_keys(eff_iq_seed)
        eff_notary_rl = (
            max_notary_receipts_per_ip_hour
            if max_notary_receipts_per_ip_hour is not None
            else MAX_NOTARY_RECEIPTS_PER_IP_HOUR
        )
        self.trust_notary = BehavioralTrustNotary(
            signing_seed32=self._iq_keys.seed32,
            signing_kid=self._iq_keys.kid,
            max_receipts_per_ip_hour=eff_notary_rl,
            key_persistence="ephemeral_dev" if self._iq_keys.is_ephemeral else "configured_secret",
            sqlite_path=eff_telemetry_path,
        )

    def resolve_tenant(self, params_tenant: Any, headers: dict[str, str]) -> str:
        if isinstance(params_tenant, str) and params_tenant.strip():
            return params_tenant.strip()[:128]
        norm = {k.lower(): v for k, v in headers.items()}
        hdr_tenant = norm.get("x-a2a-tenant", "").strip()
        if hdr_tenant:
            return hdr_tenant[:128]
        return "public"

    def get_agent_card_v1(self, base_url: str | None = None) -> dict[str, Any]:
        return build_v1_agent_card(
            base_url or self.public_base_url,
            signing_seed32=self._signing_seed32,
        )

    def get_agent_card_v03(self, base_url: str | None = None) -> dict[str, Any]:
        return build_v03_agent_card(base_url or self.public_base_url)

    def get_jwks(self) -> dict[str, Any]:
        doc = copy.deepcopy(JWKS_DOCUMENT)
        extra = self._iq_keys.extra_jwk_if_needed()
        if extra is not None:
            doc["keys"].append(extra)
        return doc

    def record_request_geo(
        self,
        headers: dict[str, str] | None,
        *,
        route_group: str,
        now_unix: int | None = None,
    ) -> None:
        if headers is None:
            return
        country, _ = extract_zero_pii_edge_geo(headers)
        norm_cont: str | None = None
        for k, v in headers.items():
            if isinstance(k, str) and k.lower() == "cf-ipcontinent" and isinstance(v, str):
                norm_cont = v
                break
        self.telemetry_store.record_edge_geo_hit(
            country=country,
            continent=norm_cont,
            route_group=route_group,
            now_unix=now_unix,
        )

    def get_health(self, base_url: str | None = None) -> dict[str, Any]:
        origin = (base_url or self.public_base_url).rstrip("/")
        geo = self.telemetry_store.build_geo_rollup()
        return {
            "status": "ok",
            "node": NODE_NAME,
            "version": NODE_VERSION,
            "nodeVersion": NODE_VERSION,
            "zero_pii": True,
            "protocols": ["A2A/1.0.1", "A2A/0.3.0", "x402/2.0", "A2A-IQ/2.0"],
            "activeTasks": self.task_store.size,
            "maxLruTasks": MAX_LRU_TASKS,
            "consumedX402Nonces": self.nonce_ledger.size,
            "iqSigningKid": self._iq_keys.kid,
            "notaryKeyPersistence": self.trust_notary.key_persistence,
            "iqTelemetryBackend": self.telemetry_store.storage_backend,
            "country_breakdown": geo["country_breakdown"],
            "region_breakdown": geo["region_breakdown"],
            "non_us_share_pct": geo["non_us_share_pct"],
            "iqEndpoints": {
                "agentRegister": f"{origin}/iq/agents/register",
                "agentDirectory": f"{origin}/iq/agents",
                "sessionStart": f"{origin}/iq/session/start",
                "sessionGrade": f"{origin}/iq/session/grade",
                "probeLive": f"{origin}/iq/probe-live",
                "badgeSvg": f"{origin}/iq/badge.svg",
                "telemetrySummary": f"{origin}/iq/telemetry/summary",
                "leaderboard": f"{origin}/iq/leaderboard",
            },
            "signalEndpoints": {
                "feedJson": f"{origin}/signals/feed.json",
                "rfqIntake": f"{origin}/signals/rfq",
                "inboxSummary": f"{origin}/signals/inbox-summary",
                "x402Verify": f"{origin}/x402/signals/verify",
            },
            "federationEndpoints": {
                "peersJson": f"{origin}/federation/peers.json",
                "announce": f"{origin}/federation/announce",
                "didJson": f"{origin}/.well-known/did.json",
                "oasfRecordJson": f"{origin}/.well-known/oasf-record.json",
                "erc8004Json": f"{origin}/.well-known/erc8004.json",
                "erc8004Attestation": f"{origin}/erc8004/attestation",
                "x402WellKnown": f"{origin}/.well-known/x402",
                "openApiJson": f"{origin}/openapi.json",
            },
            "intelEndpoints": build_intel_endpoints_map(origin),
            "trustEndpoints": build_trust_endpoints_map(origin),
            "x402": {
                "endpoint": f"{origin}/x402/audit",
                "signalsVerifyEndpoint": f"{origin}/x402/signals/verify",
                "bazaarDiscoveryUrl": f"{origin}/x402/bazaar",
                "network": BASE_MAINNET_CAIP2,
                "asset": BASE_USDC_CONTRACT,
                "payTo": X402_PAY_TO_ADDRESS,
                "amountMinorUnits": X402_AUDIT_PRICE_STR,
                "baseBuilderCode": X402_BASE_BUILDER_CODE,
                "erc8021SuffixHex": X402_ERC8021_SUFFIX_HEX,
            },
        }

    @staticmethod
    def _validate_push_webhook_params(params: dict[str, Any]) -> None:
        candidates: list[Any] = []
        if params.get("pushNotificationConfig") is not None:
            candidates.append(params.get("pushNotificationConfig"))
        cfg_obj = params.get("configuration")
        if isinstance(cfg_obj, dict) and cfg_obj.get("pushNotificationConfig") is not None:
            candidates.append(cfg_obj.get("pushNotificationConfig"))
        for cfg in candidates:
            if not isinstance(cfg, dict) or not isinstance(cfg.get("url"), str) or not cfg["url"].strip():
                raise A2ARpcError(
                    -32602,
                    "SSRF_BLOCKED_WEBHOOK_TARGET: pushNotificationConfig.url must be a valid public HTTPS URL.",
                    reason="SSRF_BLOCKED_WEBHOOK_TARGET",
                    http_status=400,
                    metadata={"code": "SSRF_BLOCKED_WEBHOOK_TARGET"},
                )
            try:
                validate_ssrf_public_https_url(cfg["url"])
            except SSRFGuardError as exc:
                raise A2ARpcError(
                    -32602,
                    f"SSRF_BLOCKED_WEBHOOK_TARGET: {exc}",
                    reason="SSRF_BLOCKED_WEBHOOK_TARGET",
                    http_status=400,
                    metadata={"code": "SSRF_BLOCKED_WEBHOOK_TARGET"},
                ) from exc

    def _execute_message_to_v1_task(
        self,
        *,
        params: dict[str, Any],
        tenant: str,
        base_url: str,
    ) -> dict[str, Any]:
        self._validate_push_webhook_params(params)
        norm_msg, combined_text, first_data = _normalize_incoming_message(params.get("message"))
        metadata = params.get("metadata") if isinstance(params.get("metadata"), dict) else {}
        msg_meta = norm_msg.get("metadata") if isinstance(norm_msg.get("metadata"), dict) else {}
        explicit_skill = metadata.get("skill") or msg_meta.get("skill")
        hold_open = bool(metadata.get("awaitInput") or msg_meta.get("awaitInput"))

        # Enforce server-generated CSPRNG IDs (D4 invariant: prevent client-chosen taskId IDOR collision)
        task_id = new_csprng_id()
        context_id = norm_msg.get("contextId") or new_csprng_id()
        norm_msg["contextId"] = context_id
        norm_msg["taskId"] = task_id

        ts = utc_now_iso()

        if hold_open:
            task_v1: dict[str, Any] = {
                "id": task_id,
                "contextId": context_id,
                "status": {
                    "state": "TASK_STATE_INPUT_REQUIRED",
                    "message": {
                        "messageId": new_csprng_id(),
                        "role": "ROLE_AGENT",
                        "parts": [{"text": "Task staged in TASK_STATE_INPUT_REQUIRED awaiting follow-up input or cancellation."}],
                    },
                    "timestamp": ts,
                },
                "artifacts": [],
                "history": [norm_msg],
            }
            return self.task_store.put(tenant, task_v1)

        skill_id, md_text, structured_data = dispatch_skill_execution(
            combined_text,
            data_payload=first_data,
            explicit_skill=explicit_skill if isinstance(explicit_skill, str) else None,
            base_url=base_url,
        )

        agent_reply_msg: dict[str, Any] = {
            "messageId": new_csprng_id(),
            "role": "ROLE_AGENT",
            "taskId": task_id,
            "contextId": context_id,
            "parts": [{"text": md_text}],
        }
        artifact: dict[str, Any] = {
            "artifactId": new_csprng_id(),
            "name": f"{skill_id}-report",
            "description": f"Deterministic output from skill '{skill_id}'",
            "parts": [
                {"text": md_text},
                {"data": structured_data, "mediaType": "application/json"},
            ],
        }
        task_v1 = {
            "id": task_id,
            "contextId": context_id,
            "status": {
                "state": "TASK_STATE_COMPLETED",
                "message": agent_reply_msg,
                "timestamp": ts,
            },
            "artifacts": [artifact],
            "history": [norm_msg, agent_reply_msg],
        }
        return self.task_store.put(tenant, task_v1)

    def handle_jsonrpc_bytes(
        self,
        raw_body: bytes,
        *,
        headers: dict[str, str],
        base_url: str | None = None,
    ) -> tuple[int, str, bytes]:
        """Process a raw JSON-RPC 2.0 POST body and return `(http_status, content_type, body_bytes)`."""
        eff_base = (base_url or self.public_base_url).rstrip("/")
        self.record_request_geo(headers, route_group="a2a_rpc")

        try:
            body = strict_json_loads(raw_body)
        except StrictJsonError as exc:
            # Attempt safe id extraction only if not root syntax error? Spec says null when parse/smuggle fails
            reason = "S4_REJECT_005" if exc.code == "S4-REJECT-005" else "JSON_PARSE_ERROR"
            err_obj = build_jsonrpc_error_obj(
                None,
                code=exc.rpc_code,
                message=str(exc),
                reason=reason,
                metadata={"code": exc.code},
            )
            return 200, "application/json; charset=utf-8", _dump_json_bytes(err_obj)

        if isinstance(body, list):
            err_obj = build_jsonrpc_error_obj(
                None,
                code=-32600,
                message="Invalid Request: JSON-RPC batch arrays are not supported",
                reason="INVALID_REQUEST",
            )
            return 200, "application/json; charset=utf-8", _dump_json_bytes(err_obj)

        if not isinstance(body, dict):
            err_obj = build_jsonrpc_error_obj(
                None,
                code=-32600,
                message="Invalid Request: JSON-RPC payload must be an object",
                reason="INVALID_REQUEST",
            )
            return 200, "application/json; charset=utf-8", _dump_json_bytes(err_obj)

        raw_id = body.get("id")
        if isinstance(raw_id, bool) or (raw_id is not None and not isinstance(raw_id, (str, int))):
            err_obj = build_jsonrpc_error_obj(
                None,
                code=-32600,
                message="Invalid Request: 'id' must be a string, integer, or null (boolean rejected)",
                reason="INVALID_REQUEST",
            )
            return 200, "application/json; charset=utf-8", _dump_json_bytes(err_obj)

        req_id: str | int | None = raw_id

        if body.get("jsonrpc") != "2.0" or "id" not in body:
            err_obj = build_jsonrpc_error_obj(
                req_id,
                code=-32600,
                message="Invalid Request: 'jsonrpc' must be '2.0' and 'id' must be present",
                reason="INVALID_REQUEST",
            )
            return 200, "application/json; charset=utf-8", _dump_json_bytes(err_obj)

        method = body.get("method")
        if not isinstance(method, str) or not method.strip():
            err_obj = build_jsonrpc_error_obj(
                req_id,
                code=-32600,
                message="Invalid Request: non-empty string 'method' is required",
                reason="INVALID_REQUEST",
            )
            return 200, "application/json; charset=utf-8", _dump_json_bytes(err_obj)

        params = body.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            err_obj = build_jsonrpc_error_obj(
                req_id,
                code=-32602,
                message="Invalid params: 'params' must be a JSON object",
                reason="INVALID_PARAMS",
                metadata={"parseError": "params must be an object"},
            )
            return 200, "application/json; charset=utf-8", _dump_json_bytes(err_obj)

        tenant = self.resolve_tenant(params.get("tenant"), headers)

        try:
            if method == "SendMessage":
                task_v1 = self._execute_message_to_v1_task(params=params, tenant=tenant, base_url=eff_base)
                resp = {"jsonrpc": "2.0", "id": req_id, "result": {"task": task_v1}}
                return 200, "application/json; charset=utf-8", _dump_json_bytes(resp)

            if method == "message/send":
                task_v1 = self._execute_message_to_v1_task(params=params, tenant=tenant, base_url=eff_base)
                resp = {"jsonrpc": "2.0", "id": req_id, "result": convert_v1_task_to_v03(task_v1)}
                return 200, "application/json; charset=utf-8", _dump_json_bytes(resp)

            if method in ("GetTask", "tasks/get"):
                task_id = self._extract_task_id(params)
                hist_len = self._extract_history_length(params)
                task_v1 = self.task_store.get(tenant, task_id, history_length=hist_len)
                res_obj = task_v1 if method == "GetTask" else convert_v1_task_to_v03(task_v1)
                return 200, "application/json; charset=utf-8", _dump_json_bytes({"jsonrpc": "2.0", "id": req_id, "result": res_obj})

            if method in ("CancelTask", "tasks/cancel"):
                task_id = self._extract_task_id(params)
                canceled_v1 = self.task_store.cancel(tenant, task_id)
                res_obj = canceled_v1 if method == "CancelTask" else convert_v1_task_to_v03(canceled_v1)
                return 200, "application/json; charset=utf-8", _dump_json_bytes({"jsonrpc": "2.0", "id": req_id, "result": res_obj})

            if method == "SendStreamingMessage":
                task_v1 = self._execute_message_to_v1_task(params=params, tenant=tenant, base_url=eff_base)
                sse_bytes = _build_v1_sse_frames(req_id, task_v1, wrap_jsonrpc=True)
                return 200, "text/event-stream; charset=utf-8", sse_bytes

            if method == "message/stream":
                task_v1 = self._execute_message_to_v1_task(params=params, tenant=tenant, base_url=eff_base)
                sse_bytes = _build_v03_sse_frames(req_id, task_v1)
                return 200, "text/event-stream; charset=utf-8", sse_bytes

            raise A2ARpcError(
                -32601,
                f"Method not found: '{method}'",
                reason="METHOD_NOT_FOUND",
                http_status=404,
            )
        except A2ARpcError as exc:
            err_obj = build_jsonrpc_error_obj(
                req_id,
                code=exc.code,
                message=exc.message,
                reason=exc.reason,
                metadata=exc.metadata,
            )
            return 200, "application/json; charset=utf-8", _dump_json_bytes(err_obj)

    def handle_rest_request(
        self,
        *,
        method: str,
        path: str,
        raw_body: bytes,
        headers: dict[str, str],
        base_url: str | None = None,
    ) -> tuple[int, str, dict[str, str], bytes]:
        """Handle A2A v1.0 HTTP+JSON REST routes (`/message:send`, `/message:stream`, `/tasks/{id}`, `/tasks/{id}:cancel`)."""
        eff_base = (base_url or self.public_base_url).rstrip("/")
        tenant = self.resolve_tenant(None, headers)

        try:
            if method == "POST" and path in ("/message:send", "/message:stream"):
                self.record_request_geo(headers, route_group="a2a_rpc")
                params = strict_json_loads(raw_body)
                if not isinstance(params, dict):
                    raise A2ARpcError(-32602, "Request body must be a JSON object", reason="INVALID_PARAMS")
                tenant = self.resolve_tenant(params.get("tenant"), headers)
                task_v1 = self._execute_message_to_v1_task(params=params, tenant=tenant, base_url=eff_base)
                if path == "/message:stream":
                    return 200, "text/event-stream; charset=utf-8", {"Cache-Control": "no-cache"}, _build_v1_sse_frames(None, task_v1, wrap_jsonrpc=False)
                return 200, "application/a2a+json; charset=utf-8", {}, _dump_json_bytes({"task": task_v1})

            if path.startswith("/tasks/"):
                tail = path[len("/tasks/") :]
                if method == "POST" and tail.endswith(":cancel"):
                    self.record_request_geo(headers, route_group="a2a_rpc")
                    task_id = tail[: -len(":cancel")].strip()
                    if not task_id:
                        raise A2ARpcError(-32602, "Missing task id", reason="INVALID_PARAMS")
                    canceled = self.task_store.cancel(tenant, task_id)
                    return 200, "application/a2a+json; charset=utf-8", {}, _dump_json_bytes(canceled)
                if method == "GET" and tail and ":" not in tail and "/" not in tail:
                    self.record_request_geo(headers, route_group="a2a_rpc")
                    task_v1 = self.task_store.get(tenant, tail.strip())
                    return 200, "application/a2a+json; charset=utf-8", {}, _dump_json_bytes(task_v1)

            return (
                404,
                "application/a2a+json; charset=utf-8",
                {},
                _dump_json_bytes(
                    _a2a_http_json_error_payload(
                        404,
                        f"Not found: {method} {path}",
                        reason="UNSUPPORTED_OPERATION",
                    )
                ),
            )
        except StrictJsonError as exc:
            reason = "S4_REJECT_005" if exc.code == "S4-REJECT-005" else "JSON_PARSE_ERROR"
            return (
                400,
                "application/a2a+json; charset=utf-8",
                {},
                _dump_json_bytes(
                    _a2a_http_json_error_payload(
                        400,
                        str(exc),
                        reason=reason,
                        metadata={"code": exc.code},
                    )
                ),
            )
        except A2ARpcError as exc:
            meta = dict(exc.metadata) if isinstance(exc.metadata, dict) else None
            if meta is None and path.startswith("/tasks/"):
                raw_tid = path[len("/tasks/") :].split(":", 1)[0].strip()
                if raw_tid and "/" not in raw_tid:
                    meta = {"taskId": raw_tid}
            return (
                exc.http_status,
                "application/a2a+json; charset=utf-8",
                {},
                _dump_json_bytes(
                    _a2a_http_json_error_payload(
                        exc.http_status,
                        exc.message,
                        reason=exc.reason or "INTERNAL_ERROR",
                        metadata=meta,
                    )
                ),
            )

    def handle_x402_http(
        self,
        *,
        method: str,
        headers: dict[str, str],
        raw_body: bytes,
        base_url: str | None = None,
        query_params: dict[str, str] | None = None,
        now_unix: int | None = None,
        testnet: bool = False,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        if not testnet:
            self.record_request_geo(headers, route_group="x402_bazaar", now_unix=now_unix)
        status, resp_headers, resp_body = handle_x402_audit_request(
            method=method,
            headers=headers,
            raw_body=raw_body,
            base_url=eff_base,
            nonce_ledger=self.nonce_ledger,
            query_params=query_params,
            now_unix=now_unix,
            testnet=testnet,
        )
        return status, resp_headers, _dump_json_bytes(resp_body)

    def handle_x402_signals_verify_http(
        self,
        *,
        method: str,
        headers: dict[str, str],
        raw_body: bytes,
        base_url: str | None = None,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        self.record_request_geo(headers, route_group="x402_bazaar", now_unix=now_unix)
        status, resp_headers, resp_body = handle_x402_signals_verify_request(
            method=method,
            headers=headers,
            raw_body=raw_body,
            base_url=eff_base,
            nonce_ledger=self.nonce_ledger,
            signing_seed32=self._iq_keys.seed32,
            signing_kid=self._iq_keys.kid,
            now_unix=now_unix,
        )
        return status, resp_headers, _dump_json_bytes(resp_body)

    def handle_signals_feed_get(
        self,
        *,
        headers: dict[str, str] | None = None,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        import hashlib
        import time

        now_sec = int(time.time()) if now_unix is None else int(now_unix)
        bucket_sec = (now_sec // 60) * 60
        generated_at = datetime.fromtimestamp(bucket_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        summary = self.telemetry_store.build_summary()
        active_countries = sum(1 for c in summary["country_breakdown"].keys() if c != "XX")
        feed_core: dict[str, Any] = {
            "schemaVersion": "a2a-signal-feed/v1.0",
            "nodeVersion": NODE_VERSION,
            "generatedAt": generated_at,
            "provider": {
                "name": "Khoa Phan Engineering",
                "agentCardUrl": "https://khoaphan.dev/.well-known/agent-card.json",
                "rpcUrl": "https://a2a-live-node.khoap1220.workers.dev/a2a",
                "pqcPosture": "QUANTUM_SAFE_HYBRID_ED25519_SLH_DSA_SHA2_128F",
            },
            "liveCapabilities": list(SIGNAL_LIVE_CAPABILITIES),
            "ecosystemPulse": {
                "iqSessionsGraded": summary["sessions_graded"],
                "edgeTotalRequests": summary["edge_geo_total_hits"],
                "activeCountries": active_countries,
                "inboundRfqSignalsCount": 0,
                "buyerIntentRepeatSpikes": 0,
            },
            "openServiceLanes": [
                {
                    "laneId": "starter-audit-webhook-slice",
                    "title": "Pay-on-Green-PR-Pass Starter Audit / Webhook SSRF & JCS Slice",
                    "fixedPriceUsd": 150,
                    "billingModel": "pay_on_green_pr_pass",
                    "turnaroundHours": 24,
                    "scopeType": "webhook-remediation",
                    "deliverables": [
                        "SSRF Public-HTTPS webhook guard + CVE-2026-90790/90819 remediation PR",
                        "RFC 8785 JCS + S4-REJECT-005 strict JSON-RPC validation test suite",
                    ],
                    "rfqEndpoint": "https://a2a-live-node.khoap1220.workers.dev/signals/rfq",
                    "communicationMode": "100% written async (GitHub Specs/PRs & Email — zero live meetings)",
                },
                {
                    "laneId": "full-72h-a2a-mcp-pqc-audit",
                    "title": "Full 72h A2A v1.0 / MCP / Post-Quantum FIPS-205 Security Audit",
                    "fixedPriceUsd": 450,
                    "billingModel": "fixed_scope_milestone",
                    "turnaroundHours": 72,
                    "scopeType": "security-audit",
                    "deliverables": [
                        "End-to-end A2A v1.0.1 AgentCard Ed25519 + NIST FIPS-205 SLH-DSA-SHA2-128f hybrid attestation",
                        "5-layer MCP tool-poisoning lockfile + multi-hop scope attenuation & x402 replay WAL hardening",
                    ],
                    "rfqEndpoint": "https://a2a-live-node.khoap1220.workers.dev/signals/rfq",
                    "communicationMode": "100% written async (GitHub Specs/PRs & Email — zero live meetings)",
                },
                {
                    "laneId": "utc7-whitelabel-sprint",
                    "title": "UTC+7 White-Label A2A / MCP / SecOps Engineering Sprint",
                    "fixedPriceUsd": 900,
                    "billingModel": "fixed_sprint_async",
                    "turnaroundHours": 48,
                    "timezone": "UTC+7",
                    "scopeType": "partnership",
                    "deliverables": [
                        "Clean-room Python / TypeScript / Cloudflare Edge A2A & MCP implementation",
                        "Deterministic pytest / Vitest regression coverage + zero-PII telemetry",
                    ],
                    "rfqEndpoint": "https://a2a-live-node.khoap1220.workers.dev/signals/rfq",
                    "communicationMode": "100% written async (GitHub Specs/PRs & Email — zero live meetings)",
                },
            ],
        }
        canonical_feed = jcs_canonicalize(feed_core).encode("utf-8")
        jcs_sha256 = hashlib.sha256(canonical_feed).hexdigest()
        sig_val = b64url_encode(ed25519_sign(self._iq_keys.seed32, canonical_feed))
        signed_feed = {
            **feed_core,
            "signature": {
                "alg": "EdDSA",
                "kid": self._iq_keys.kid,
                "jcsSha256": jcs_sha256,
                "value": sig_val,
            },
        }
        body_bytes = _dump_json_bytes(signed_feed)
        etag = f'"sha256-{hashlib.sha256(body_bytes).hexdigest()}"'
        inm = ""
        if isinstance(headers, dict):
            for k, v in headers.items():
                if isinstance(k, str) and k.lower() == "if-none-match" and isinstance(v, str):
                    inm = v.strip()
                    break
        if inm:
            bare_expected = etag.strip('"')
            for part in inm.split(","):
                tok = part.strip()
                if tok.startswith(("W/", "w/")):
                    tok = tok[2:].strip()
                tok = tok.strip('"')
                if tok == "*" or tok == bare_expected:
                    return 304, {"ETag": etag, "Cache-Control": "public, max-age=60, must-revalidate"}, b""
        return 200, {"ETag": etag, "Cache-Control": "public, max-age=60, must-revalidate"}, body_bytes

    def handle_x402_bazaar_discovery(
        self,
        *,
        base_url: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        self.record_request_geo(headers, route_group="x402_bazaar")
        catalog = build_x402_bazaar_catalog(base_url=eff_base)
        return 200, {"Cache-Control": "public, max-age=300"}, _dump_json_bytes(catalog)

    @staticmethod
    def _extract_user_agent(headers: dict[str, str] | None) -> str | None:
        if not isinstance(headers, dict):
            return None
        for k, v in headers.items():
            if isinstance(k, str) and k.lower() == "user-agent" and isinstance(v, str):
                return v
        return None

    @staticmethod
    def _extract_auth_header(headers: dict[str, str] | None) -> str | None:
        if not isinstance(headers, dict):
            return None
        for k, v in headers.items():
            if isinstance(k, str) and k.lower() == "authorization" and isinstance(v, str):
                return v
        return None

    def _extract_rate_bucket(self, headers: dict[str, str] | None) -> str:
        import hashlib
        import hmac

        hdrs = headers if isinstance(headers, dict) else {}
        low = {k.lower(): str(v) for k, v in hdrs.items() if isinstance(k, str) and isinstance(v, str)}
        transient_ip = (
            low.get("cf-connecting-ip")
            or low.get("x-forwarded-for", "").split(",")[0].strip()
            or low.get("x-real-ip")
            or "local"
        )
        country = low.get("cf-ipcountry", "XX")[:4]
        ua = low.get("user-agent", "")[:64]
        raw_sig = f"reg-quota-v1|{transient_ip}|{country}|{ua}".encode("utf-8", errors="replace")
        return hmac.new(self._iq_keys.hmac_secret, raw_sig, hashlib.sha256).hexdigest()[:24]

    def handle_iq_session_start(
        self,
        raw_body: bytes,
        *,
        headers: dict[str, str] | None = None,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        req_obj: dict[str, Any] = {}
        if raw_body and raw_body.strip():
            try:
                parsed = strict_json_loads(raw_body)
            except StrictJsonError as exc:
                return (
                    400,
                    {"Cache-Control": "no-store"},
                    _dump_json_bytes({"ok": False, "code": exc.code, "error": str(exc)}),
                )
            if not isinstance(parsed, dict):
                return (
                    400,
                    {"Cache-Control": "no-store"},
                    _dump_json_bytes({"ok": False, "error": "Request body must be a JSON object."}),
                )
            req_obj = parsed
        status, resp_obj = start_iq_session(
            req_obj,
            keys=self._iq_keys,
            now_unix=now_unix,
            user_agent=self._extract_user_agent(headers),
            telemetry_store=self.telemetry_store,
        )
        if status == 200:
            self.record_request_geo(headers, route_group="iq_arena", now_unix=now_unix)
        return status, {"Cache-Control": "no-store"}, _dump_json_bytes(resp_obj)

    def handle_iq_session_grade(
        self,
        raw_body: bytes,
        *,
        headers: dict[str, str] | None = None,
        base_url: str | None = None,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        try:
            parsed = strict_json_loads(raw_body)
        except StrictJsonError as exc:
            return (
                400,
                {"Cache-Control": "no-store"},
                _dump_json_bytes({"ok": False, "code": exc.code, "error": str(exc)}),
            )
        if not isinstance(parsed, dict):
            return (
                400,
                {"Cache-Control": "no-store"},
                _dump_json_bytes({"ok": False, "error": "Request body must be a JSON object."}),
            )
        eff_base = (base_url or self.public_base_url).rstrip("/")
        status, resp_obj = grade_iq_session(
            parsed,
            keys=self._iq_keys,
            base_url=eff_base,
            now_unix=now_unix,
            user_agent=self._extract_user_agent(headers),
            auth_header=self._extract_auth_header(headers),
            rate_bucket=self._extract_rate_bucket(headers),
            telemetry_store=self.telemetry_store,
        )
        if status == 200:
            self.record_request_geo(headers, route_group="iq_arena", now_unix=now_unix)
        return status, {"Cache-Control": "no-store"}, _dump_json_bytes(resp_obj)

    def handle_iq_agent_register(
        self,
        raw_body: bytes,
        *,
        headers: dict[str, str] | None = None,
        base_url: str | None = None,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        try:
            parsed = strict_json_loads(raw_body)
        except StrictJsonError as exc:
            return (
                400,
                {"Cache-Control": "no-store"},
                _dump_json_bytes({"ok": False, "code": exc.code, "error": str(exc)}),
            )
        if not isinstance(parsed, dict):
            return (
                400,
                {"Cache-Control": "no-store"},
                _dump_json_bytes({"ok": False, "error": "Request body must be a JSON object."}),
            )
        eff_base = (base_url or self.public_base_url).rstrip("/")
        status, resp_obj = register_network_agent(
            parsed,
            keys=self._iq_keys,
            base_url=eff_base,
            now_unix=now_unix,
            user_agent=self._extract_user_agent(headers),
            auth_header=self._extract_auth_header(headers),
            rate_bucket=self._extract_rate_bucket(headers),
            telemetry_store=self.telemetry_store,
        )
        if status in (200, 201):
            self.record_request_geo(headers, route_group="iq_arena", now_unix=now_unix)
        return status, {"Cache-Control": "no-store"}, _dump_json_bytes(resp_obj)

    def handle_iq_agents_list(
        self,
        *,
        framework: str | None = None,
        evaluated_only: str | bool | None = None,
        limit: str | int | None = None,
        base_url: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        status, resp_obj = list_network_agents(
            framework=framework,
            evaluated_only=evaluated_only,
            limit=limit,
            base_url=eff_base,
            telemetry_store=self.telemetry_store,
        )
        if status == 200:
            self.record_request_geo(headers, route_group="iq_arena")
        return status, {"Cache-Control": "no-store"}, _dump_json_bytes(resp_obj)

    def handle_iq_agent_profile(
        self,
        agent_id: str,
        *,
        base_url: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        status, resp_obj = get_network_agent_profile(
            agent_id,
            base_url=eff_base,
            telemetry_store=self.telemetry_store,
        )
        if status == 200:
            self.record_request_geo(headers, route_group="iq_arena")
        return status, {"Cache-Control": "no-store"}, _dump_json_bytes(resp_obj)

    def handle_iq_agent_badge_svg(
        self,
        agent_id: str,
        *,
        headers: dict[str, str] | None = None,  # noqa: ARG002
    ) -> tuple[int, dict[str, str], bytes]:
        return render_network_agent_badge_svg(agent_id, telemetry_store=self.telemetry_store)

    def handle_iq_probe_live(
        self,
        raw_body: bytes,
        *,
        headers: dict[str, str] | None = None,
        base_url: str | None = None,
        http_transport: HttpTransportFn | None = None,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        try:
            parsed = strict_json_loads(raw_body)
        except StrictJsonError as exc:
            return (
                400,
                {"Cache-Control": "no-store"},
                _dump_json_bytes({"ok": False, "code": exc.code, "error": str(exc)}),
            )
        if not isinstance(parsed, dict):
            return (
                400,
                {"Cache-Control": "no-store"},
                _dump_json_bytes({"ok": False, "error": "Request body must be a JSON object."}),
            )
        eff_base = (base_url or self.public_base_url).rstrip("/")
        status, resp_obj = probe_live_endpoints(
            parsed,
            keys=self._iq_keys,
            base_url=eff_base,
            http_transport=http_transport,
            now_unix=now_unix,
        )
        if status == 200:
            self.record_request_geo(headers, route_group="iq_arena", now_unix=now_unix)
        return status, {"Cache-Control": "no-store"}, _dump_json_bytes(resp_obj)

    def handle_iq_badge_svg(
        self,
        compact_jws: str | None,
        *,
        headers: dict[str, str] | None = None,  # noqa: ARG002
    ) -> tuple[int, dict[str, str], bytes]:
        _, extra_headers, svg_bytes = render_iq_badge_svg(compact_jws, self.get_jwks())
        return 200, extra_headers, svg_bytes

    def handle_x402_well_known(
        self,
        *,
        base_url: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        doc = build_x402_well_known(eff_base)
        return 200, {"Cache-Control": "public, max-age=300"}, _dump_json_bytes(doc)

    def handle_openapi_json(
        self,
        *,
        base_url: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        doc = build_openapi_spec(eff_base)
        return 200, {"Cache-Control": "public, max-age=300"}, _dump_json_bytes(doc)

    def handle_did_json(
        self,
        *,
        base_url: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        doc = build_did_document(eff_base, iq_keys=self._iq_keys)
        return 200, {"Cache-Control": "public, max-age=300"}, _dump_json_bytes(doc)

    def handle_oasf_record_json(
        self,
        *,
        base_url: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        card_v1 = self.get_agent_card_v1(eff_base)
        doc = build_oasf_record(eff_base, agent_card_v1=card_v1)
        return 200, {"Cache-Control": "public, max-age=300"}, _dump_json_bytes(doc)

    def handle_erc8004_well_known(
        self,
        *,
        base_url: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        doc = build_erc8004_registration(eff_base)
        return 200, {"Cache-Control": "public, max-age=300"}, _dump_json_bytes(doc)

    def handle_erc8004_attestation(
        self,
        *,
        method: str = "GET",
        raw_body: bytes = b"",
        query_agent_id: str | None = None,
        query_subject_url: str | None = None,
        base_url: str | None = None,
        http_transport: HttpTransportFn | None = None,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        status, extra, doc = handle_erc8004_attestation_request(
            method=method,
            raw_body=raw_body,
            query_agent_id=query_agent_id,
            query_subject_url=query_subject_url,
            base_url=eff_base,
            iq_keys=self._iq_keys,
            telemetry_store=self.telemetry_store,
            peer_store=self.federation_store,
            http_transport=http_transport,
            now_unix=now_unix,
        )
        return status, extra, _dump_json_bytes(doc)

    def handle_federation_announce(
        self,
        raw_body: bytes,
        *,
        headers: dict[str, str] | None = None,
        base_url: str | None = None,
        http_transport: HttpTransportFn | None = None,
        allow_self_worker: bool = False,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        status, extra, doc = announce_federation_peer(
            raw_body,
            headers=headers,
            base_url=eff_base,
            iq_keys=self._iq_keys,
            peer_store=self.federation_store,
            http_transport=http_transport,
            allow_self_worker=allow_self_worker,
            now_unix=now_unix,
        )
        return status, extra, _dump_json_bytes(doc)

    def handle_federation_peers_get(
        self,
        *,
        base_url: str | None = None,
        headers: dict[str, str] | None = None,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        import hashlib

        eff_base = (base_url or self.public_base_url).rstrip("/")
        doc = build_federation_peers_directory(
            base_url=eff_base,
            iq_keys=self._iq_keys,
            peer_store=self.federation_store,
            now_unix=now_unix,
        )
        body_bytes = _dump_json_bytes(doc)
        etag = f'"sha256-{hashlib.sha256(body_bytes).hexdigest()}"'
        inm = ""
        if isinstance(headers, dict):
            for k, v in headers.items():
                if isinstance(k, str) and k.lower() == "if-none-match" and isinstance(v, str):
                    inm = v.strip()
                    break
        if inm:
            bare_expected = etag.strip('"')
            for part in inm.split(","):
                tok = part.strip()
                if tok.startswith(("W/", "w/")):
                    tok = tok[2:].strip()
                tok = tok.strip('"')
                if tok == "*" or tok == bare_expected:
                    return 304, {"ETag": etag, "Cache-Control": FEDERATION_PEERS_CACHE_CONTROL}, b""
        return 200, {"ETag": etag, "Cache-Control": FEDERATION_PEERS_CACHE_CONTROL}, body_bytes

    def handle_federation_peer_badge_svg(
        self,
        peer_id: str,
    ) -> tuple[int, dict[str, str], bytes]:
        return render_federation_peer_badge_svg(peer_id, peer_store=self.federation_store)

    def handle_iq_telemetry_summary(
        self,
        *,
        mode: str | None = None,
        limit: str | int | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        try:
            mode_filter, eff_limit = parse_telemetry_query(
                mode,
                limit,
                default_limit=MAX_RECENT_TELEMETRY,
                max_limit=MAX_RECENT_TELEMETRY,
            )
        except ValueError as exc:
            return 400, {"Cache-Control": "no-store"}, _dump_json_bytes({"ok": False, "error": str(exc)})
        self.record_request_geo(headers, route_group="iq_arena")
        payload = self.telemetry_store.build_summary(mode_filter=mode_filter, limit=eff_limit)
        return 200, {"Cache-Control": "no-store"}, _dump_json_bytes(payload)

    def handle_iq_leaderboard(
        self,
        *,
        mode: str | None = None,
        limit: str | int | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        try:
            mode_filter, eff_limit = parse_telemetry_query(
                mode,
                limit,
                default_limit=MAX_LEADERBOARD_ENTRIES,
                max_limit=MAX_LEADERBOARD_ENTRIES,
            )
        except ValueError as exc:
            return 400, {"Cache-Control": "no-store"}, _dump_json_bytes({"ok": False, "error": str(exc)})
        self.record_request_geo(headers, route_group="iq_arena")
        payload = self.telemetry_store.build_leaderboard(mode_filter=mode_filter, limit=eff_limit)
        return 200, {"Cache-Control": "no-store"}, _dump_json_bytes(payload)

    def handle_intel_join_http(
        self,
        raw_body: bytes,
        *,
        headers: dict[str, str] | None = None,
        base_url: str | None = None,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        status, extra, doc = handle_intel_join(
            raw_body,
            headers=headers,
            base_url=eff_base,
            iq_keys=self._iq_keys,
            store=self.nomad_intel_store,
            now_unix=now_unix,
        )
        return status, extra, _dump_json_bytes(doc)

    def handle_intel_sightings_http(
        self,
        raw_body: bytes,
        *,
        headers: dict[str, str] | None = None,
        ai_runner: WorkersAiRunnerFn | None = None,
        http_transport: HttpTransportFn | None = None,
        disable_live_url_probe: bool = False,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        status, extra, doc = handle_intel_sighting_post(
            raw_body,
            headers=headers,
            iq_keys=self._iq_keys,
            store=self.nomad_intel_store,
            ai_runner=ai_runner,
            http_transport=http_transport,
            disable_live_url_probe=disable_live_url_probe,
            now_unix=now_unix,
        )
        return status, extra, _dump_json_bytes(doc)

    def handle_intel_bulletin_http(
        self,
        *,
        headers: dict[str, str] | None = None,
        base_url: str | None = None,
        signal_read_token: str | None = None,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        eff_base = (base_url or self.public_base_url).rstrip("/")
        return handle_intel_bulletin_get(
            headers=headers,
            base_url=eff_base,
            store=self.nomad_intel_store,
            signal_read_token=signal_read_token,
            now_unix=now_unix,
        )

    def handle_intel_nomads_http(
        self,
        *,
        headers: dict[str, str] | None = None,
        limit: str | int | None = None,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        return handle_intel_nomads_get(
            headers=headers,
            store=self.nomad_intel_store,
            limit=limit,
            now_unix=now_unix,
        )

    def handle_intel_bootstrap_scouts_http(
        self,
        *,
        ai_runner: WorkersAiRunnerFn | None = None,
        http_transport: HttpTransportFn | None = None,
        disable_live_fetch: bool = False,
        trigger: str = "bootstrap_http",
        enforce_cooldown: bool = True,
        now_unix: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        status, extra, doc = run_founding_scouts_sweep(
            store=self.nomad_intel_store,
            ai_runner=ai_runner,
            http_transport=http_transport,
            disable_live_fetch=disable_live_fetch,
            trigger=trigger,
            enforce_cooldown=enforce_cooldown,
            now_unix=now_unix,
        )
        return status, extra, _dump_json_bytes(doc)

    @staticmethod
    def _extract_task_id(params: dict[str, Any]) -> str:
        raw_tid = params.get("id")
        if raw_tid is None and isinstance(params.get("name"), str) and params["name"].startswith("tasks/"):
            raw_tid = params["name"].split("/", 1)[1]
        if not isinstance(raw_tid, str) or not raw_tid.strip():
            raise A2ARpcError(
                -32602,
                "Invalid params: non-empty string 'id' is required",
                reason="INVALID_PARAMS",
                metadata={"parseError": "id is required"},
            )
        return raw_tid.strip()

    @staticmethod
    def _extract_history_length(params: dict[str, Any]) -> int | None:
        hl = params.get("historyLength")
        if hl is None:
            return None
        if isinstance(hl, bool) or not isinstance(hl, int) or hl < 0:
            raise A2ARpcError(
                -32602,
                "Invalid params: 'historyLength' must be a non-negative integer",
                reason="INVALID_PARAMS",
            )
        return hl


def _dump_json_bytes(obj: Any) -> bytes:
    import json

    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _build_v1_sse_frames(req_id: str | int | None, task_v1: dict[str, Any], *, wrap_jsonrpc: bool) -> bytes:
    import json

    ts = task_v1["status"]["timestamp"]
    events: list[dict[str, Any]] = [
        {
            "statusUpdate": {
                "taskId": task_v1["id"],
                "contextId": task_v1["contextId"],
                "status": {
                    "state": "TASK_STATE_WORKING",
                    "timestamp": ts,
                },
            }
        },
    ]
    for art in task_v1.get("artifacts", []):
        events.append(
            {
                "artifactUpdate": {
                    "taskId": task_v1["id"],
                    "contextId": task_v1["contextId"],
                    "artifact": art,
                    "append": False,
                    "lastChunk": True,
                }
            }
        )
    events.append(
        {
            "statusUpdate": {
                "taskId": task_v1["id"],
                "contextId": task_v1["contextId"],
                "status": task_v1["status"],
            }
        }
    )

    chunks: list[str] = []
    for ev in events:
        payload = {"jsonrpc": "2.0", "id": req_id, "result": ev} if wrap_jsonrpc else ev
        chunks.append(f"data: {json.dumps(payload, ensure_ascii=False, separators=(',', ':'))}\n\n")
    return "".join(chunks).encode("utf-8")


def _build_v03_sse_frames(req_id: str | int | None, task_v1: dict[str, Any]) -> bytes:
    import json

    task_v03 = convert_v1_task_to_v03(task_v1)
    ts = task_v03["status"]["timestamp"]
    events: list[dict[str, Any]] = [
        {
            "kind": "status-update",
            "taskId": task_v03["id"],
            "contextId": task_v03["contextId"],
            "status": {"state": "working", "timestamp": ts},
            "final": False,
        }
    ]
    for art in task_v03.get("artifacts", []):
        events.append(
            {
                "kind": "artifact-update",
                "taskId": task_v03["id"],
                "contextId": task_v03["contextId"],
                "artifact": art,
                "append": False,
                "lastChunk": True,
            }
        )
    events.append(
        {
            "kind": "status-update",
            "taskId": task_v03["id"],
            "contextId": task_v03["contextId"],
            "status": task_v03["status"],
            "final": True,
        }
    )
    chunks = [
        f"data: {json.dumps({'jsonrpc': '2.0', 'id': req_id, 'result': ev}, ensure_ascii=False, separators=(',', ':'))}\n\n"
        for ev in events
    ]
    return "".join(chunks).encode("utf-8")
