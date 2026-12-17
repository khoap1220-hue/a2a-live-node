"""Zero-dependency Python >= 3.10 `ThreadingHTTPServer` for `a2a-live-node`."""

from __future__ import annotations

import argparse
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .constants import DEFAULT_PUBLIC_BASE_URL, MAX_NOTARY_BODY_BYTES, MAX_REQUEST_BODY_BYTES, NODE_NAME, NODE_VERSION
from .jcs_jws import StrictJsonError, strict_json_loads
from .nomad_intel import build_intel_endpoints_map
from .protocol import A2ALiveNodeEngine
from .trust import build_trust_endpoints_map

CORS_HEADERS: dict[str, str] = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, If-None-Match, A2A-Version, X-A2A-Extensions, X-A2A-Tenant, X-A2A-Federation, PAYMENT-SIGNATURE, X-PAYMENT",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, A2A-Version, ETag",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
}

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$")


def _infer_request_origin(headers: dict[str, str], configured_base: str | None) -> str:
    if configured_base:
        return configured_base.rstrip("/")
    norm = {k.lower(): v for k, v in headers.items()}
    host = norm.get("host", "").strip()
    if host and _SAFE_HOST_RE.fullmatch(host):
        proto_raw = norm.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
        proto = proto_raw if proto_raw in ("http", "https") else ("http" if host.startswith(("127.0.0.1", "localhost")) else "https")
        return f"{proto}://{host}"
    return DEFAULT_PUBLIC_BASE_URL


def create_http_server(
    host: str = "0.0.0.0",
    port: int = 8080,
    *,
    public_base_url: str | None = None,
    engine: A2ALiveNodeEngine | None = None,
    telemetry_sqlite_path: str | Path | None = None,
    max_notary_receipts_per_ip_hour: int | None = None,
) -> ThreadingHTTPServer:
    """Create a thread-pooled HTTP server bound to `(host, port)`."""
    configured_base = (public_base_url or os.environ.get("A2A_PUBLIC_BASE_URL") or "").strip() or None
    seed_hex = os.environ.get("A2A_SIGNING_SEED_HEX", "").strip()
    seed32 = bytes.fromhex(seed_hex) if len(seed_hex) == 64 else None
    iq_seed_hex = (os.environ.get("IQ_SIGNING_SEED_HEX") or seed_hex).strip()
    iq_seed32 = bytes.fromhex(iq_seed_hex) if len(iq_seed_hex) == 64 else None
    eff_telemetry_path = telemetry_sqlite_path or os.environ.get("A2A_TELEMETRY_SQLITE_PATH", "").strip() or None

    node_engine = engine or A2ALiveNodeEngine(
        public_base_url=configured_base or DEFAULT_PUBLIC_BASE_URL,
        signing_seed32=seed32,
        iq_signing_seed32=iq_seed32,
        telemetry_sqlite_path=eff_telemetry_path,
        max_notary_receipts_per_ip_hour=max_notary_receipts_per_ip_hour,
    )

    class A2ARequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Silence noisy per-request stderr logs during tests and probes
            if os.environ.get("A2A_ACCESS_LOG") == "1":
                super().log_message(format, *args)

        def _header_dict(self) -> dict[str, str]:
            return {k: v for k, v in self.headers.items()}

        def _send_bytes(
            self,
            status: int,
            content_type: str,
            body: bytes,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for k, v in CORS_HEADERS.items():
                self.send_header(k, v)
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_bounded_body(self) -> bytes | None:
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                return b""
            try:
                length = int(raw_len)
            except ValueError:
                self._send_bytes(400, "application/json; charset=utf-8", b'{"error":"Invalid Content-Length"}')
                return None
            if length < 0 or length > MAX_REQUEST_BODY_BYTES:
                self._send_bytes(413, "application/json; charset=utf-8", b'{"error":"Payload Too Large"}')
                return None
            return self.rfile.read(length) if length > 0 else b""

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._send_bytes(204, "text/plain; charset=utf-8", b"")

        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path or "/"
            hdrs = self._header_dict()
            origin = _infer_request_origin(hdrs, configured_base)

            if path == "/.well-known/agent-card.json":
                node_engine.record_request_geo(hdrs, route_group="agent_card")
                card = node_engine.get_agent_card_v1(origin)
                body = json.dumps(card, ensure_ascii=False, indent=2).encode("utf-8")
                self._send_bytes(200, "application/json; charset=utf-8", body, {"Cache-Control": "public, max-age=300"})
                return

            if path == "/.well-known/agent.json":
                node_engine.record_request_geo(hdrs, route_group="agent_card")
                card = node_engine.get_agent_card_v03(origin)
                body = json.dumps(card, ensure_ascii=False, indent=2).encode("utf-8")
                self._send_bytes(200, "application/json; charset=utf-8", body, {"Cache-Control": "public, max-age=300"})
                return

            if path == "/.well-known/jwks.json":
                node_engine.record_request_geo(hdrs, route_group="agent_card")
                jwks = node_engine.get_jwks()
                body = json.dumps(jwks, ensure_ascii=False, indent=2).encode("utf-8")
                self._send_bytes(200, "application/json; charset=utf-8", body, {"Cache-Control": "public, max-age=3600"})
                return

            if path == "/.well-known/x402":
                status, extra, body = node_engine.handle_x402_well_known(base_url=origin)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/openapi.json":
                status, extra, body = node_engine.handle_openapi_json(base_url=origin)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/.well-known/did.json":
                status, extra, body = node_engine.handle_did_json(base_url=origin)
                self._send_bytes(status, "application/did+json; charset=utf-8", body, extra)
                return

            if path == "/.well-known/oasf-record.json":
                status, extra, body = node_engine.handle_oasf_record_json(base_url=origin)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/.well-known/erc8004.json":
                status, extra, body = node_engine.handle_erc8004_well_known(base_url=origin)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/erc8004/attestation":
                query_params = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                q_aid = (query_params.get("agent_id") or query_params.get("agentId") or [None])[0]
                q_sub = (query_params.get("subject_url") or query_params.get("subjectUrl") or [None])[0]
                status, extra, body = node_engine.handle_erc8004_attestation(
                    method="GET",
                    query_agent_id=q_aid,
                    query_subject_url=q_sub,
                    base_url=origin,
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/federation/peers.json":
                status, extra, body = node_engine.handle_federation_peers_get(base_url=origin, headers=hdrs)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path.startswith("/federation/peers/") and path.endswith("/badge.svg"):
                pid = path[len("/federation/peers/") : -len("/badge.svg")].strip("/")
                if pid and "/" not in pid:
                    status, extra, svg_body = node_engine.handle_federation_peer_badge_svg(pid)
                    self._send_bytes(status, "image/svg+xml; charset=utf-8", svg_body, extra)
                    return

            if path in ("/health", "/healthz"):
                health = node_engine.get_health(origin)
                body = json.dumps(health, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self._send_bytes(200, "application/json; charset=utf-8", body, {"Cache-Control": "no-store"})
                return

            if path in ("/", "/a2a"):
                node_engine.record_request_geo(hdrs, route_group="a2a_rpc")
                info = {
                    "node": NODE_NAME,
                    "version": NODE_VERSION,
                    "agentCardUrl": f"{origin}/.well-known/agent-card.json",
                    "jwksUrl": f"{origin}/.well-known/jwks.json",
                    "jsonRpcEndpoint": f"{origin}/a2a",
                    "x402AuditEndpoint": f"{origin}/x402/audit",
                    "x402SignalsVerifyEndpoint": f"{origin}/x402/signals/verify",
                    "x402BazaarEndpoint": f"{origin}/x402/bazaar",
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
                    "healthUrl": f"{origin}/health",
                }
                body = json.dumps(info, ensure_ascii=False, indent=2).encode("utf-8")
                self._send_bytes(200, "application/json; charset=utf-8", body)
                return

            if path == "/intel/bulletin":
                status, extra, body = node_engine.handle_intel_bulletin_http(headers=hdrs, base_url=origin)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/intel/nomads":
                query_params = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                limit = query_params.get("limit", [None])[0]
                status, extra, body = node_engine.handle_intel_nomads_http(headers=hdrs, limit=limit)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/signals/feed.json":
                status, extra, body = node_engine.handle_signals_feed_get(headers=hdrs)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/iq/badge.svg":
                query_params = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                jws_token = query_params.get("jws", [""])[0]
                status, extra, svg_body = node_engine.handle_iq_badge_svg(jws_token, headers=hdrs)
                self._send_bytes(status, "image/svg+xml; charset=utf-8", svg_body, extra)
                return

            if path == "/iq/telemetry/summary":
                query_params = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                mode = query_params.get("mode", [None])[0]
                limit = query_params.get("limit", [None])[0]
                status, extra, body = node_engine.handle_iq_telemetry_summary(mode=mode, limit=limit, headers=hdrs)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/iq/leaderboard":
                query_params = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                mode = query_params.get("mode", [None])[0]
                limit = query_params.get("limit", [None])[0]
                status, extra, body = node_engine.handle_iq_leaderboard(mode=mode, limit=limit, headers=hdrs)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/iq/agents":
                query_params = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                framework = query_params.get("framework", [None])[0]
                eval_only = query_params.get("evaluated_only", [None])[0]
                limit = query_params.get("limit", [None])[0]
                status, extra, body = node_engine.handle_iq_agents_list(
                    framework=framework,
                    evaluated_only=eval_only,
                    limit=limit,
                    base_url=origin,
                    headers=hdrs,
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path.startswith("/iq/agents/"):
                tail = path[len("/iq/agents/") :].strip("/")
                if tail.endswith("/badge.svg"):
                    aid = tail[: -len("/badge.svg")].strip("/")
                    status, extra, svg_body = node_engine.handle_iq_agent_badge_svg(aid, headers=hdrs)
                    self._send_bytes(status, "image/svg+xml; charset=utf-8", svg_body, extra)
                    return
                if tail and "/" not in tail:
                    status, extra, body = node_engine.handle_iq_agent_profile(tail, base_url=origin, headers=hdrs)
                    self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                    return

            if path == "/x402/bazaar":
                status, extra, body = node_engine.handle_x402_bazaar_discovery(base_url=origin, headers=hdrs)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/trust/score":
                qs = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                domain = (qs.get("domain") or [""])[0]
                status, payload = node_engine.trust_notary.get_trust_score(domain)
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send_bytes(status, "application/json; charset=utf-8", body, {"Cache-Control": "no-store"})
                return

            if path == "/trust/leaderboard":
                qs = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                raw_limit = (qs.get("limit") or [None])[0]
                parsed_limit: int | None = None
                if raw_limit is not None and raw_limit.strip():
                    try:
                        parsed_limit = int(raw_limit.strip())
                    except ValueError:
                        self._send_bytes(
                            400,
                            "application/json; charset=utf-8",
                            b'{"error":"INVALID_LIMIT"}',
                            {"Cache-Control": "no-store"},
                        )
                        return
                payload = node_engine.trust_notary.get_trust_leaderboard(limit=parsed_limit)
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send_bytes(200, "application/json; charset=utf-8", body, {"Cache-Control": "public, max-age=60"})
                return

            if path.startswith("/notary/receipt/"):
                raw_rid = path[len("/notary/receipt/") :]
                status, payload = node_engine.trust_notary.get_receipt(raw_rid)
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                cache_ctl = "public, max-age=300" if status == 200 else "no-store"
                self._send_bytes(status, "application/json; charset=utf-8", body, {"Cache-Control": cache_ctl})
                return

            if path == "/notary/chain":
                payload = node_engine.trust_notary.verify_chain_integrity()
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send_bytes(200, "application/json; charset=utf-8", body, {"Cache-Control": "no-store"})
                return

            if path == "/x402/audit":
                raw_qs = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                flat_qs = {k: vals[0] for k, vals in raw_qs.items() if vals}
                status, extra, body = node_engine.handle_x402_http(
                    method="GET",
                    headers=hdrs,
                    raw_body=b"",
                    base_url=origin,
                    query_params=flat_qs,
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/x402/testnet/audit":
                raw_qs = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                flat_qs = {k: vals[0] for k, vals in raw_qs.items() if vals}
                status, extra, body = node_engine.handle_x402_http(
                    method="GET",
                    headers=hdrs,
                    raw_body=b"",
                    base_url=origin,
                    query_params=flat_qs,
                    testnet=True,
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/x402/signals/verify":
                status, extra, body = node_engine.handle_x402_signals_verify_http(
                    method="GET",
                    headers=hdrs,
                    raw_body=b"",
                    base_url=origin,
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path.startswith("/tasks/"):
                status, ctype, extra, body = node_engine.handle_rest_request(
                    method="GET",
                    path=path,
                    raw_body=b"",
                    headers=hdrs,
                    base_url=origin,
                )
                self._send_bytes(status, ctype, body, extra)
                return

            self._send_bytes(404, "application/json; charset=utf-8", b'{"error":"Not Found"}')

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path or "/"
            hdrs = self._header_dict()
            origin = _infer_request_origin(hdrs, configured_base)
            if path == "/notary/receipt":
                raw_len = self.headers.get("Content-Length")
                if raw_len is not None:
                    try:
                        clen = int(raw_len)
                    except ValueError:
                        self._send_bytes(
                            400,
                            "application/json; charset=utf-8",
                            b'{"error":"Invalid Content-Length"}',
                            {"Cache-Control": "no-store"},
                        )
                        return
                    if clen < 0 or clen > MAX_NOTARY_BODY_BYTES:
                        err_body = json.dumps(
                            {"error": "PAYLOAD_TOO_LARGE", "max_bytes": MAX_NOTARY_BODY_BYTES},
                            separators=(",", ":"),
                        ).encode("utf-8")
                        self._send_bytes(413, "application/json; charset=utf-8", err_body, {"Cache-Control": "no-store"})
                        return
            raw_body = self._read_bounded_body()
            if raw_body is None:
                return

            if path in ("/", "/a2a"):
                status, ctype, body = node_engine.handle_jsonrpc_bytes(
                    raw_body,
                    headers=hdrs,
                    base_url=origin,
                )
                extra = {"Cache-Control": "no-cache"} if ctype.startswith("text/event-stream") else {"A2A-Version": "1.0"}
                self._send_bytes(status, ctype, body, extra)
                return

            if path == "/x402/audit":
                status, extra, body = node_engine.handle_x402_http(
                    method="POST",
                    headers=hdrs,
                    raw_body=raw_body,
                    base_url=origin,
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/x402/testnet/audit":
                status, extra, body = node_engine.handle_x402_http(
                    method="POST",
                    headers=hdrs,
                    raw_body=raw_body,
                    base_url=origin,
                    testnet=True,
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/x402/signals/verify":
                status, extra, body = node_engine.handle_x402_signals_verify_http(
                    method="POST",
                    headers=hdrs,
                    raw_body=raw_body,
                    base_url=origin,
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/notary/receipt":
                if len(raw_body) > MAX_NOTARY_BODY_BYTES:
                    err_body = json.dumps(
                        {"error": "PAYLOAD_TOO_LARGE", "max_bytes": MAX_NOTARY_BODY_BYTES},
                        separators=(",", ":"),
                    ).encode("utf-8")
                    self._send_bytes(413, "application/json; charset=utf-8", err_body, {"Cache-Control": "no-store"})
                    return
                norm_hdrs = {k.lower(): v for k, v in hdrs.items()}
                client_ip = (
                    norm_hdrs.get("cf-connecting-ip")
                    or norm_hdrs.get("x-forwarded-for")
                    or (self.client_address[0] if self.client_address else "unknown")
                )
                allowed, _ = node_engine.trust_notary.consume_rate_limit(client_ip)
                if not allowed:
                    rl_body = json.dumps(
                        {
                            "error": "NOTARY_RATE_LIMITED",
                            "limit_per_hour": node_engine.trust_notary.max_receipts_per_ip_hour,
                        },
                        separators=(",", ":"),
                    ).encode("utf-8")
                    self._send_bytes(
                        429,
                        "application/json; charset=utf-8",
                        rl_body,
                        {"Cache-Control": "no-store", "Retry-After": "3600"},
                    )
                    return
                try:
                    req_doc = strict_json_loads(raw_body)
                except StrictJsonError as exc:
                    err_body = json.dumps(
                        {"error": "INVALID_JSON", "code": exc.code, "detail": str(exc)},
                        ensure_ascii=False,
                    ).encode("utf-8")
                    self._send_bytes(400, "application/json; charset=utf-8", err_body, {"Cache-Control": "no-store"})
                    return
                status, payload = node_engine.trust_notary.notarize_receipt(req_doc)
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send_bytes(status, "application/json; charset=utf-8", body, {"Cache-Control": "no-store"})
                return

            if path == "/iq/agents/register":
                status, extra, body = node_engine.handle_iq_agent_register(raw_body, headers=hdrs, base_url=origin)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/iq/session/start":
                status, extra, body = node_engine.handle_iq_session_start(raw_body, headers=hdrs)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/iq/session/grade":
                status, extra, body = node_engine.handle_iq_session_grade(raw_body, headers=hdrs, base_url=origin)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/iq/probe-live":
                status, extra, body = node_engine.handle_iq_probe_live(raw_body, headers=hdrs, base_url=origin)
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/erc8004/attestation":
                status, extra, body = node_engine.handle_erc8004_attestation(
                    method="POST",
                    raw_body=raw_body,
                    base_url=origin,
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/federation/announce":
                status, extra, body = node_engine.handle_federation_announce(
                    raw_body,
                    headers=hdrs,
                    base_url=origin,
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/intel/join":
                status, extra, body = node_engine.handle_intel_join_http(
                    raw_body,
                    headers=hdrs,
                    base_url=origin,
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/intel/sightings":
                status, extra, body = node_engine.handle_intel_sightings_http(
                    raw_body,
                    headers=hdrs,
                    disable_live_url_probe=(os.environ.get("A2A_DISABLE_LIVE_URL_PROBE") == "1"),
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path == "/intel/bootstrap-scouts":
                status, extra, body = node_engine.handle_intel_bootstrap_scouts_http(
                    disable_live_fetch=(os.environ.get("A2A_DISABLE_LIVE_URL_PROBE") == "1"),
                    trigger="bootstrap_http",
                    enforce_cooldown=True,
                )
                self._send_bytes(status, "application/json; charset=utf-8", body, extra)
                return

            if path in ("/message:send", "/message:stream") or path.startswith("/tasks/"):
                status, ctype, extra, body = node_engine.handle_rest_request(
                    method="POST",
                    path=path,
                    raw_body=raw_body,
                    headers=hdrs,
                    base_url=origin,
                )
                self._send_bytes(status, ctype, body, extra)
                return

            self._send_bytes(404, "application/json; charset=utf-8", b'{"error":"Not Found"}')

    httpd = ThreadingHTTPServer((host, port), A2ARequestHandler)
    httpd.daemon_threads = True
    httpd.a2a_engine = node_engine  # type: ignore[attr-defined]
    return httpd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{NODE_NAME} v{NODE_VERSION}")
    parser.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    parser.add_argument("--public-base-url", default=os.environ.get("A2A_PUBLIC_BASE_URL", ""))
    args = parser.parse_args(argv)

    server = create_http_server(
        host=args.host,
        port=args.port,
        public_base_url=args.public_base_url or None,
    )
    actual_host, actual_port = server.server_address[:2]
    print(f"{NODE_NAME} v{NODE_VERSION} listening on http://{actual_host}:{actual_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
