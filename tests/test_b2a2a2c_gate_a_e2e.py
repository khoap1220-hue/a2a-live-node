"""Gate A End-to-End Cross-Product B2A2A2C Integration Tests.

Proves live HTTP/JSON/Ed25519 interoperability across all 3 decoupled products
without codebase merging:
  1. `a2a-live-node`   — Neutral Behavioral Trust Score (`GET /trust/score`) +
                         Ed25519 Proof-of-Fulfillment Notary (`POST /notary/receipt`, `GET /notary/chain`)
  2. `argonmesh-proxy` — Two-Way Mandate Firewall (`A2->C` Buyer Spend Cap & Trust Floor +
                         `B->A1` Seller Price Floor & Refund Cap)
  3. `argonmesh-gate`  — Offline deterministic Ed25519 verification (`verify_fulfillment_receipt`)
                         against `a2a-live-node`'s live `/.well-known/jwks.json`!
"""

from __future__ import annotations

import base64
import json
import pathlib
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest

NODE_SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(NODE_SRC) not in sys.path:
    sys.path.insert(0, str(NODE_SRC))

_PARENTS = pathlib.Path(__file__).resolve().parents
if len(_PARENTS) > 3:
    _WORKSPACE_ROOT = _PARENTS[3]
    for _rel in ("apps/argonmesh-proxy", "apps/argonmesh-gate"):
        _cand = _WORKSPACE_ROOT / _rel
        if _cand.is_dir() and str(_cand) not in sys.path:
            sys.path.insert(0, str(_cand))

from a2a_live_node.constants import (
    BASE_MAINNET_CAIP2,
    BASE_SEPOLIA_CAIP2,
    BASE_SEPOLIA_USDC_CONTRACT,
    BASE_USDC_CONTRACT,
    MAX_NOTARY_BODY_BYTES,
    MAX_NOTARY_RECEIPTS_PER_IP_HOUR,
    NODE_VERSION,
    X402_AUDIT_PRICE_STR,
    X402_PAY_TO_ADDRESS,
)
from a2a_live_node.protocol import A2ALiveNodeEngine
from a2a_live_node.server import create_http_server
from a2a_live_node.x402 import SECP256K1_HALF_N, build_x402_testnet_payment_required_response

try:
    from argonmesh_gate.cli import main as gate_cli_main
    from argonmesh_gate.receipts import compute_payload_sha256, verify_fulfillment_receipt
    from argonmesh_gate.x402_prober import probe_x402_endpoint
    from argonmesh_proxy.mandate import BuyerMandatePolicy, MandateFirewall, SellerMandatePolicy
    from argonmesh_proxy.policy import PolicyConfig
    from argonmesh_proxy.server import ArgonMeshProxyServer
    HAS_SIBLING_STACK = True
except ImportError:
    HAS_SIBLING_STACK = False
    gate_cli_main = None  # type: ignore[assignment]
    compute_payload_sha256 = None  # type: ignore[assignment]
    verify_fulfillment_receipt = None  # type: ignore[assignment]
    probe_x402_endpoint = None  # type: ignore[assignment]
    BuyerMandatePolicy = MandateFirewall = SellerMandatePolicy = PolicyConfig = ArgonMeshProxyServer = None  # type: ignore[assignment]

_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _x402_header(*, value: int, nonce_hex: str | None = None) -> str:
    now_ts = int(time.time())
    r_hex = f"{123456789:064x}"
    s_hex = f"{987654321:064x}"
    sig_hex = f"0x{r_hex}{s_hex}1b"
    assert int(s_hex, 16) <= SECP256K1_HALF_N
    payload_obj = {
        "x402Version": 2,
        "scheme": "exact",
        "network": BASE_MAINNET_CAIP2,
        "asset": BASE_USDC_CONTRACT,
        "payload": {
            "signature": sig_hex,
            "authorization": {
                "from": "0x1111111111111111111111111111111111111111",
                "to": X402_PAY_TO_ADDRESS,
                "value": str(value),
                "validAfter": "0",
                "validBefore": str(now_ts + 300),
                "nonce": nonce_hex or ("0x" + secrets.token_hex(32)),
            },
        },
    }
    return base64.b64encode(json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")).decode("ascii")


def _http_json_with_headers(
    url: str,
    *,
    method: str = "GET",
    body: dict | bytes | str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict]:
    if isinstance(body, bytes):
        raw: bytes | None = body
    elif isinstance(body, str):
        raw = body.encode("utf-8")
    elif body is not None:
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
    else:
        raw = None
    hdrs = {"Accept": "application/json", **(headers or {})}
    if raw is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=raw, headers=hdrs, method=method)
    try:
        with _DIRECT.open(req, timeout=8) as r:
            resp_hdrs = {k.lower(): v for k, v in r.headers.items()}
            return r.status, resp_hdrs, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        resp_hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return exc.code, resp_hdrs, json.loads(exc.read().decode("utf-8"))


def _http_json(url: str, *, method: str = "GET", body: dict | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    status, _, doc = _http_json_with_headers(url, method=method, body=body, headers=headers)
    return status, doc


@pytest.mark.skipif(not HAS_SIBLING_STACK, reason="Requires monorepo sibling argonmesh-proxy & argonmesh-gate")
def test_gate_a_full_b2a2a2c_cross_product_loop(tmp_path: pathlib.Path) -> None:
    notary_db = tmp_path / "notary_trust.sqlite"
    proxy_db = tmp_path / "proxy_mandate.sqlite"

    # 1. Start live `a2a-live-node` (A1 + Persistent SQLite WAL Behavioral Trust & Receipt Notary)
    node = create_http_server(
        host="127.0.0.1",
        port=0,
        public_base_url="http://127.0.0.1:8080",
        telemetry_sqlite_path=notary_db,
    )
    node_port = node.server_address[1]
    node_base = f"http://127.0.0.1:{node_port}"
    t_node = threading.Thread(target=node.serve_forever, daemon=True)
    t_node.start()

    # 2. Start live `argonmesh-proxy` (A2 Buyer Mandate Firewall w/ SQLite WAL + B->A1 Seller Firewall)
    fw = MandateFirewall(
        buyer_policy=BuyerMandatePolicy(
            max_tx_minor=50_000,       # $0.05 USDC ceiling per tx
            max_daily_minor=100_000,   # $0.10 USDC ceiling per day
            allowed_networks=(BASE_MAINNET_CAIP2,),
            min_trust_score=70,
        ),
        seller_policy=SellerMandatePolicy(
            default_min_price_minor=20_000,
            sku_min_price_minor={"x402.audit": 20_000},
            max_auto_refund_minor=20_000,
            max_discount_bps=1000,
        ),
        state_sqlite_path=proxy_db,
    )
    proxy = ArgonMeshProxyServer(
        ("127.0.0.1", 0),
        PolicyConfig(
            upstream_url=node_base,
            allow_private_upstream=True,
            require_agent_card_sig=False,
            block_injections=True,
        ),
        mandate_firewall=fw,
        allow_client_trust_header=True,
    )
    proxy_port = proxy.server_address[1]
    proxy_base = f"http://127.0.0.1:{proxy_port}"
    t_proxy = threading.Thread(target=proxy.serve_forever, daemon=True)
    t_proxy.start()

    try:
        # Step A: Unknown shady domain scores 25 (BLOCK) -> proxy blocks A2 payment!
        st_unk, trust_unk = _http_json(f"{node_base}/trust/score?domain=unknown-shady.example")
        assert st_unk == 200
        assert trust_unk["score"] == 25
        assert trust_unk["verdict"] == "BLOCK"

        st_blk_trust, body_blk_trust = _http_json(
            f"{proxy_base}/x402/audit",
            method="POST",
            body={"target": "https://argonmesh.com"},
            headers={
                "PAYMENT-SIGNATURE": _x402_header(value=20_000),
                "X-ArgonMesh-Trust-Score": str(trust_unk["score"]),
            },
        )
        assert st_blk_trust == 403
        assert body_blk_trust["reason"] == "MANDATE_TRUST_SCORE_BELOW_FLOOR"

        # Step B: Verified conformance seller (`a2a-live-node.khoap1220.workers.dev`) scores 80 (ALLOW)
        st_ok_t, trust_ok = _http_json(f"{node_base}/trust/score?domain=a2a-live-node.khoap1220.workers.dev")
        assert st_ok_t == 200
        assert trust_ok["score"] == 80
        assert trust_ok["verdict"] == "ALLOW"
        assert trust_ok["conformance_verified"] is True

        # Step C: Runaway $1.00 AI spend blocked BEFORE reaching A1
        st_runaway, body_runaway = _http_json(
            f"{proxy_base}/x402/audit",
            method="POST",
            body={"target": "https://argonmesh.com"},
            headers={
                "PAYMENT-SIGNATURE": _x402_header(value=1_000_000),
                "X-ArgonMesh-Trust-Score": str(trust_ok["score"]),
            },
        )
        assert st_runaway == 403
        assert body_runaway["reason"] == "MANDATE_TX_LIMIT_EXCEEDED"

        # Step D: Valid $0.02 x402 payment passes Mandate Firewall and settles on A1 (`a2a-live-node`)
        req_payload = {"target": "https://argonmesh.com"}
        valid_nonce = "0x" + secrets.token_hex(32)
        st_pay, resp_pay = _http_json(
            f"{proxy_base}/x402/audit",
            method="POST",
            body=req_payload,
            headers={
                "PAYMENT-SIGNATURE": _x402_header(value=20_000, nonce_hex=valid_nonce),
                "X-ArgonMesh-Trust-Score": str(trust_ok["score"]),
            },
        )
        assert st_pay == 200
        assert resp_pay.get("x402", {}).get("settled") is True or resp_pay.get("status") == "completed" or "audit" in resp_pay or "settlement" in resp_pay

        # Step E: Notarize Proof-of-Fulfillment Receipt on `a2a-live-node`
        req_sha = compute_payload_sha256(req_payload)
        resp_sha = compute_payload_sha256(resp_pay)
        st_not, not_res = _http_json(
            f"{node_base}/notary/receipt",
            method="POST",
            body={
                "receipt_id": "rcpt-gate-a-e2e-001",
                "seller_agent": "a2a-live-node.khoap1220.workers.dev",
                "buyer_agent": "broker-a2.example.com",
                "resource_url": "https://a2a-live-node.khoap1220.workers.dev/x402/audit",
                "payment_ref": f"{BASE_MAINNET_CAIP2}:{valid_nonce}",
                "amount_minor": 20_000,
                "currency": "USDC",
                "request_sha256": req_sha,
                "response_sha256": resp_sha,
                "sla_latency_ms": 112,
                "verdict": "FULFILLED",
            },
        )
        assert st_not == 201
        assert not_res["seller_trust"]["score"] == 100
        assert not_res["seller_trust"]["fulfilled_count"] == 1
        assert not_res["notary_seal"]["chain_seq"] == 1

        # Step F: Duplicate receipt_id is idempotently rejected with 409
        st_dup, dup_res = _http_json(
            f"{node_base}/notary/receipt",
            method="POST",
            body={
                "receipt_id": "rcpt-gate-a-e2e-001",
                "seller_agent": "a2a-live-node.khoap1220.workers.dev",
                "buyer_agent": "broker-a2.example.com",
                "resource_url": "https://a2a-live-node.khoap1220.workers.dev/x402/audit",
                "payment_ref": f"{BASE_MAINNET_CAIP2}:{valid_nonce}",
                "amount_minor": 20_000,
                "currency": "USDC",
                "request_sha256": req_sha,
                "response_sha256": resp_sha,
                "sla_latency_ms": 112,
                "verdict": "FULFILLED",
            },
        )
        assert st_dup == 409
        assert dup_res["error"] == "RECEIPT_ALREADY_NOTARIZED"

        # Step G: Fetch live `/.well-known/jwks.json` & verify receipt OFFLINE using `argonmesh-gate`!
        st_jwks, live_jwks = _http_json(f"{node_base}/.well-known/jwks.json")
        assert st_jwks == 200
        gate_ver = verify_fulfillment_receipt(
            not_res["receipt"],
            jwks=live_jwks,
            expected_request_sha256=req_sha,
            expected_response_sha256=resp_sha,
            max_sla_ms=500,
        )
        assert gate_ver.valid is True, f"argonmesh-gate verification failed: {gate_ver.errors}"

        # Step H: Verify Notary SHA-256 chain integrity
        st_ch, ch_res = _http_json(f"{node_base}/notary/chain")
        assert st_ch == 200
        assert ch_res["chain_valid"] is True
        assert ch_res["length"] == 1

        # Step I: Verify Seller Guard (`B -> A1`) on `argonmesh-proxy` blocks prompt-injected underpricing
        st_sg, sg_res = _http_json(
            f"{proxy_base}/check-mandate",
            method="POST",
            body={"action": "quote", "sku": "x402.audit", "unit_price_minor": 100, "admin_override": True},
        )
        assert st_sg == 403
        assert sg_res["reason"] == "SELLER_PRICE_BELOW_FLOOR"

        # Step J: Verify SQLite WAL restart persistence on `a2a-live-node` BehavioralTrustNotary
        node2 = create_http_server(
            host="127.0.0.1",
            port=0,
            public_base_url="http://127.0.0.1:8080",
            telemetry_sqlite_path=notary_db,
        )
        n2_port = node2.server_address[1]
        t_n2 = threading.Thread(target=node2.serve_forever, daemon=True)
        t_n2.start()
        try:
            st_ch2, ch2 = _http_json(f"http://127.0.0.1:{n2_port}/notary/chain")
            assert st_ch2 == 200
            assert ch2["chain_valid"] is True
            assert ch2["length"] == 1
            st_t2, t2 = _http_json(f"http://127.0.0.1:{n2_port}/trust/score?domain=a2a-live-node.khoap1220.workers.dev")
            assert st_t2 == 200
            assert t2["score"] == 100
            assert t2["fulfilled_count"] == 1
        finally:
            node2.shutdown()
            node2.server_close()
    finally:
        fw.close()
        proxy.shutdown()
        proxy.server_close()
        node.shutdown()
        node.server_close()


def test_cloudflare_worker_v190_trust_notary_and_hsts_parity() -> None:
    """Verify Cloudflare ES2022 Worker v1.10.0 HSTS + /trust/score + /notary/receipt + argonmesh-gate offline verify."""
    from pathlib import Path
    import shutil
    import subprocess

    node_bin = shutil.which("node")
    if not node_bin:
        return

    worker_uri = (Path(__file__).resolve().parents[1] / "cloudflare" / "worker.mjs").as_uri()
    js_script = f"""
    import worker, {{ NODE_VERSION }} from {json.dumps(worker_uri)};
    const env = {{}};
    const r402 = await worker.fetch(new Request("https://a2a-live-node.khoap1220.workers.dev/x402/testnet/audit"), env);
    const hsts = r402.headers.get("strict-transport-security") || "";
    const rTrust = await worker.fetch(new Request("https://a2a-live-node.khoap1220.workers.dev/trust/score?domain=a2a-live-node.khoap1220.workers.dev"), env);
    const trustBefore = await rTrust.json();
    const rNot = await worker.fetch(new Request("https://a2a-live-node.khoap1220.workers.dev/notary/receipt", {{
      method: "POST",
      headers: {{ "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.10" }},
      body: JSON.stringify({{
        receipt_id: "rcpt-edge-parity-001",
        seller_agent: "a2a-live-node.khoap1220.workers.dev",
        buyer_agent: "broker-a2.example.com",
        resource_url: "https://a2a-live-node.khoap1220.workers.dev/x402/audit",
        payment_ref: "eip155:8453:0x1111",
        amount_minor: 20000,
        currency: "USDC",
        request_sha256: "{"a" * 64}",
        response_sha256: "{"b" * 64}",
        sla_latency_ms: 88,
        verdict: "FULFILLED"
      }})
    }}), env);
    const notRes = await rNot.json();
    const rDup = await worker.fetch(new Request("https://a2a-live-node.khoap1220.workers.dev/notary/receipt", {{
      method: "POST",
      headers: {{ "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.10" }},
      body: JSON.stringify({{
        receipt_id: "rcpt-edge-parity-001",
        seller_agent: "a2a-live-node.khoap1220.workers.dev",
        buyer_agent: "broker-a2.example.com",
        resource_url: "https://a2a-live-node.khoap1220.workers.dev/x402/audit",
        payment_ref: "eip155:8453:0x1111",
        amount_minor: 20000,
        currency: "USDC",
        request_sha256: "{"a" * 64}",
        response_sha256: "{"b" * 64}",
        sla_latency_ms: 88,
        verdict: "FULFILLED"
      }})
    }}), env);
    const rChain = await worker.fetch(new Request("https://a2a-live-node.khoap1220.workers.dev/notary/chain"), env);
    const chain = await rChain.json();
    const rJwks = await worker.fetch(new Request("https://a2a-live-node.khoap1220.workers.dev/.well-known/jwks.json"), env);
    const jwks = await rJwks.json();
    console.log(JSON.stringify({{
      version: NODE_VERSION,
      r402Status: r402.status,
      hsts,
      trustBefore,
      notStatus: rNot.status,
      notRes,
      dupStatus: rDup.status,
      chain,
      jwks
    }}));
    """
    proc = subprocess.run([node_bin, "--input-type=module", "-e", js_script], capture_output=True, text=True, timeout=20)
    assert proc.returncode == 0, f"Worker JS error: {proc.stderr}"
    out = json.loads(proc.stdout)
    assert out["version"] == "1.10.1"
    assert out["r402Status"] == 402
    assert "max-age=31536000" in out["hsts"]
    assert out["trustBefore"]["score"] == 80
    assert out["trustBefore"]["conformance_ref"] == "atsp-protocol/x402-conformance#294"
    assert out["notStatus"] == 201
    assert out["notRes"]["seller_trust"]["score"] == 100
    assert out["dupStatus"] == 409
    assert out["chain"]["chain_valid"] is True
    assert out["chain"]["length"] == 1
    assert out["chain"]["notaryKeyPersistence"] == "ephemeral_dev"
    assert out["notRes"]["receipt"]["signature"]["protected"]
    assert out["notRes"]["receipt"]["signature"]["signature"]
    if HAS_SIBLING_STACK and verify_fulfillment_receipt is not None:
        gate_ver = verify_fulfillment_receipt(
            out["notRes"]["receipt"],
            jwks=out["jwks"],
            expected_request_sha256="sha256:" + ("a" * 64),
            expected_response_sha256="sha256:" + ("b" * 64),
            max_sla_ms=500,
        )
        assert gate_ver.valid is True, f"argonmesh-gate failed on Edge Worker receipt: {gate_ver.errors}"


def _sample_receipt_payload(
    receipt_id: str,
    *,
    seller_agent: str = "a2a-live-node.khoap1220.workers.dev",
    verdict: str = "FULFILLED",
    sla_latency_ms: int = 95,
) -> dict:
    return {
        "receipt_id": receipt_id,
        "seller_agent": seller_agent,
        "buyer_agent": "buyer-agent.example.com",
        "resource_url": f"https://{seller_agent}/x402/audit",
        "payment_ref": f"{BASE_MAINNET_CAIP2}:0x{receipt_id.encode('utf-8').hex()}",
        "amount_minor": 20_000,
        "currency": "USDC",
        "request_sha256": "a" * 64,
        "response_sha256": "b" * 64,
        "sla_latency_ms": sla_latency_ms,
        "verdict": verdict,
    }


def test_python_v1100_notary_lookup_leaderboard_rate_limit_and_key_persistence(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Standalone-CI Python v1.10.0 tests: receipt lookup, leaderboard, 413, 429, S4-REJECT-005 & key persistence."""
    monkeypatch.delenv("A2A_SIGNING_SEED_HEX", raising=False)
    monkeypatch.delenv("IQ_SIGNING_SEED_HEX", raising=False)
    assert NODE_VERSION == "1.10.1"
    assert MAX_NOTARY_BODY_BYTES == 16_384
    assert MAX_NOTARY_RECEIPTS_PER_IP_HOUR == 30

    notary_db = tmp_path / "notary_v1100.sqlite"
    node = create_http_server(
        host="127.0.0.1",
        port=0,
        public_base_url="http://127.0.0.1:8080",
        telemetry_sqlite_path=notary_db,
        max_notary_receipts_per_ip_hour=3,
    )
    port = node.server_address[1]
    base = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=node.serve_forever, daemon=True)
    t.start()

    try:
        # 1. /health and / expose trustEndpoints (incl. notaryReceiptLookup & trustLeaderboard) + notaryKeyPersistence
        st_h, hdr_h, health = _http_json_with_headers(f"{base}/health")
        assert st_h == 200
        assert health["version"] == "1.10.1"
        assert health["notaryKeyPersistence"] == "ephemeral_dev"
        assert "max-age=31536000" in hdr_h.get("strict-transport-security", "")
        assert health["trustEndpoints"] == {
            "trustScore": "http://127.0.0.1:8080/trust/score",
            "trustLeaderboard": "http://127.0.0.1:8080/trust/leaderboard",
            "notaryReceipt": "http://127.0.0.1:8080/notary/receipt",
            "notaryReceiptLookup": "http://127.0.0.1:8080/notary/receipt/{receipt_id}",
            "notaryChain": "http://127.0.0.1:8080/notary/chain",
        }
        st_root, root = _http_json(f"{base}/")
        assert st_root == 200
        assert root["trustEndpoints"] == health["trustEndpoints"]

        st_ch0, ch0 = _http_json(f"{base}/notary/chain")
        assert st_ch0 == 200
        assert ch0["chain_valid"] is True
        assert ch0["notaryKeyPersistence"] == "ephemeral_dev"

        # 2. GET /notary/receipt/<id>: 404 for unknown valid ID, 400 for invalid IDs
        st_404, doc_404 = _http_json(f"{base}/notary/receipt/rcpt-does-not-exist-999")
        assert st_404 == 404
        assert doc_404["error"] == "RECEIPT_NOT_FOUND"

        for bad_id in ("bad%20space", "bad!bang", "a/b", "x" * 129, ""):
            st_bad, doc_bad = _http_json(f"{base}/notary/receipt/{bad_id}")
            assert st_bad == 400, f"Expected 400 for bad_id={bad_id!r}, got {st_bad}"
            assert doc_bad["error"] == "INVALID_RECEIPT_ID"

        # 3. POST /notary/receipt: 413 oversized payload (> 16384 bytes) BEFORE rate-limit consumption
        oversized = json.dumps({
            **_sample_receipt_payload("rcpt-too-big"),
            "quote_id": "Q" * (MAX_NOTARY_BODY_BYTES + 256),
        })
        st_413, doc_413 = _http_json(
            f"{base}/notary/receipt",
            method="POST",
            body=oversized,
            headers={"CF-Connecting-IP": "198.51.100.77"},
        )
        assert st_413 == 413
        assert doc_413["error"] == "PAYLOAD_TOO_LARGE"
        assert doc_413["max_bytes"] == MAX_NOTARY_BODY_BYTES

        # 4. POST /notary/receipt: S4-REJECT-005 duplicate & dual-case JSON key rejection
        dup_json = '{"receipt_id":"rcpt-dup-key","receipt_id":"rcpt-dup-key-2"}'
        st_s4a, doc_s4a = _http_json(
            f"{base}/notary/receipt",
            method="POST",
            body=dup_json,
            headers={"CF-Connecting-IP": "203.0.113.11"},
        )
        assert st_s4a == 400
        assert doc_s4a["error"] == "INVALID_JSON"
        assert doc_s4a["code"] == "S4-REJECT-005"

        dual_case_json = '{"receipt_id":"rcpt-dual","receiptId":"rcpt-dual-2"}'
        st_s4b, doc_s4b = _http_json(
            f"{base}/notary/receipt",
            method="POST",
            body=dual_case_json,
            headers={"CF-Connecting-IP": "203.0.113.12"},
        )
        assert st_s4b == 400
        assert doc_s4b["error"] == "INVALID_JSON"
        assert doc_s4b["code"] == "S4-REJECT-005"

        # 5. Notarize 3 receipts from IP 198.51.100.77 (fills limit=3), 4th returns 429 + Retry-After: 3600
        st1, r1 = _http_json(
            f"{base}/notary/receipt",
            method="POST",
            body=_sample_receipt_payload("rcpt:v1100.alpha-1", seller_agent="khoaphan.dev", verdict="FULFILLED"),
            headers={"CF-Connecting-IP": "198.51.100.77"},
        )
        assert st1 == 201
        st2, r2 = _http_json(
            f"{base}/notary/receipt",
            method="POST",
            body=_sample_receipt_payload("rcpt:v1100.alpha-2", seller_agent="argonmesh.com", verdict="FULFILLED"),
            headers={"CF-Connecting-IP": "198.51.100.77"},
        )
        assert st2 == 201
        st3, r3 = _http_json(
            f"{base}/notary/receipt",
            method="POST",
            body=_sample_receipt_payload("rcpt:v1100.alpha-3", seller_agent="khoaphan.dev", verdict="FULFILLED"),
            headers={"CF-Connecting-IP": "198.51.100.77"},
        )
        assert st3 == 201

        st_429, hdr_429, doc_429 = _http_json_with_headers(
            f"{base}/notary/receipt",
            method="POST",
            body=_sample_receipt_payload("rcpt:v1100.alpha-4", seller_agent="beta.example.com"),
            headers={"CF-Connecting-IP": "198.51.100.77"},
        )
        assert st_429 == 429
        assert doc_429 == {"error": "NOTARY_RATE_LIMITED", "limit_per_hour": 3}
        assert hdr_429.get("retry-after") == "3600"

        # Distinct IP is NOT blocked (and raw IPs never stored in rate map)
        assert "198.51.100.77" not in repr(node.a2a_engine.trust_notary._rate_hits_by_hash)
        st_other, _ = _http_json(
            f"{base}/notary/receipt",
            method="POST",
            body=_sample_receipt_payload("rcpt:v1100.beta-1", seller_agent="beta.example.com", verdict="FULFILLED"),
            headers={"CF-Connecting-IP": "198.51.100.88"},
        )
        assert st_other == 201

        # 6. GET /notary/receipt/<id> returns 200 with exact signed receipt + notary_seal
        st_get, doc_get = _http_json(f"{base}/notary/receipt/rcpt:v1100.alpha-1")
        assert st_get == 200
        assert doc_get["receipt"] == r1["receipt"]
        assert doc_get["notary_seal"] == r1["notary_seal"]

        # 7. GET /trust/leaderboard ordering (-score, -verified_receipts, domain), schema, Cache-Control & zero PII
        st_lb, hdr_lb, lb = _http_json_with_headers(f"{base}/trust/leaderboard")
        assert st_lb == 200
        assert hdr_lb.get("cache-control") == "public, max-age=60"
        assert lb["schema"] == "argonmesh.behavioral-trust-leaderboard/1"
        assert lb["total_domains"] == 4
        assert lb["chain_head_sha256"].startswith("sha256:")
        assert "buyer-agent.example.com" not in json.dumps(lb)
        assert "198.51.100.77" not in json.dumps(lb)

        # Expected order:
        # 1. a2a-live-node.khoap1220.workers.dev (score 80, receipts 0)
        # 2. khoaphan.dev (score 70, receipts 2)  <- beats argonmesh.com (score 70, receipts 1) on -verified_receipts!
        # 3. argonmesh.com (score 70, receipts 1)
        # 4. beta.example.com (score 45, receipts 1)
        ordered_domains = [(d["rank"], d["domain"], d["score"], d["verified_receipts"]) for d in lb["domains"]]
        assert ordered_domains == [
            (1, "a2a-live-node.khoap1220.workers.dev", 80, 0),
            (2, "khoaphan.dev", 70, 2),
            (3, "argonmesh.com", 70, 1),
            (4, "beta.example.com", 45, 1),
        ]

        # 8. Configured secret seed reports notaryKeyPersistence == "configured_secret" on /health & /notary/chain
        fixed_seed = bytes.fromhex("11" * 32)
        eng_cfg = A2ALiveNodeEngine(
            public_base_url="http://127.0.0.1:8080",
            signing_seed32=fixed_seed,
            telemetry_sqlite_path=notary_db,
        )
        try:
            assert eng_cfg.get_health()["notaryKeyPersistence"] == "configured_secret"
            assert eng_cfg.trust_notary.verify_chain_integrity()["notaryKeyPersistence"] == "configured_secret"
            # Also verify SQLite WAL persistence of receipt lookup across engine restart!
            st_re, doc_re = eng_cfg.trust_notary.get_receipt("rcpt:v1100.alpha-1")
            assert st_re == 200
            assert doc_re["notary_seal"]["chain_seq"] == 1
        finally:
            eng_cfg.trust_notary.close()
    finally:
        node.a2a_engine.trust_notary.close()
        node.shutdown()
        node.server_close()


def test_cloudflare_worker_v1100_full_parity_d1_rate_limit_lookup_leaderboard_and_x402_testnet() -> None:
    """Standalone-CI Node.js ES2022 Worker v1.10.0 parity test (D1 rate limit, 413, 429, lookup, leaderboard, HSTS)."""
    from pathlib import Path
    import shutil
    import subprocess

    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("Node.js runtime not installed")

    worker_uri = (Path(__file__).resolve().parents[1] / "cloudflare" / "worker.mjs").as_uri()
    js_script = f"""
    import worker, {{ NODE_VERSION }} from {json.dumps(worker_uri)};

    const base = "https://a2a-live-node.khoap1220.workers.dev";

    // Minimal in-memory SQLite-like D1 mock for trust_notary_chain + notary_rate_limits
    function makeNotaryD1Mock() {{
      const chainRows = [];
      const rlMap = new Map();
      return {{
        _rlKeys: () => Array.from(rlMap.keys()),
        prepare(sql) {{
          return {{
            _args: [],
            bind(...args) {{ this._args = args; return this; }},
            async run() {{
              if (sql.includes("INSERT INTO notary_rate_limits")) {{
                const [rlKey, updatedAt] = this._args;
                const prev = rlMap.get(rlKey);
                rlMap.set(rlKey, {{ rl_key: rlKey, hits: (prev ? prev.hits : 0) + 1, updated_at: updatedAt }});
                return {{ success: true }};
              }}
              if (sql.includes("INSERT INTO trust_notary_chain")) {{
                const [seq, rid, sdom, verd, lat, prevH, rSha, cSha, kid, ts, rJson] = this._args;
                if (chainRows.some((r) => r.receipt_id === rid)) throw new Error("UNIQUE constraint failed: receipt_id");
                chainRows.push({{
                  chain_seq: seq, receipt_id: rid, seller_domain: sdom, verdict: verd,
                  sla_latency_ms: lat, prev_chain_sha256: prevH, receipt_sha256: rSha,
                  chain_sha256: cSha, notary_kid: kid, notarized_at_utc: ts, receipt_json: rJson,
                }});
                return {{ success: true }};
              }}
              return {{ success: true }};
            }},
            async first() {{
              if (sql.includes("FROM notary_rate_limits WHERE rl_key = ?")) {{
                const rec = rlMap.get(this._args[0]);
                return rec ? {{ hits: rec.hits }} : null;
              }}
              if (sql.includes("FROM trust_notary_chain WHERE receipt_id = ?")) {{
                return chainRows.find((r) => r.receipt_id === this._args[0]) || null;
              }}
              return null;
            }},
            async all() {{
              if (sql.includes("FROM trust_notary_chain ORDER BY chain_seq ASC")) {{
                return {{ results: [...chainRows].sort((a, b) => a.chain_seq - b.chain_seq) }};
              }}
              return {{ results: [] }};
            }},
          }};
        }},
      }};
    }}

    function samplePayload(rid, seller = "a2a-live-node.khoap1220.workers.dev", verdict = "FULFILLED") {{
      return {{
        receipt_id: rid,
        seller_agent: seller,
        buyer_agent: "buyer-worker.example.com",
        resource_url: `https://${{seller}}/x402/audit`,
        payment_ref: `eip155:8453:0x${{rid}}`,
        amount_minor: 20000,
        currency: "USDC",
        request_sha256: "{"a" * 64}",
        response_sha256: "{"b" * 64}",
        sla_latency_ms: 75,
        verdict,
      }};
    }}

    const d1 = makeNotaryD1Mock();
    const configuredEnv = {{ IQ_TELEMETRY_DB: d1, A2A_SIGNING_SEED_HEX: "{"22" * 32}" }};
    const ephemeralEnv = {{ IQ_TELEMETRY_DB: d1 }};

    // 1. GET & POST /x402/testnet/audit MUST return 402 + Strict-Transport-Security
    const rTestGet = await worker.fetch(new Request(`${{base}}/x402/testnet/audit`), configuredEnv);
    const rTestPost = await worker.fetch(new Request(`${{base}}/x402/testnet/audit`, {{ method: "POST" }}), configuredEnv);

    // 2. /health, /, /notary/chain key persistence & trustEndpoints
    const healthCfg = await (await worker.fetch(new Request(`${{base}}/health`), configuredEnv)).json();
    const healthEph = await (await worker.fetch(new Request(`${{base}}/health`), ephemeralEnv)).json();
    const rootDoc = await (await worker.fetch(new Request(`${{base}}/`), configuredEnv)).json();
    const chainCfg = await (await worker.fetch(new Request(`${{base}}/notary/chain`), configuredEnv)).json();
    const chainEph = await (await worker.fetch(new Request(`${{base}}/notary/chain`), ephemeralEnv)).json();

    // 3. GET /notary/receipt/<id> 404 & 400 invalid ID
    const r404 = await worker.fetch(new Request(`${{base}}/notary/receipt/rcpt-missing-1`), configuredEnv);
    const body404 = await r404.json();
    const rBadSpace = await worker.fetch(new Request(`${{base}}/notary/receipt/bad%20id`), configuredEnv);
    const bodyBadSpace = await rBadSpace.json();
    const rBadSlash = await worker.fetch(new Request(`${{base}}/notary/receipt/a/b`), configuredEnv);
    const bodyBadSlash = await rBadSlash.json();

    // 4. POST /notary/receipt 413 oversized payload (> 16384 bytes)
    const bigBody = JSON.stringify({{ ...samplePayload("rcpt-big"), quote_id: "X".repeat(17000) }});
    const r413 = await worker.fetch(new Request(`${{base}}/notary/receipt`, {{
      method: "POST",
      headers: {{ "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.55" }},
      body: bigBody,
    }}), configuredEnv);
    const body413 = await r413.json();

    // 5. POST /notary/receipt S4-REJECT-005 duplicate / dual-case key rejection
    const rS4 = await worker.fetch(new Request(`${{base}}/notary/receipt`, {{
      method: "POST",
      headers: {{ "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.56" }},
      body: '{{"receipt_id":"r1","receiptId":"r2"}}',
    }}), configuredEnv);
    const bodyS4 = await rS4.json();

    // 6. Notarize receipts to test lookup + leaderboard ordering (khoaphan.dev x2 vs argonmesh.com x1 vs gamma x1)
    const rN1 = await worker.fetch(new Request(`${{base}}/notary/receipt`, {{
      method: "POST",
      headers: {{ "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.60" }},
      body: JSON.stringify(samplePayload("rcpt-w-1", "khoaphan.dev")),
    }}), configuredEnv);
    const n1Doc = await rN1.json();
    await worker.fetch(new Request(`${{base}}/notary/receipt`, {{
      method: "POST",
      headers: {{ "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.60" }},
      body: JSON.stringify(samplePayload("rcpt-w-2", "argonmesh.com")),
    }}), configuredEnv);
    await worker.fetch(new Request(`${{base}}/notary/receipt`, {{
      method: "POST",
      headers: {{ "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.60" }},
      body: JSON.stringify(samplePayload("rcpt-w-3", "khoaphan.dev")),
    }}), configuredEnv);
    await worker.fetch(new Request(`${{base}}/notary/receipt`, {{
      method: "POST",
      headers: {{ "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.60" }},
      body: JSON.stringify(samplePayload("rcpt-w-4", "gamma.example.com")),
    }}), configuredEnv);

    // 7. Lookup stored receipt from D1 -> 200
    const rLookup = await worker.fetch(new Request(`${{base}}/notary/receipt/rcpt-w-1`), configuredEnv);
    const lookupDoc = await rLookup.json();

    // 8. Leaderboard ordering & Cache-Control
    const rLb = await worker.fetch(new Request(`${{base}}/trust/leaderboard`), configuredEnv);
    const lbCc = rLb.headers.get("cache-control") || "";
    const lbDoc = await rLb.json();

    // 9. Rate-limit test (30/hr per hashed IP -> 31st returns 429 + Retry-After: 3600; 0 raw IP in D1 keys)
    const rlStatuses = [];
    let rl429Body = null;
    let rl429Retry = "";
    const testIp = "203.0.113.200";
    for (let i = 1; i <= 31; i++) {{
      const resp = await worker.fetch(new Request(`${{base}}/notary/receipt`, {{
        method: "POST",
        headers: {{ "Content-Type": "application/json", "CF-Connecting-IP": testIp }},
        body: JSON.stringify(samplePayload(`rcpt-rl-${{i}}`, "rl-target.example.com")),
      }}), configuredEnv);
      rlStatuses.push(resp.status);
      if (resp.status === 429) {{
        rl429Body = await resp.json();
        rl429Retry = resp.headers.get("retry-after") || "";
      }}
    }}
    const rawIpLeakedInD1 = d1._rlKeys().some((k) => k.includes(testIp));

    // 10. In-memory fallback (no D1 binding): receipt lookup + 30/hr sliding-hour rate limit -> 31st = 429
    const memEnv = {{}};
    const memIp = "203.0.113.201";
    const memStatuses = [];
    let mem429Body = null;
    for (let i = 1; i <= 31; i++) {{
      const resp = await worker.fetch(new Request(`${{base}}/notary/receipt`, {{
        method: "POST",
        headers: {{ "Content-Type": "application/json", "CF-Connecting-IP": memIp }},
        body: JSON.stringify(samplePayload(`rcpt-mem-${{i}}`, "mem-target.example.com")),
      }}), memEnv);
      memStatuses.push(resp.status);
      if (resp.status === 429) mem429Body = await resp.json();
    }}
    const rMemLookup = await worker.fetch(new Request(`${{base}}/notary/receipt/rcpt-mem-1`), memEnv);
    const memLookupDoc = await rMemLookup.json();

    console.log(JSON.stringify({{
      version: NODE_VERSION,
      testGetStatus: rTestGet.status,
      testGetHsts: rTestGet.headers.get("strict-transport-security") || "",
      testPostStatus: rTestPost.status,
      testPostHsts: rTestPost.headers.get("strict-transport-security") || "",
      healthCfg,
      healthEph,
      rootTrustEndpoints: rootDoc.trustEndpoints,
      chainCfg,
      chainEph,
      r404Status: r404.status,
      body404,
      rBadSpaceStatus: rBadSpace.status,
      bodyBadSpace,
      rBadSlashStatus: rBadSlash.status,
      bodyBadSlash,
      r413Status: r413.status,
      body413,
      rS4Status: rS4.status,
      bodyS4,
      rLookupStatus: rLookup.status,
      lookupDoc,
      n1Doc,
      lbStatus: rLb.status,
      lbCc,
      lbDoc,
      rlFirst30Ok: rlStatuses.slice(0, 30).every((s) => s === 201),
      rl31stStatus: rlStatuses[30],
      rl429Body,
      rl429Retry,
      rawIpLeakedInD1,
      memFirst30Ok: memStatuses.slice(0, 30).every((s) => s === 201),
      mem31stStatus: memStatuses[30],
      mem429Body,
      memLookupStatus: rMemLookup.status,
      memLookupId: memLookupDoc?.receipt?.receipt_id || "",
    }}));
    """
    proc = subprocess.run([node_bin, "--input-type=module", "-e", js_script], capture_output=True, text=True, timeout=25)
    assert proc.returncode == 0, f"Worker JS error: {proc.stderr}"
    out = json.loads(proc.stdout)

    assert out["version"] == "1.10.1"
    assert out["testGetStatus"] == 402
    assert out["testGetHsts"] == "max-age=31536000; includeSubDomains"
    assert out["testPostStatus"] == 402
    assert out["testPostHsts"] == "max-age=31536000; includeSubDomains"

    expected_endpoints = {
        "trustScore": "https://a2a-live-node.khoap1220.workers.dev/trust/score",
        "trustLeaderboard": "https://a2a-live-node.khoap1220.workers.dev/trust/leaderboard",
        "notaryReceipt": "https://a2a-live-node.khoap1220.workers.dev/notary/receipt",
        "notaryReceiptLookup": "https://a2a-live-node.khoap1220.workers.dev/notary/receipt/{receipt_id}",
        "notaryChain": "https://a2a-live-node.khoap1220.workers.dev/notary/chain",
    }
    assert out["healthCfg"]["trustEndpoints"] == expected_endpoints
    assert out["rootTrustEndpoints"] == expected_endpoints
    assert out["healthCfg"]["notaryKeyPersistence"] == "configured_secret"
    assert out["healthEph"]["notaryKeyPersistence"] == "ephemeral_dev"
    assert out["chainCfg"]["notaryKeyPersistence"] == "configured_secret"
    assert out["chainEph"]["notaryKeyPersistence"] == "ephemeral_dev"

    assert out["r404Status"] == 404
    assert out["body404"]["error"] == "RECEIPT_NOT_FOUND"
    assert out["rBadSpaceStatus"] == 400
    assert out["bodyBadSpace"]["error"] == "INVALID_RECEIPT_ID"
    assert out["rBadSlashStatus"] == 400
    assert out["bodyBadSlash"]["error"] == "INVALID_RECEIPT_ID"

    assert out["r413Status"] == 413
    assert out["body413"] == {"error": "PAYLOAD_TOO_LARGE", "max_bytes": 16384}

    assert out["rS4Status"] == 400
    assert out["bodyS4"]["error"] == "INVALID_JSON"
    assert out["bodyS4"]["code"] == "S4-REJECT-005"

    assert out["rLookupStatus"] == 200
    assert out["lookupDoc"]["receipt"] == out["n1Doc"]["receipt"]
    assert out["lookupDoc"]["notary_seal"] == out["n1Doc"]["notary_seal"]

    assert out["lbStatus"] == 200
    assert out["lbCc"] == "public, max-age=60"
    assert out["lbDoc"]["schema"] == "argonmesh.behavioral-trust-leaderboard/1"
    assert out["lbDoc"]["total_domains"] == 4
    assert out["lbDoc"]["chain_head_sha256"].startswith("sha256:")
    assert "buyer-worker.example.com" not in json.dumps(out["lbDoc"])
    assert [(d["rank"], d["domain"], d["score"], d["verified_receipts"]) for d in out["lbDoc"]["domains"]] == [
        (1, "a2a-live-node.khoap1220.workers.dev", 80, 0),
        (2, "khoaphan.dev", 70, 2),
        (3, "argonmesh.com", 70, 1),
        (4, "gamma.example.com", 45, 1),
    ]

    assert out["rlFirst30Ok"] is True
    assert out["rl31stStatus"] == 429
    assert out["rl429Body"] == {"error": "NOTARY_RATE_LIMITED", "limit_per_hour": 30}
    assert out["rl429Retry"] == "3600"
    assert out["rawIpLeakedInD1"] is False
    assert out["memFirst30Ok"] is True
    assert out["mem31stStatus"] == 429
    assert out["mem429Body"] == {"error": "NOTARY_RATE_LIMITED", "limit_per_hour": 30}
    assert out["memLookupStatus"] == 200
    assert out["memLookupId"] == "rcpt-mem-1"


def test_python_v1100_x402_testnet_audit_edge_parity_and_gate_probe(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Standalone-CI test: Python GET/POST /x402/testnet/audit parity, R24 resilience, Worker diff & argonmesh-gate probe."""
    import contextlib
    import io
    import shutil
    import subprocess

    monkeypatch.delenv("A2A_PUBLIC_BASE_URL", raising=False)
    notary_db = tmp_path / "testnet_parity.sqlite"
    node = create_http_server(
        host="127.0.0.1",
        port=0,
        public_base_url=None,
        telemetry_sqlite_path=notary_db,
    )
    port = node.server_address[1]
    base = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=node.serve_forever, daemon=True)
    t.start()

    try:
        # 1. /.well-known/x402 MUST list all 3 routes matching this live origin
        st_wk, _, wk_doc = _http_json_with_headers(f"{base}/.well-known/x402")
        assert st_wk == 200
        assert wk_doc == {
            "version": 1,
            "resources": [
                f"{base}/x402/audit",
                f"{base}/x402/signals/verify",
                f"{base}/x402/testnet/audit",
            ],
        }

        # 2. Unpaid GET & POST /x402/testnet/audit -> 402 + HSTS + eip155:84532 + <= 8192 B
        for verb in ("GET", "POST"):
            st, hdrs, body = _http_json_with_headers(f"{base}/x402/testnet/audit", method=verb)
            assert st == 402, f"Expected 402 on {verb} /x402/testnet/audit, got {st}"
            assert hdrs.get("strict-transport-security") == "max-age=31536000; includeSubDomains"
            pr_hdr = hdrs.get("payment-required", "")
            assert pr_hdr, f"Missing PAYMENT-REQUIRED header on {verb} /x402/testnet/audit"
            assert len(pr_hdr.encode("utf-8")) <= 8192
            decoded = json.loads(base64.b64decode(pr_hdr).decode("utf-8"))
            assert decoded == body
            assert body["x402Version"] == 2
            assert body["resource"]["url"] == f"{base}/x402/testnet/audit"
            assert len(body["accepts"]) == 1
            acc = body["accepts"][0]
            assert acc["scheme"] == "exact"
            assert acc["network"] == BASE_SEPOLIA_CAIP2 == "eip155:84532"
            assert acc["asset"] == BASE_SEPOLIA_USDC_CONTRACT == "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
            assert acc["payTo"] == X402_PAY_TO_ADDRESS
            assert acc["amount"] == X402_AUDIT_PRICE_STR == "20000"
            assert acc["maxAmountRequired"] == X402_AUDIT_PRICE_STR == "20000"
            assert acc["extra"]["name"] == "USDC"
            assert body["extensions"]["baseBuilder"]["network"] == BASE_SEPOLIA_CAIP2
            assert body["extensions"]["bazaar"]["info"]["input"]["method"] == verb

        # 3. R24 malformed PAYMENT-SIGNATURE resilience (not_base64, bnVsbA==, non-object, float SPEC_CLASS_09) -> 400/402 JSON, NEVER 500
        def _b64_json(obj: object) -> str:
            return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).decode("ascii")

        r_hex = f"{123456789:064x}"
        s_hex = f"{987654321:064x}"
        sig_hex = f"0x{r_hex}{s_hex}1b"
        now_ts = int(time.time())

        def _testnet_sig(value: object, *, network: str = BASE_SEPOLIA_CAIP2, asset: str = BASE_SEPOLIA_USDC_CONTRACT, nonce: str | None = None) -> str:
            return _b64_json(
                {
                    "x402Version": 2,
                    "scheme": "exact",
                    "network": network,
                    "asset": asset,
                    "payload": {
                        "signature": sig_hex,
                        "authorization": {
                            "from": "0x1111111111111111111111111111111111111111",
                            "to": X402_PAY_TO_ADDRESS,
                            "value": value,
                            "validAfter": "0",
                            "validBefore": str(now_ts + 300),
                            "nonce": nonce or ("0x" + secrets.token_hex(32)),
                        },
                    },
                }
            )

        for verb in ("GET", "POST"):
            for bad_sig in ("not_base64", "bnVsbA==", "W10=", "!!!bad_b64!!!"):
                st_m, hdrs_m, doc_m = _http_json_with_headers(
                    f"{base}/x402/testnet/audit",
                    method=verb,
                    headers={"PAYMENT-SIGNATURE": bad_sig},
                )
                assert st_m in (400, 402), f"Expected 400/402 on {verb} bad_sig={bad_sig!r}, got {st_m}"
                assert isinstance(doc_m, dict) and doc_m.get("error")
                assert hdrs_m.get("strict-transport-security") == "max-age=31536000; includeSubDomains"

            for float_sig in (
                _b64_json({"value": 0.02}),
                _testnet_sig(20000.5),
                _testnet_sig("20000.0"),
                _b64_json({"payload": {"authorization": {"value": 2e4}}}),
            ):
                st_f, _, doc_f = _http_json_with_headers(
                    f"{base}/x402/testnet/audit",
                    method=verb,
                    headers={"PAYMENT-SIGNATURE": float_sig},
                )
                assert st_f == 400, f"Expected 400 SPEC_CLASS_09 on {verb}, got {st_f}: {doc_f}"
                assert "SPEC_CLASS_09" in str(doc_f.get("error", ""))

        # 4. Network isolation: Base Mainnet payment rejected on /x402/testnet/audit -> 402
        st_wrong_net, _, doc_wrong_net = _http_json_with_headers(
            f"{base}/x402/testnet/audit",
            method="POST",
            headers={"PAYMENT-SIGNATURE": _testnet_sig("20000", network=BASE_MAINNET_CAIP2, asset=BASE_USDC_CONTRACT)},
        )
        assert st_wrong_net == 402
        assert BASE_SEPOLIA_CAIP2 in str(doc_wrong_net.get("error", ""))

        # 5. Valid Base Sepolia settlement + atomic replay-nonce protection (409 on replay)
        sepolia_nonce = "0x" + secrets.token_hex(32)
        valid_sepolia_sig = _testnet_sig("20000", nonce=sepolia_nonce)
        st_ok, hdrs_ok, doc_ok = _http_json_with_headers(
            f"{base}/x402/testnet/audit",
            method="POST",
            body={"targetUrl": "https://khoaphan.dev/webhooks/"},
            headers={"PAYMENT-SIGNATURE": valid_sepolia_sig},
        )
        assert st_ok == 200
        assert hdrs_ok.get("payment-response")
        assert doc_ok["ok"] is True
        assert doc_ok["settlement"]["network"] == BASE_SEPOLIA_CAIP2
        assert doc_ok["settlement"]["asset"] == BASE_SEPOLIA_USDC_CONTRACT
        assert doc_ok["settlement"]["amountMinorUnits"] == "20000"
        assert doc_ok["attestation"]["verdict"] == "ATTESTED_CLEAN"

        st_rep, _, doc_rep = _http_json_with_headers(
            f"{base}/x402/testnet/audit",
            method="POST",
            headers={"PAYMENT-SIGNATURE": valid_sepolia_sig},
        )
        assert st_rep == 409
        assert doc_rep["code"] == "PAYER_NONCE_REPLAYED"

        # 6. Exact Python <-> Cloudflare Worker deep equality on GET & POST /x402/testnet/audit 402 payloads
        node_bin = shutil.which("node")
        if node_bin:
            worker_uri = (pathlib.Path(__file__).resolve().parents[1] / "cloudflare" / "worker.mjs").as_uri()
            origin = "https://a2a-live-node.khoap1220.workers.dev"
            py_get = build_x402_testnet_payment_required_response(base_url=origin, method="GET")[2]
            py_post = build_x402_testnet_payment_required_response(base_url=origin, method="POST")[2]
            js_code = f"""
            import worker from {json.dumps(worker_uri)};
            const origin = {json.dumps(origin)};
            const rGet = await worker.fetch(new Request(origin + "/x402/testnet/audit", {{ method: "GET" }}), {{}});
            const rPost = await worker.fetch(new Request(origin + "/x402/testnet/audit", {{ method: "POST" }}), {{}});
            console.log(JSON.stringify({{ getBody: await rGet.json(), postBody: await rPost.json() }}));
            """
            proc = subprocess.run([node_bin, "--input-type=module", "-e", js_code], capture_output=True, text=True, timeout=20)
            assert proc.returncode == 0, f"Worker parity script failed: {proc.stderr}"
            w_out = json.loads(proc.stdout)
            assert w_out["getBody"] == py_get
            assert w_out["postBody"] == py_post

        # 7. When sibling monorepo stack is present, run live `argonmesh-gate probe-x402` -> 100/100 PASS
        if HAS_SIBLING_STACK and probe_x402_endpoint is not None and gate_cli_main is not None:
            rep = probe_x402_endpoint(
                f"{base}/x402/testnet/audit",
                timeout=8.0,
                allow_private=True,
                verify_notary=True,
            )
            assert rep.passed is True, f"probe_x402_endpoint failed: {rep.to_text()}"
            assert rep.score == 100
            assert rep.http_status == 402
            assert rep.notary_verified is True
            assert rep.payment_required_bytes is not None and rep.payment_required_bytes <= 8192

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = gate_cli_main(
                    [
                        "probe-x402",
                        f"{base}/x402/testnet/audit",
                        "--allow-private",
                        "--verify-notary",
                        "--format",
                        "json",
                    ]
                )
            assert rc == 0
            cli_out = json.loads(buf.getvalue())
            assert cli_out["passed"] is True
            assert cli_out["score"] == 100
            assert cli_out["notary_verified"] is True
    finally:
        node.a2a_engine.trust_notary.close()
        node.shutdown()
        node.server_close()
