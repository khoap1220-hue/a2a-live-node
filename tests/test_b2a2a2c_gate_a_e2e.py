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

from a2a_live_node.constants import BASE_MAINNET_CAIP2, BASE_USDC_CONTRACT, X402_PAY_TO_ADDRESS
from a2a_live_node.server import create_http_server
from a2a_live_node.x402 import SECP256K1_HALF_N

try:
    from argonmesh_gate.receipts import compute_payload_sha256, verify_fulfillment_receipt
    from argonmesh_proxy.mandate import BuyerMandatePolicy, MandateFirewall, SellerMandatePolicy
    from argonmesh_proxy.policy import PolicyConfig
    from argonmesh_proxy.server import ArgonMeshProxyServer
    HAS_SIBLING_STACK = True
except ImportError:
    HAS_SIBLING_STACK = False
    compute_payload_sha256 = None  # type: ignore[assignment]
    verify_fulfillment_receipt = None  # type: ignore[assignment]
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
                "validBefore": str(now_ts + 600),
                "nonce": nonce_hex or ("0x" + secrets.token_hex(32)),
            },
        },
    }
    return base64.b64encode(json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")).decode("ascii")


def _http_json(url: str, *, method: str = "GET", body: dict | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    raw = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
    hdrs = {"Accept": "application/json", **(headers or {})}
    if raw is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=raw, headers=hdrs, method=method)
    try:
        with _DIRECT.open(req, timeout=8) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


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
    """Verify Cloudflare ES2022 Worker v1.9.0 HSTS + /trust/score + /notary/receipt + argonmesh-gate offline verify."""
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
      headers: {{ "Content-Type": "application/json" }},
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
      headers: {{ "Content-Type": "application/json" }},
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
    assert out["version"] == "1.9.0"
    assert out["r402Status"] == 402
    assert "max-age=31536000" in out["hsts"]
    assert out["trustBefore"]["score"] == 80
    assert out["trustBefore"]["conformance_ref"] == "atsp-protocol/x402-conformance#294"
    assert out["notStatus"] == 201
    assert out["notRes"]["seller_trust"]["score"] == 100
    assert out["dupStatus"] == 409
    assert out["chain"]["chain_valid"] is True
    assert out["chain"]["length"] == 1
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
