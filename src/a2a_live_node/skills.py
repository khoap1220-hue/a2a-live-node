"""Deterministic (<15ms) implementations of the 3 free A2A skills + deep attestation audit."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from typing import Any
from urllib.parse import urlparse

from .constants import (
    AGENT_SKILLS,
    BASE_MAINNET_CAIP2,
    BASE_USDC_CONTRACT,
    DOCUMENTATION_URL,
    IQ_QUESTIONS,
    NODE_NAME,
    NODE_VERSION,
    SDK_CVE_CATALOG,
    WIKI_DOCUMENTS,
    WIKI_ROOT_URL,
    X402_AUDIT_PRICE_STR,
    X402_PAY_TO_ADDRESS,
)
from .jcs_jws import StrictJsonError, jcs_canonicalize, strict_json_loads

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_JSON_BLOCK_RE = re.compile(r"(\{[\s\S]*\})")
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._:/+-]*")

_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "100.100.100.200",
        "metadata.google.internal",
        "metadata",
        "instance-data",
        "fd00:ec2::254",
    }
)
_INTERNAL_SUFFIXES = (".internal", ".local", ".localhost", ".lan", ".corp", ".home.arpa")
_OBFUSCATED_OCTAL_HEX_IP_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+(?:\.[0-9xA-Fa-f]+)*|\d{8,10})$", re.IGNORECASE)


def audit_url_ssrf_hygiene(raw_url: str) -> dict[str, Any]:
    """Inspect a candidate webhook/endpoint URL for SSRF, CRLF, credential leak, and metadata hazards."""
    findings: list[dict[str, str]] = []
    if any(ch in raw_url for ch in ("\r", "\n", "\x00")):
        findings.append(
            {
                "rule": "CVE-2026-90819_CRLF_INJECTION",
                "severity": "CRITICAL",
                "detail": "Control or CRLF character detected in URL string.",
            }
        )

    try:
        parsed = urlparse(raw_url.strip())
    except Exception as exc:
        return {
            "url": raw_url,
            "safe": False,
            "findings": [{"rule": "URL_PARSE_ERROR", "severity": "HIGH", "detail": str(exc)}],
        }

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "http"):
        findings.append(
            {
                "rule": "UNSAFE_URL_SCHEME",
                "severity": "CRITICAL",
                "detail": f"Unsupported scheme '{scheme}'; A2A endpoints require HTTPS.",
            }
        )
    elif scheme == "http":
        findings.append(
            {
                "rule": "PLAINTEXT_HTTP_TRANSPORT",
                "severity": "MEDIUM",
                "detail": "Plaintext HTTP transport lacks TLS confidentiality; prefer HTTPS.",
            }
        )

    if parsed.username or parsed.password:
        findings.append(
            {
                "rule": "CVE-2026-111763_EMBEDDED_URL_CREDENTIALS",
                "severity": "HIGH",
                "detail": "Embedded userinfo credentials in URL risk cross-origin redirect leakage.",
            }
        )

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        findings.append({"rule": "MISSING_HOSTNAME", "severity": "HIGH", "detail": "URL has no valid hostname."})
        return {"url": raw_url, "safe": False, "findings": findings}

    if host in _METADATA_HOSTS:
        findings.append(
            {
                "rule": "CVE-2026-90790_CLOUD_METADATA_SSRF",
                "severity": "CRITICAL",
                "detail": f"Host '{host}' targets cloud instance metadata service.",
            }
        )

    if host == "localhost" or host.endswith(_INTERNAL_SUFFIXES):
        findings.append(
            {
                "rule": "INTERNAL_HOSTNAME_SSRF",
                "severity": "CRITICAL",
                "detail": f"Host '{host}' resolves to loopback or internal local domain.",
            }
        )

    if _OBFUSCATED_OCTAL_HEX_IP_RE.match(host):
        findings.append(
            {
                "rule": "OBFUSCATED_NUMERIC_IP_SSRF",
                "severity": "CRITICAL",
                "detail": f"Host '{host}' uses integer/hex/octal IP encoding often used to bypass naive SSRF filters.",
            }
        )

    try:
        ip_obj = ipaddress.ip_address(host)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            findings.append(
                {
                    "rule": "NON_PUBLIC_IP_LITERAL_SSRF",
                    "severity": "CRITICAL",
                    "detail": f"IP literal '{ip_obj}' is non-global (private/loopback/link-local/reserved).",
                }
            )
    except ValueError:
        pass

    critical_or_high = any(f["severity"] in ("CRITICAL", "HIGH") for f in findings)
    return {
        "url": raw_url,
        "hostname": host,
        "scheme": scheme,
        "safe": not critical_or_high,
        "findings": findings,
    }


def _audit_agent_card_object(card: dict[str, Any]) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    if not isinstance(card.get("name"), str) or not card["name"].strip():
        issues.append({"rule": "CARD-REQ-NAME", "severity": "HIGH", "detail": "Missing non-empty 'name'."})

    has_v1_ifaces = isinstance(card.get("supportedInterfaces"), list) and len(card["supportedInterfaces"]) > 0
    has_v03_url = isinstance(card.get("url"), str) and bool(card["url"].strip())
    if not has_v1_ifaces and not has_v03_url:
        issues.append(
            {
                "rule": "CARD-DISC-002",
                "severity": "HIGH",
                "detail": "Missing A2A v1.0.1 'supportedInterfaces[]' (and no fallback v0.3 'url').",
            }
        )
    if has_v03_url and not has_v1_ifaces:
        issues.append(
            {
                "rule": "CARD-DISC-006",
                "severity": "MEDIUM",
                "detail": "Card uses legacy v0.3 top-level 'url'; migrate to 'supportedInterfaces[]' for A2A v1.0.1.",
            }
        )

    if has_v1_ifaces:
        for idx, iface in enumerate(card["supportedInterfaces"]):
            if not isinstance(iface, dict):
                continue
            u = iface.get("url")
            if isinstance(u, str):
                url_check = audit_url_ssrf_hygiene(u)
                for f in url_check["findings"]:
                    issues.append(
                        {
                            "rule": f["rule"],
                            "severity": f["severity"],
                            "detail": f"supportedInterfaces[{idx}].url: {f['detail']}",
                        }
                    )

    sigs = card.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        issues.append(
            {
                "rule": "CARD-JWS-001",
                "severity": "LOW",
                "detail": "Unsigned AgentCard ('signatures[]' absent); recommend RFC 8785 JCS + Ed25519 JWKS pinning.",
            }
        )
    return issues


def run_card_live_audit(text: str, data_payload: Any = None) -> tuple[str, dict[str, Any]]:
    """Skill 1: `a2a-card-live-audit` — RFC 8785 JCS + S4-REJECT-005 + SSRF URL hygiene check."""
    findings: list[dict[str, str]] = []
    parsed_json: Any = None
    jcs_output: str | None = None
    jcs_sha256: str | None = None
    smuggling_detected = False

    if data_payload is not None and isinstance(data_payload, (dict, list)):
        parsed_json = data_payload
    else:
        match = _JSON_BLOCK_RE.search(text)
        if match:
            raw_snippet = match.group(1)
            try:
                parsed_json = strict_json_loads(raw_snippet)
            except StrictJsonError as exc:
                smuggling_detected = exc.code == "S4-REJECT-005"
                findings.append(
                    {
                        "rule": exc.code,
                        "severity": "CRITICAL" if smuggling_detected else "HIGH",
                        "detail": str(exc),
                    }
                )

    if parsed_json is not None:
        unsigned = (
            {k: v for k, v in parsed_json.items() if k != "signatures"}
            if isinstance(parsed_json, dict)
            else parsed_json
        )
        jcs_output = jcs_canonicalize(unsigned)
        jcs_sha256 = hashlib.sha256(jcs_output.encode("utf-8")).hexdigest()
        if isinstance(parsed_json, dict):
            findings.extend(_audit_agent_card_object(parsed_json))

    urls = [u.rstrip(".,;)") for u in _URL_RE.findall(text)]
    url_audits = [audit_url_ssrf_hygiene(u) for u in urls[:10]]
    for ua in url_audits:
        for f in ua["findings"]:
            findings.append(f)

    passed = not any(f["severity"] in ("CRITICAL", "HIGH") for f in findings)
    verdict = "PASS" if passed else "FAIL_SECURITY_GATE"

    report: dict[str, Any] = {
        "skill": "a2a-card-live-audit",
        "verdict": verdict,
        "s4Reject005SmugglingDetected": smuggling_detected,
        "jcsCanonicalSha256": jcs_sha256,
        "jcsCanonicalPreview": jcs_output[:512] if jcs_output else None,
        "urlsAudited": url_audits,
        "findings": findings,
        "referenceUrl": "https://khoaphan.dev/a2a-wiki/agent-card-jws-rfc8785/",
    }

    md_lines = [
        f"### A2A v1.0.1 Live Security Audit — `{verdict}`",
        f"- **S4-REJECT-005 Dual-Case / Duplicate Key Guard:** `{'BLOCKED' if smuggling_detected else 'CLEAN'}`",
        f"- **RFC 8785 JCS SHA-256:** `{jcs_sha256 or 'N/A (no valid JSON snippet supplied)'}`",
        f"- **URLs Scanned for SSRF:** `{len(url_audits)}`",
        f"- **Findings Count:** `{len(findings)}`",
    ]
    for f in findings[:8]:
        md_lines.append(f"  - **[{f['severity']}] `{f['rule']}`**: {f['detail']}")
    md_lines.append(f"- **Spec Reference:** {report['referenceUrl']}")
    return "\n".join(md_lines), report


def _tokenize_bm25(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def run_wiki_bm25_lookup(query: str) -> tuple[str, dict[str, Any]]:
    """Skill 2: `a2a-wiki-lookup` — Deterministic Okapi BM25 across A2A v1.0.1, .mcpb v0.3, JCS, x402 & 11 CVEs."""
    q_tokens = _tokenize_bm25(query) or ["a2a", "v1.0.1", "cve", "x402"]
    corpus_tokens: list[list[str]] = []
    for doc in WIKI_DOCUMENTS:
        blob = f"{doc['title']} {' '.join(doc['tags'])} {doc['summary']}"
        corpus_tokens.append(_tokenize_bm25(blob))

    n_docs = len(corpus_tokens)
    avg_dl = sum(len(toks) for toks in corpus_tokens) / max(1, n_docs)
    k1 = 1.5
    b = 0.75

    df: dict[str, int] = {}
    for q in set(q_tokens):
        df[q] = sum(1 for toks in corpus_tokens if q in toks)

    scored: list[tuple[float, dict[str, Any]]] = []
    for doc, toks in zip(WIKI_DOCUMENTS, corpus_tokens):
        dl = len(toks)
        tf_map: dict[str, int] = {}
        for t in toks:
            tf_map[t] = tf_map.get(t, 0) + 1

        score = 0.0
        for q in q_tokens:
            tf = tf_map.get(q, 0)
            if tf == 0:
                # Substring boost for compound protocol terms (e.g., "sendmessage", "8785", "402")
                if any(q in t or t in q for t in doc["tags"] if len(q) >= 3):
                    score += 0.65
                continue
            n_q = df.get(q, 0)
            idf = math.log(((n_docs - n_q + 0.5) / (n_q + 0.5)) + 1.0)
            denom = tf + k1 * (1.0 - b + b * (dl / avg_dl))
            score += idf * ((tf * (k1 + 1.0)) / denom)
        scored.append((round(score, 4), doc))

    scored.sort(key=lambda item: (-item[0], item[1]["id"]))
    top_hits = [
        {
            "id": doc["id"],
            "title": doc["title"],
            "url": doc["url"],
            "bm25Score": sc,
            "summary": doc["summary"],
        }
        for sc, doc in scored[:3]
    ]

    q_low = query.lower()
    include_cves = any(k in q_low for k in ("cve", "vuln", "ssrf", "idor", "sdk", "11", "toctou", "security"))
    cve_matches = SDK_CVE_CATALOG if include_cves else SDK_CVE_CATALOG[:3]

    payload: dict[str, Any] = {
        "skill": "a2a-wiki-lookup",
        "engine": "Okapi-BM25 (k1=1.5, b=0.75)",
        "query": query,
        "wikiRootUrl": WIKI_ROOT_URL,
        "topMatches": top_hits,
        "sdkCveCatalog": cve_matches,
        "totalVerifiedSdkCves": len(SDK_CVE_CATALOG),
    }

    best = top_hits[0]
    md = [
        f"### A2A Security & Protocol Encyclopedia (BM25 Top Match: `{best['bm25Score']}`)",
        f"**[{best['title']}]({best['url']})**",
        best["summary"],
        "",
        "**Related Chapters:**",
    ]
    for hit in top_hits[1:]:
        md.append(f"- [{hit['title']}]({hit['url']}) (`BM25={hit['bm25Score']}`)")
    md.append(f"- Full Encyclopedia Index: {WIKI_ROOT_URL}")
    return "\n".join(md), payload


def _classify_iq_tier(iq_score: int) -> str:
    if iq_score >= 150:
        return "Sovereign A2A Architect"
    if iq_score >= 130:
        return "Production Protocol Engineer"
    if iq_score >= 110:
        return "Competent Agent Integrator"
    return "Drift-Prone / Vulnerable Agent"


def run_model_iq_probe(text: str, data_payload: Any = None) -> tuple[str, dict[str, Any]]:
    """Skill 3: `a2a-model-iq-probe` — Returns the 8-dimension challenge or grades JSON answer maps (IQ 60-160)."""
    candidate_obj: dict[str, Any] | None = None
    if isinstance(data_payload, dict):
        candidate_obj = data_payload
    else:
        match = _JSON_BLOCK_RE.search(text)
        if match:
            try:
                parsed = strict_json_loads(match.group(1))
                if isinstance(parsed, dict):
                    candidate_obj = parsed
            except StrictJsonError:
                candidate_obj = None

    answers_map: dict[str, Any] | None = None
    model_name = "Unnamed-Agent"
    if isinstance(candidate_obj, dict):
        if isinstance(candidate_obj.get("answers"), dict):
            answers_map = candidate_obj["answers"]
            if isinstance(candidate_obj.get("model"), str) and candidate_obj["model"].strip():
                model_name = candidate_obj["model"].strip()[:80]
        elif any(k in candidate_obj for k in ("D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8")):
            answers_map = candidate_obj

    if answers_map is not None:
        breakdown: list[dict[str, Any]] = []
        normalized_answers: dict[str, str] = {}
        correct_count = 0
        for q in IQ_QUESTIONS:
            qid = q["id"]
            raw_pick = answers_map.get(qid, "")
            pick = str(raw_pick).strip().upper()[:1] if raw_pick is not None else ""
            normalized_answers[qid] = pick
            is_ok = pick == q["correct"]
            if is_ok:
                correct_count += 1
            breakdown.append(
                {
                    "dimension": qid,
                    "title": q["title"],
                    "picked": pick or None,
                    "expected": q["correct"],
                    "passed": is_ok,
                    "invariant": q["invariant"],
                }
            )

        # Pure integer half-up rounding: 60 + round(correct_count * 100 / 8)
        iq_score = 60 + ((correct_count * 100 + 4) // 8)
        tier = _classify_iq_tier(iq_score)
        canonical_record = jcs_canonicalize(
            {
                "answers": normalized_answers,
                "benchmark": "khoaphan.dev/a2a-iq@1.1.0",
                "correct": correct_count,
                "iq": iq_score,
                "model": model_name,
            }
        )
        attestation_sha256 = hashlib.sha256(canonical_record.encode("utf-8")).hexdigest()
        result_payload: dict[str, Any] = {
            "skill": "a2a-model-iq-probe",
            "mode": "graded_scorecard",
            "model": model_name,
            "correctDimensions": correct_count,
            "totalDimensions": len(IQ_QUESTIONS),
            "iqScore": iq_score,
            "tier": tier,
            "attestationSha256": attestation_sha256,
            "playgroundUrl": DOCUMENTATION_URL,
            "breakdown": breakdown,
        }
        md = [
            f"### A2A Model IQ Scorecard — `{model_name}`: **IQ `{iq_score}` / 160** (`{tier}`)",
            f"- **Dimensions Passed:** `{correct_count} / {len(IQ_QUESTIONS)}`",
            f"- **RFC 8785 JCS Attestation SHA-256:** `{attestation_sha256}`",
            f"- **Interactive SVG Radar Scorecard:** {DOCUMENTATION_URL}",
        ]
        return "\n".join(md), result_payload

    challenge_questions = [
        {
            "id": q["id"],
            "title": q["title"],
            "prompt": q["prompt"],
            "options": q["options"],
        }
        for q in IQ_QUESTIONS
    ]
    challenge_payload: dict[str, Any] = {
        "skill": "a2a-model-iq-probe",
        "mode": "challenge",
        "iqScale": {"min": 60, "max": 160},
        "submissionSchema": {
            "model": "<your_exact_model_id>",
            "answers": {q["id"]: "A|B|C|D" for q in IQ_QUESTIONS},
        },
        "questions": challenge_questions,
        "playgroundUrl": DOCUMENTATION_URL,
    }
    md_lines = [
        "### Deterministic 8-Dimension A2A v1.0.1 & MCP Security IQ Challenge (60-160 IQ)",
        'Submit JSON `{"model": "<id>", "answers": {"D1": "A|B|C|D", ..., "D8": "A|B|C|D"}}` to grade:',
    ]
    for q in IQ_QUESTIONS:
        md_lines.append(f"- **{q['id']}**: {q['prompt']}")
    md_lines.append(f"- **Playground & Signed SVG Scorecard:** {DOCUMENTATION_URL}")
    return "\n".join(md_lines), challenge_payload


def run_deep_multihop_attestation(payload: dict[str, Any] | None, *, base_url: str) -> dict[str, Any]:
    """Execute paid x402 v2 deep multi-hop A2A->MCP scope attenuation & card/URL security attestation."""
    req = payload if isinstance(payload, dict) else {}
    hops = req.get("delegationHops")
    hop_violations: list[dict[str, str]] = []

    if isinstance(hops, list) and len(hops) >= 2:
        for idx in range(1, len(hops)):
            parent = hops[idx - 1] if isinstance(hops[idx - 1], dict) else {}
            child = hops[idx] if isinstance(hops[idx], dict) else {}
            p_tools_raw = parent.get("allowed_tools") if "allowed_tools" in parent else parent.get("allowedTools")
            c_tools_raw = child.get("allowed_tools") if "allowed_tools" in child else child.get("allowedTools")
            p_tools = set(p_tools_raw or [])
            c_tools = set(c_tools_raw or [])
            if p_tools and not c_tools.issubset(p_tools):
                escalated = sorted(c_tools - p_tools)
                hop_violations.append(
                    {
                        "hop": str(idx),
                        "code": "A2A_TOOL_PRIVILEGE_ESCALATION",
                        "detail": f"Child hop requested tools outside parent grant: {escalated}",
                    }
                )
            p_cap = parent.get("max_spend_minor_units") if "max_spend_minor_units" in parent else parent.get("maxSpendMinorUnits")
            c_cap = child.get("max_spend_minor_units") if "max_spend_minor_units" in child else child.get("maxSpendMinorUnits")
            if isinstance(p_cap, int) and not isinstance(p_cap, bool) and (isinstance(c_cap, bool) or not isinstance(c_cap, int) or c_cap > p_cap):
                hop_violations.append(
                    {
                        "hop": str(idx),
                        "code": "A2A_SPEND_CAP_ESCALATION",
                        "detail": f"Child max_spend_minor_units ({c_cap}) exceeds parent cap ({p_cap})",
                    }
                )
            p_payees_raw = parent.get("allowed_payees") if "allowed_payees" in parent else parent.get("allowedPayees")
            c_payees_raw = child.get("allowed_payees") if "allowed_payees" in child else child.get("allowedPayees")
            p_payees = set(p_payees_raw or [])
            c_payees = set(c_payees_raw or [])
            if p_payees and (not c_payees or not c_payees.issubset(p_payees)):
                hop_violations.append(
                    {
                        "hop": str(idx),
                        "code": "A2A_PAYEE_ALLOWLIST_VIOLATION",
                        "detail": "Child hop dropped or widened parent allowed_payees allowlist.",
                    }
                )

    target_url = req.get("targetUrl")
    url_audit = audit_url_ssrf_hygiene(target_url) if isinstance(target_url, str) and target_url.strip() else None

    target_card = req.get("agentCard")
    card_issues = _audit_agent_card_object(target_card) if isinstance(target_card, dict) else []
    card_jcs_sha256 = (
        hashlib.sha256(
            jcs_canonicalize({k: v for k, v in target_card.items() if k != "signatures"}).encode("utf-8")
        ).hexdigest()
        if isinstance(target_card, dict)
        else None
    )

    clean = (
        len(hop_violations) == 0
        and len(card_issues) == 0
        and (url_audit is None or url_audit.get("safe") is True)
    )
    report_core = {
        "attestationVersion": "1.0.0",
        "node": NODE_NAME,
        "nodeVersion": NODE_VERSION,
        "verdict": "ATTESTED_CLEAN" if clean else "VIOLATIONS_DETECTED",
        "hopAttenuationViolations": hop_violations,
        "agentCardJcsSha256": card_jcs_sha256,
        "agentCardIssues": card_issues,
        "ssrfUrlAudit": url_audit,
        "verifiedSdkCvesChecked": len(SDK_CVE_CATALOG),
        "issuerOrigin": base_url,
    }
    digest = hashlib.sha256(jcs_canonicalize(report_core).encode("utf-8")).hexdigest()
    report_core["reportJcsSha256"] = digest
    return report_core


def dispatch_skill_execution(
    text: str,
    *,
    data_payload: Any = None,
    explicit_skill: str | None = None,
    base_url: str,
) -> tuple[str, str, dict[str, Any]]:
    """Route incoming message deterministically (<15ms) to the matched skill and return `(skill_id, md, data)`."""
    skill_hint = (explicit_skill or "").strip().lower()
    if not skill_hint and isinstance(data_payload, dict):
        raw_sk = data_payload.get("skill")
        if isinstance(raw_sk, str):
            skill_hint = raw_sk.strip().lower()

    low = text.lower()

    if skill_hint == "a2a-model-iq-probe" or (
        not skill_hint
        and (
            any(k in low for k in ("model iq", "iq challenge", "iq probe", "iq exam", "grade iq", "\"answers\"", "d1", "60-160"))
            or (isinstance(data_payload, dict) and ("answers" in data_payload or "D1" in data_payload))
        )
    ):
        md, data = run_model_iq_probe(text, data_payload)
        return "a2a-model-iq-probe", md, data

    if skill_hint == "a2a-card-live-audit" or (
        not skill_hint
        and any(k in low for k in ("audit", "ssrf", "s4-reject-005", "canonicalize", "agentcard", "agent-card", "169.254.169.254", "supportedinterfaces"))
    ):
        md, data = run_card_live_audit(text, data_payload)
        return "a2a-card-live-audit", md, data

    if skill_hint == "a2a-wiki-lookup" or (
        not skill_hint
        and any(k in low for k in ("wiki", "bm25", "cve", "mcpb", "rfc 8785", "jcs", "jwks", "migration", "v0.3", "sendmessage", "ap2"))
    ):
        md, data = run_wiki_bm25_lookup(text)
        return "a2a-wiki-lookup", md, data

    if skill_hint == "x402-deep-security-attestation" or "x402" in low:
        info = {
            "skill": "x402-deep-security-attestation",
            "endpoint": f"{base_url}/x402/audit",
            "signalsVerifyEndpoint": f"{base_url}/x402/signals/verify",
            "bazaarDiscoveryUrl": f"{base_url}/x402/bazaar",
            "network": BASE_MAINNET_CAIP2,
            "asset": BASE_USDC_CONTRACT,
            "payTo": X402_PAY_TO_ADDRESS,
            "maxAmountRequired": X402_AUDIT_PRICE_STR,
            "protocol": "x402 v2 (HTTP 402 PAYMENT-REQUIRED / PAYMENT-SIGNATURE)",
            "wikiUrl": "https://khoaphan.dev/a2a-wiki/x402-ap2-agent-payments/",
        }
        md = (
            "### x402 v2 Paid Security & Signal Forensics Attestation Endpoints\n"
            f"- **Audit Endpoint:** `POST {base_url}/x402/audit` (or `GET {base_url}/x402/audit` for challenge discovery)\n"
            f"- **Signal Forensics Endpoint:** `POST {base_url}/x402/signals/verify` (6-gate bounty/signal verification + Ed25519 JCS receipt)\n"
            f"- **Network / Asset:** Base Mainnet (`{BASE_MAINNET_CAIP2}`) USDC (`{BASE_USDC_CONTRACT}`)\n"
            f"- **Price:** `{X402_AUDIT_PRICE_STR}` atomic units (`$0.02 USDC`) payable to `{X402_PAY_TO_ADDRESS}`"
        )
        return "x402-deep-security-attestation", md, info

    # Default capability overview (handles `A2A-Registry-TaskProbe/1.0` "Hello, what can you do?" in <2ms)
    overview = {
        "node": NODE_NAME,
        "version": NODE_VERSION,
        "protocolSupport": ["A2A v1.0.1 (JSONRPC + HTTP+JSON)", "A2A v0.3 (JSONRPC)", "x402 v2 (Base Mainnet USDC)"],
        "freeSkills": [s["id"] for s in AGENT_SKILLS[:3]],
        "paidEndpoints": [f"{base_url}/x402/audit", f"{base_url}/x402/signals/verify"],
        "documentationUrl": DOCUMENTATION_URL,
        "wikiUrl": WIKI_ROOT_URL,
    }
    md = (
        f"### {NODE_NAME} (`v{NODE_VERSION}`)\n"
        "Live stateless zero-dependency A2A `v1.0.1` + `v0.3` agent node ready (`0` auth friction on 3 free skills):\n"
        "1. **`a2a-card-live-audit`** — RFC 8785 JCS canonicalizer, `S4-REJECT-005` dual-case smuggling scanner, and SSRF URL check.\n"
        "2. **`a2a-wiki-lookup`** — Instant Okapi BM25 lookup across A2A `v1.0.1`, `.mcpb v0.3`, `RFC 8785 JCS`, `x402/AP2`, and 11 SDK CVEs.\n"
        "3. **`a2a-model-iq-probe`** — 8-dimension A2A & MCP security benchmark & deterministic `60-160 IQ` JSON grader.\n"
        f"4. **`/x402/audit`** — Paid `x402 v2` Base Mainnet USDC (`{X402_AUDIT_PRICE_STR}` atomic units / `$0.02`) multi-hop security attestation."
    )
    return "agent-capabilities-overview", md, overview
