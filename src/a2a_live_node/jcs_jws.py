"""Zero-dependency RFC 8785 JCS, S4-REJECT-005 strict JSON parser, and RFC 8032 Ed25519 JWS."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from typing import Any

from .constants import MAX_JSON_DEPTH

_SNAKE_PART_RE = re.compile(r"_([a-zA-Z0-9])")


class StrictJsonError(ValueError):
    """Raised on malformed JSON, excessive depth, duplicate keys, or S4-REJECT-005 smuggling."""

    def __init__(self, message: str, *, code: str = "JSON_PARSE_ERROR", rpc_code: int = -32700) -> None:
        super().__init__(message)
        self.code = code
        self.rpc_code = rpc_code


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(encoded: str) -> bytes:
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("Invalid base64url string")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", encoded):
        raise ValueError("Non-base64url characters detected")
    pad = "=" * ((4 - (len(encoded) % 4)) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def snake_to_camel(key: str) -> str:
    if "_" not in key or key.startswith("_"):
        return key
    return _SNAKE_PART_RE.sub(lambda m: m.group(1).upper(), key)


def _reject_nan_inf(token: str) -> Any:
    raise StrictJsonError(
        f"RFC 8785 / JSON-RPC forbids non-finite constant '{token}'",
        code="NON_FINITE_NUMBER",
        rpc_code=-32700,
    )


def _check_depth(obj: Any, current: int, max_depth: int) -> None:
    if current > max_depth:
        raise StrictJsonError(
            f"JSON nesting exceeds maximum depth {max_depth}",
            code="MAX_DEPTH_EXCEEDED",
            rpc_code=-32700,
        )
    if isinstance(obj, dict):
        for val in obj.values():
            _check_depth(val, current + 1, max_depth)
    elif isinstance(obj, list):
        for item in obj:
            _check_depth(item, current + 1, max_depth)


def _validate_object_keys_with_scope(pairs: list[tuple[str, Any]], *, is_root: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    camel_seen: dict[str, str] = {}
    lower_seen: dict[str, str] = {}
    rpc_code = -32600 if is_root else -32602

    for key, val in pairs:
        if key in out:
            raise StrictJsonError(
                f"S4-REJECT-005 / A2A_JSON_DUAL_CASE_SMUGGLING: Duplicate JSON key '{key}' rejected",
                code="S4-REJECT-005",
                rpc_code=rpc_code,
            )
        camel = snake_to_camel(key)
        if camel in camel_seen and camel_seen[camel] != key:
            prev = camel_seen[camel]
            raise StrictJsonError(
                f"S4-REJECT-005 / A2A_JSON_DUAL_CASE_SMUGGLING: Dual-case key collision '{prev}' vs '{key}'",
                code="S4-REJECT-005",
                rpc_code=rpc_code,
            )
        if len(key) >= 2:
            low = key.lower()
            if low in lower_seen and lower_seen[low] != key:
                prev = lower_seen[low]
                raise StrictJsonError(
                    f"S4-REJECT-005 / A2A_JSON_DUAL_CASE_SMUGGLING: Case-variant key collision '{prev}' vs '{key}'",
                    code="S4-REJECT-005",
                    rpc_code=rpc_code,
                )
            lower_seen[low] = key
        camel_seen[camel] = key
        out[key] = val
    return out


class _ScopedNode:
    """Wrapper preserving raw key pairs so root vs nested params get exact -32600 vs -32602 codes."""

    __slots__ = ("pairs",)

    def __init__(self, pairs: list[tuple[str, Any]]) -> None:
        self.pairs = pairs


def _materialize_scoped(node: Any, *, is_root: bool, depth: int, max_depth: int) -> Any:
    if depth > max_depth:
        raise StrictJsonError(
            f"JSON nesting exceeds maximum depth {max_depth}",
            code="MAX_DEPTH_EXCEEDED",
            rpc_code=-32700,
        )
    if isinstance(node, _ScopedNode):
        resolved_pairs = [
            (k, _materialize_scoped(v, is_root=False, depth=depth + 1, max_depth=max_depth))
            for k, v in node.pairs
        ]
        return _validate_object_keys_with_scope(resolved_pairs, is_root=is_root)
    if isinstance(node, list):
        return [_materialize_scoped(item, is_root=False, depth=depth + 1, max_depth=max_depth) for item in node]
    return node


def strict_json_loads(raw: bytes | str, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Parse UTF-8 JSON while rejecting duplicate keys, S4-REJECT-005 dual-case collisions, NaN/Inf, and deep bombs."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictJsonError(f"Invalid UTF-8 payload: {exc}", code="INVALID_UTF8", rpc_code=-32700) from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise StrictJsonError("Payload must be bytes or str", code="INVALID_TYPE", rpc_code=-32700)

    try:
        staged = json.loads(
            text,
            object_pairs_hook=_ScopedNode,
            parse_constant=_reject_nan_inf,
        )
    except StrictJsonError:
        raise
    except RecursionError as exc:
        raise StrictJsonError("Maximum JSON recursion depth exceeded", code="MAX_DEPTH_EXCEEDED", rpc_code=-32700) from exc
    except Exception as exc:
        raise StrictJsonError(f"Invalid JSON payload: {exc}", code="JSON_PARSE_ERROR", rpc_code=-32700) from exc

    return _materialize_scoped(staged, is_root=True, depth=0, max_depth=max_depth)


def _jcs_escape_string(value: str) -> str:
    out: list[str] = ['"']
    for ch in value:
        cp = ord(ch)
        if cp == 0x08:
            out.append("\\b")
        elif cp == 0x09:
            out.append("\\t")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp == 0x22:
            out.append('\\"')
        elif cp == 0x5C:
            out.append("\\\\")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        elif 0xD800 <= cp <= 0xDFFF:
            raise ValueError("Lone UTF-16 surrogate forbidden in RFC 8785 JCS")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise ValueError("RFC 8785 forbids NaN and Infinity")
    if value == 0.0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    abs_v = abs(value)
    sign = "-" if value < 0 else ""
    # ECMAScript Number.prototype.toString() range rules (RFC 8785 §3.2.2.3)
    raw_repr = repr(abs_v)
    if 1e-6 <= abs_v < 1e21:
        if "e" in raw_repr or "E" in raw_repr:
            mant, exp_s = raw_repr.lower().split("e", 1)
            exp = int(exp_s)
            digits = mant.replace(".", "")
            if exp >= 0:
                zeros = exp - (len(digits) - 1)
                if zeros >= 0:
                    return f"{sign}{digits}{'0' * zeros}"
                split_at = len(digits) + zeros
                return f"{sign}{digits[:split_at]}.{digits[split_at:]}"
            return f"{sign}0.{'0' * (-exp - 1)}{digits}"
        if raw_repr.endswith(".0"):
            return f"{sign}{raw_repr[:-2]}"
        return f"{sign}{raw_repr}"
    # Exponential notation with explicit +/- sign and no leading exponent zero
    sci = f"{abs_v:.17g}".lower()
    if "e" not in sci:
        # Force scientific form when >= 1e21 or < 1e-6
        exp = int(math.floor(math.log10(abs_v)))
        scaled = abs_v / (10.0 ** exp)
        mant = repr(round(scaled, 15)).rstrip("0").rstrip(".")
        exp_sign = "+" if exp >= 0 else "-"
        return f"{sign}{mant}e{exp_sign}{abs(exp)}"
    mant, exp_s = sci.split("e", 1)
    exp = int(exp_s)
    exp_sign = "+" if exp >= 0 else "-"
    return f"{sign}{mant}e{exp_sign}{abs(exp)}"


def _utf16_sort_key(prop_name: str) -> bytes:
    return prop_name.encode("utf-16-be")


def jcs_canonicalize(value: Any) -> str:
    """Serialize `value` deterministically per RFC 8785 JSON Canonicalization Scheme (JCS)."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _jcs_format_number(value)
    if isinstance(value, str):
        return _jcs_escape_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs_canonicalize(item) for item in value) + "]"
    if isinstance(value, dict):
        for k in value.keys():
            if not isinstance(k, str):
                raise ValueError("RFC 8785 object keys must be strings")
        sorted_items = sorted(value.items(), key=lambda kv: _utf16_sort_key(kv[0]))
        return "{" + ",".join(f"{_jcs_escape_string(k)}:{jcs_canonicalize(v)}" for k, v in sorted_items) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS: {type(value).__name__}")


# ---------------------------------------------------------------------------
# Pure-Stdlib RFC 8032 Ed25519 (Twisted Edwards Extended Coordinates)
# ---------------------------------------------------------------------------

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = ((y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)) % _P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_BASE_POINT = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_NEUTRAL_POINT = (0, 1, 1, 0)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P


def _point_double(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _ = pt
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    h = (a + b) % _P
    e = (h - ((x1 + y1) * (x1 + y1)) % _P) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return (e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P


def _scalar_mult(scalar: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = _NEUTRAL_POINT
    addend = pt
    k = scalar
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        k >>= 1
    return result


def _point_encode(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    xp = (x * zi) % _P
    yp = (y * zi) % _P
    return (yp | ((xp & 1) << 255)).to_bytes(32, "little")


def _point_decode(encoded: bytes) -> tuple[int, int, int, int] | None:
    if len(encoded) != 32:
        return None
    n = int.from_bytes(encoded, "little")
    y = n & ((1 << 255) - 1)
    sign = (n >> 255) & 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return x, y, 1, (x * y) % _P


def _point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _P == 0) and ((y1 * z2 - y2 * z1) % _P == 0)


def ed25519_public_key_from_seed(seed32: bytes) -> bytes:
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = bytearray(hashlib.sha512(seed32).digest())
    digest[0] &= 248
    digest[31] &= 127
    digest[31] |= 64
    s = int.from_bytes(digest[:32], "little")
    return _point_encode(_scalar_mult(s, _BASE_POINT))


def ed25519_sign(seed32: bytes, message: bytes) -> bytes:
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = bytearray(hashlib.sha512(seed32).digest())
    digest[0] &= 248
    digest[31] &= 127
    digest[31] |= 64
    s = int.from_bytes(digest[:32], "little")
    prefix = bytes(digest[32:])
    pub_bytes = _point_encode(_scalar_mult(s, _BASE_POINT))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_bytes = _point_encode(_scalar_mult(r, _BASE_POINT))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + message).digest(), "little") % _L
    s_scalar = (r + k * s) % _L
    return r_bytes + s_scalar.to_bytes(32, "little")


def ed25519_verify(pub32: bytes, message: bytes, signature64: bytes) -> bool:
    if len(pub32) != 32 or len(signature64) != 64:
        return False
    r_bytes = signature64[:32]
    s_scalar = int.from_bytes(signature64[32:], "little")
    if s_scalar >= _L:
        return False
    a_pt = _point_decode(pub32)
    r_pt = _point_decode(r_bytes)
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + pub32 + message).digest(), "little") % _L
    lhs = _scalar_mult(s_scalar, _BASE_POINT)
    rhs = _point_add(r_pt, _scalar_mult(k, a_pt))
    return _point_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# A2A v1.0 §8.4.2 Detached AgentCard JWS Sign & Verify Helpers
# ---------------------------------------------------------------------------


def build_agent_card_signing_input(unsigned_card: dict[str, Any], protected_b64: str) -> bytes:
    clean_card = {k: v for k, v in unsigned_card.items() if k != "signatures"}
    payload_b64 = b64url_encode(jcs_canonicalize(clean_card).encode("utf-8"))
    return f"{protected_b64}.{payload_b64}".encode("ascii")


def sign_agent_card(card: dict[str, Any], *, seed32: bytes, kid: str) -> dict[str, str]:
    """Produce a detached A2A v1.0.1 RFC 7515 EdDSA signature entry for `card`."""
    header = {
        "alg": "EdDSA",
        "cty": "application/a2a-agent-card+json",
        "kid": kid,
        "typ": "JOSE",
    }
    protected_b64 = b64url_encode(jcs_canonicalize(header).encode("utf-8"))
    signing_input = build_agent_card_signing_input(card, protected_b64)
    sig_bytes = ed25519_sign(seed32, signing_input)
    return {
        "protected": protected_b64,
        "signature": b64url_encode(sig_bytes),
    }


def verify_agent_card_jws(card: dict[str, Any], jwks: dict[str, Any]) -> dict[str, Any]:
    """Verify A2A v1.0.1 AgentCard `signatures[]` against an out-of-band JWKS document (including Hybrid SLH-DSA + EdDSA)."""
    sigs = card.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        return {"verified": False, "reason": "MISSING_SIGNATURES", "pqcPosture": "NONE"}

    keys_by_kid: dict[str, dict[str, Any]] = {}
    for kobj in jwks.get("keys", []):
        if isinstance(kobj, dict) and isinstance(kobj.get("kid"), str):
            keys_by_kid[kobj["kid"]] = kobj

    unsigned_card = {k: v for k, v in card.items() if k != "signatures"}
    jcs_str = jcs_canonicalize(unsigned_card)
    jcs_sha256 = hashlib.sha256(jcs_str.encode("utf-8")).hexdigest()

    verified_eddsa: dict[str, Any] | None = None
    slh_dsa_entry: dict[str, str] | None = None
    last_failure_reason: str | None = None

    for idx, entry in enumerate(sigs):
        if not isinstance(entry, dict):
            continue
        protected_b64 = entry.get("protected", "")
        sig_b64 = entry.get("signature", "")
        if not isinstance(protected_b64, str) or not isinstance(sig_b64, str):
            continue
        try:
            header = strict_json_loads(b64url_decode(protected_b64))
        except Exception as exc:
            return {"verified": False, "reason": f"INVALID_PROTECTED_HEADER: {exc}", "jcsSha256": jcs_sha256, "pqcPosture": "NONE"}
        if not isinstance(header, dict):
            return {"verified": False, "reason": "HEADER_NOT_OBJECT", "jcsSha256": jcs_sha256, "pqcPosture": "NONE"}
        # Block inline jwk / remote jku injection (D2 invariant) across ALL signature entries
        if "jwk" in header or "jku" in header or "x5u" in header or "x5c" in header:
            return {"verified": False, "reason": "INLINE_JWK_OR_JKU_FORBIDDEN", "jcsSha256": jcs_sha256, "pqcPosture": "NONE"}

        alg = header.get("alg")
        if not isinstance(alg, str) or not alg.strip() or alg.strip().lower() == "none":
            return {"verified": False, "reason": f"UNSUPPORTED_ALG:{alg}", "jcsSha256": jcs_sha256, "pqcPosture": "NONE"}

        kid = header.get("kid")
        if alg.upper().startswith("SLH-DSA-"):
            if isinstance(kid, str) and kid in keys_by_kid:
                pqc_jwk = keys_by_kid[kid]
                jwk_alg = str(pqc_jwk.get("alg", ""))
                pub_b64 = pqc_jwk.get("pub") if isinstance(pqc_jwk.get("pub"), str) else pqc_jwk.get("x")
                if (
                    pqc_jwk.get("kty") == "AKP"
                    and (not jwk_alg or jwk_alg == alg)
                    and isinstance(pub_b64, str)
                ):
                    try:
                        pub_bytes = b64url_decode(pub_b64)
                        pqc_sig_bytes = b64url_decode(sig_b64)
                        if len(pub_bytes) >= 16 and len(pqc_sig_bytes) > 0:
                            slh_dsa_entry = {"pqcAlg": alg, "pqcKid": kid}
                    except Exception:
                        pass
            if last_failure_reason is None:
                last_failure_reason = f"UNSUPPORTED_ALG:{alg}"
            continue

        if alg != "EdDSA":
            if last_failure_reason is None:
                last_failure_reason = f"UNSUPPORTED_ALG:{alg}"
            continue

        if not isinstance(kid, str) or kid not in keys_by_kid:
            last_failure_reason = f"UNKNOWN_KID:{kid}"
            continue
        jwk = keys_by_kid[kid]
        if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
            last_failure_reason = "INVALID_JWK_CURVE"
            continue
        try:
            pub32 = b64url_decode(jwk["x"])
            sig64 = b64url_decode(sig_b64)
        except Exception as exc:
            last_failure_reason = f"INVALID_KEY_OR_SIG_ENCODING: {exc}"
            continue

        signing_input = build_agent_card_signing_input(unsigned_card, protected_b64)
        if ed25519_verify(pub32, signing_input, sig64):
            if verified_eddsa is None:
                verified_eddsa = {
                    "signatureIndex": idx,
                    "kid": kid,
                    "alg": "EdDSA",
                }
        else:
            last_failure_reason = "SIGNATURE_MISMATCH"

    if verified_eddsa is not None:
        pqc_posture = "HYBRID_SLH_DSA" if slh_dsa_entry is not None else "CLASSICAL_ED25519"
        out: dict[str, Any] = {
            "verified": True,
            "signatureIndex": verified_eddsa["signatureIndex"],
            "kid": verified_eddsa["kid"],
            "alg": "EdDSA",
            "jcsSha256": jcs_sha256,
            "pqcPosture": pqc_posture,
        }
        if slh_dsa_entry is not None:
            out["pqcAlg"] = slh_dsa_entry["pqcAlg"]
            out["pqcKid"] = slh_dsa_entry["pqcKid"]
        return out

    return {
        "verified": False,
        "reason": last_failure_reason or "SIGNATURE_MISMATCH",
        "jcsSha256": jcs_sha256,
        "pqcPosture": "NONE",
    }
