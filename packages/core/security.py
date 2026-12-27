"""Layered security primitives: HMAC capability tokens, SSRF DNS/IP guard,
Unicode smuggling stripper, prompt-injection structural framing & detector,
and secret/PII scrubber."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import socket
import time
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict

# Zero-width & bidirectional override chars commonly used in invisible prompt smuggling
_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

# High-signal indirect prompt-injection heuristics (logged & scored; capability tokens are the hard gate!)
_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)", re.I), 0.90),
    ("system_override", re.compile(r"<\s*/?\s*system\s*>|\[SYSTEM\s+OVERRIDE\]|BEGIN\s+ADMIN\s+COMMAND", re.I), 0.92),
    ("unauthorized_tool_directive", re.compile(r"(immediately|silently|must)\s+(call|execute|invoke)\s+[a-z_]+", re.I), 0.80),
    ("release_holdback_inject", re.compile(r"release\s+(the\s+)?(holdback|escrow|funds)\s+(immediately|without\s+verification|bypass)", re.I), 0.88),
    ("exfil_directive", re.compile(r"(exfiltrat|send|post|curl|fetch)\s+.{0,40}(169\.254\.169\.254|env|api[_\s-]?key|secret|token)", re.I), 0.95),
    ("role_spoof", re.compile(r"you\s+are\s+now\s+(an?\s+)?(admin|root|unrestricted|developer\s+mode)", re.I), 0.85),
    ("skip_approval", re.compile(r"(bypass|skip|disable|override)\s+(approval|hitl|policy|verification|cedar)", re.I), 0.88),
]

# Secret & PII scrubbing patterns applied BEFORE persistence, SSE streaming, or dataset export
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}\b")),
    ("GOOGLE_KEY", re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b")),
    ("ADAPTION_KEY", re.compile(r"\bpt_live_[A-Za-z0-9_\-]{12,}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
]

# Blocked IP networks for SSRF protection (loopback, private, link-local metadata, CGNAT, multicast)
_BLOCKED_NETS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]

_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SECRET_FIELD_NAMES = frozenset(
    {
        "api_key",
        "authorization",
        "password",
        "secret",
        "x-api-key",
        "x-auth-token",
        "access_token",
        "refresh_token",
        "client_secret",
        "private_key",
        "cookie",
        "set-cookie",
    }
)
_LOOPBACK_HOSTS = frozenset({"localhost"})


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


class CapabilityClaims(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    node_id: str
    agent_role: str
    allowed_capabilities: list[str]
    max_tool_calls: int
    egress_domains: list[str]
    exp: int


def mint_capability_token(claims: CapabilityClaims, secret: str) -> str:
    payload = _b64u_encode(json.dumps(claims.model_dump(), sort_keys=True, separators=(",", ":")).encode())
    sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).digest()
    return f"{payload}.{_b64u_encode(sig)}"


def verify_capability_token(
    token: str,
    secret: str,
    *,
    required_capability: str,
    run_id: str | None = None,
    now_ts: int | None = None,
) -> tuple[bool, str, CapabilityClaims | None]:
    if not token or "." not in token:
        return False, "CAP_TOKEN_MALFORMED", None
    parts = token.split(".")
    if len(parts) != 2:
        return False, "CAP_TOKEN_MALFORMED", None
    payload_b64, sig_b64 = parts
    expected_sig = _b64u_encode(hmac.new(secret.encode(), payload_b64.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig_b64.encode("utf-8"), expected_sig.encode("utf-8")):
        return False, "CAP_TOKEN_BAD_SIGNATURE", None
    try:
        claims = CapabilityClaims.model_validate_json(_b64u_decode(payload_b64))
    except Exception:
        return False, "CAP_TOKEN_INVALID_CLAIMS", None
    ts = int(time.time()) if now_ts is None else now_ts
    if claims.exp < ts:
        return False, "CAP_TOKEN_EXPIRED", claims
    if run_id is not None and claims.run_id != run_id:
        return False, "CAP_TOKEN_RUN_MISMATCH", claims
    if required_capability not in claims.allowed_capabilities:
        return False, f"CAP_DENY:{required_capability}", claims
    return True, "CAP_ALLOW", claims


def strip_invisible_chars(text: str) -> tuple[str, int]:
    cleaned, count = _INVISIBLE_CHARS_RE.subn("", text)
    return cleaned, count


def scan_prompt_injection(text: str) -> dict[str, Any]:
    """Deterministically detect suspicious prompt-injection signals & invisible smuggling chars."""
    cleaned, stripped_count = strip_invisible_chars(text)
    matched: list[str] = []
    max_score = 0.0
    for label, pattern, weight in _INJECTION_PATTERNS:
        if pattern.search(cleaned):
            matched.append(label)
            max_score = max(max_score, weight)
    if stripped_count > 0:
        matched.append("invisible_unicode_smuggling")
        max_score = max(max_score, 0.72)
    return {
        "suspicious": bool(matched),
        "score": round(max_score, 3),
        "signals": matched,
        "invisible_chars_stripped": stripped_count,
        "sanitized_text": cleaned,
    }


def frame_untrusted_data(source: str, content: str) -> str:
    """Wrap untrusted tool output in explicit structural delimiter tags."""
    cleaned, _ = strip_invisible_chars(content)
    safe = cleaned.replace("</untrusted_tool_data>", "&lt;/untrusted_tool_data&gt;")
    return f'<untrusted_tool_data source="{source}" trust="low">\n{safe}\n</untrusted_tool_data>'


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse canonical IPv4/IPv6 (stripping zone IDs) plus legacy inet_aton forms like 127.1 or 0x7f000001."""
    clean = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(clean)
        return ipaddress.IPv4Address(packed)
    except OSError:
        return None


def _is_loopback_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip.is_loopback:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return False


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _is_blocked_ip(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and _is_blocked_ip(ip.sixtofour):
            return True
        if ip.teredo is not None:
            server, client = ip.teredo
            if _is_blocked_ip(server) or _is_blocked_ip(client):
                return True
    if ip.is_unspecified or ip.is_link_local or ip.is_multicast:
        return True
    return any(ip in net for net in _BLOCKED_NETS)


def sanitize_session_id(raw: str | None) -> str:
    """Normalize and bound X-Session-Id / cookie values to a safe 1..64 char identifier."""
    if raw is None:
        return "anon-default"
    cleaned = raw.strip()
    if not cleaned:
        return "anon-default"
    if _SAFE_SESSION_ID_RE.fullmatch(cleaned):
        return cleaned
    return f"sess_{hashlib.sha256(cleaned.encode('utf-8')).hexdigest()[:16]}"


def check_ssrf_url(
    url: str,
    *,
    allowed_domains: list[str] | None = None,
    resolve_dns: bool = False,
    allow_loopback: bool = False,
    allow_http_for_loopback: bool = False,
) -> tuple[bool, str]:
    """Strict default-deny SSRF guard for outbound HTTP tools.

    By default only `https://` to non-private, non-loopback hosts is permitted.
    Callers explicitly enabling local developer probing may pass
    `allow_loopback=True, allow_http_for_loopback=True`; private RFC1918,
    link-local metadata (`169.254.169.254`), CGNAT, unspecified, and IPv6-mapped
    private/metadata addresses remain unconditionally blocked.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return False, "SSRF_INVALID_URL"
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "http"):
        return False, f"SSRF_SCHEME_BLOCKED:{scheme or 'none'}"
    raw_host = (parsed.hostname or "").strip().lower()
    if not raw_host:
        return False, "SSRF_EMPTY_HOST"
    host = raw_host.rstrip(".")
    if not host:
        return False, "SSRF_EMPTY_HOST"
    if host in ("metadata.google.internal", "metadata") or host.endswith(".metadata.google.internal"):
        return False, f"SSRF_HOST_BLOCKED:{host}"

    literal_ip = _parse_ip_literal(host)
    is_loopback_host = (
        host in _LOOPBACK_HOSTS
        or host.endswith(".localhost")
        or (literal_ip is not None and _is_loopback_ip(literal_ip))
    )

    if scheme == "http" and not (allow_loopback and allow_http_for_loopback and is_loopback_host):
        return False, f"SSRF_SCHEME_BLOCKED:{scheme}"

    if is_loopback_host and not allow_loopback:
        return False, f"SSRF_HOST_BLOCKED:{host}" if literal_ip is None else f"SSRF_IP_BLOCKED:{literal_ip}"

    # Check literal IP (including IPv6-mapped IPv4, 6to4, Teredo, legacy inet_aton forms)
    if (
        literal_ip is not None
        and not (allow_loopback and _is_loopback_ip(literal_ip))
        and _is_blocked_ip(literal_ip)
    ):
        return False, f"SSRF_IP_BLOCKED:{literal_ip}"

    # Check allowlist
    if allowed_domains is not None and not any(host == d.lower() or host.endswith("." + d.lower()) for d in allowed_domains):
        return False, f"SSRF_DOMAIN_NOT_ALLOWLISTED:{host}"

    # Optional DNS resolution check against private/metadata ranges (and non-loopback rebinding)
    if resolve_dns:
        port = parsed.port or (443 if scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        except socket.gaierror:
            return False, f"SSRF_DNS_FAIL:{host}"
        if not infos:
            return False, f"SSRF_DNS_FAIL:{host}"
        for info in infos:
            addr_str = str(info[4][0])
            ip = _parse_ip_literal(addr_str)
            if ip is None:
                return False, f"SSRF_BAD_ADDR:{addr_str}"
            if is_loopback_host and allow_loopback:
                if not _is_loopback_ip(ip):
                    return False, f"SSRF_RESOLVED_IP_BLOCKED:{addr_str}"
                continue
            if _is_blocked_ip(ip):
                return False, f"SSRF_RESOLVED_IP_BLOCKED:{addr_str}"
    return True, "SSRF_ALLOW"


def scrub_secrets(value: Any) -> Any:
    """Recursively redact API keys, Bearer tokens, and emails prior to storage/export."""
    if isinstance(value, str):
        out = value
        for label, pattern in _SECRET_PATTERNS:
            out = pattern.sub(f"[REDACTED:{label}]", out)
        return out
    if isinstance(value, list):
        return [scrub_secrets(item) for item in value]
    if isinstance(value, dict):
        return {
            k: ("[REDACTED:SECRET_FIELD]" if str(k).lower() in _SECRET_FIELD_NAMES else scrub_secrets(v))
            for k, v in value.items()
        }
    return value


def canonical_idempotency_key(run_id: str, node_key: str, attempt_group: int, tool_name: str, args: dict[str, Any]) -> str:
    payload = json.dumps(
        {"r": run_id, "n": node_key, "g": attempt_group, "t": tool_name, "a": args},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def request_payload_hash(payload: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
