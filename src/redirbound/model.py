"""URL parsing and canonicalization model.

Baysöz Labs (baysozlabs@proton.me)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit, unquote_to_bytes
import ipaddress
import re


CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
WHITESPACE_RE = re.compile(r"[\s]")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
HOST_ALLOWED_RE = re.compile(r"^[A-Za-z0-9._:\-\[\]]+$")


@dataclass(frozen=True)
class ParsedURL:
    raw: str
    scheme: str
    username: str
    password: str
    hostname: str
    port: Optional[int]
    path: str
    query: str
    fragment: str
    has_userinfo: bool
    has_backslash: bool
    has_controls: bool
    has_whitespace: bool
    has_at: bool
    is_scheme_relative: bool
    is_absolute: bool
    parse_error: Optional[str] = None
    normalized_host: str = ""
    host_kind: str = "name"  # name|ipv4|ipv6|invalid


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    target: str
    evidence: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "target": self.target,
            "evidence": dict(self.evidence),
        }


def _normalize_hostname(hostname: str) -> tuple[str, str]:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return "", "invalid"
    # IPv6 in brackets
    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1]
        try:
            ip = ipaddress.ip_address(inner)
            return str(ip).lower(), "ipv6"
        except ValueError:
            return host, "invalid"
    # Try IPv4 / IPv4-mapped / integer forms
    try:
        # ipaddress handles decimal ints and dotted quads
        if host.isdigit():
            ip = ipaddress.ip_address(int(host))
            return str(ip), "ipv4"
        # dotted quad with possible octal/hex-like segments: be conservative
        if re.fullmatch(r"[0-9.]+", host):
            parts = host.split(".")
            if len(parts) == 4:
                nums: list[int] = []
                for p in parts:
                    if p == "":
                        return host, "invalid"
                    if len(p) > 1 and p.startswith("0"):
                        # octal/ambiguous
                        try:
                            nums.append(int(p, 8))
                        except ValueError:
                            return host, "invalid"
                    else:
                        nums.append(int(p))
                if all(0 <= n <= 255 for n in nums):
                    ip = ipaddress.ip_address(".".join(str(n) for n in nums))
                    return str(ip), "ipv4"
            # fallthrough: try ipaddress
        ip = ipaddress.ip_address(host)
        return str(ip), "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        pass
    # DNS name
    if not HOST_ALLOWED_RE.fullmatch(host):
        return host, "invalid"
    return host, "name"


def _decode_percent(host: str) -> str:
    try:
        raw = unquote_to_bytes(host)
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return host


def parse_url(raw: str) -> ParsedURL:
    has_backslash = "\\" in raw
    has_controls = bool(CONTROL_RE.search(raw))
    has_whitespace = bool(WHITESPACE_RE.search(raw))
    stripped = raw.strip()
    is_scheme_relative = stripped.startswith("//")

    error: Optional[str] = None
    scheme = username = password = hostname = path = query = fragment = ""
    port: Optional[int] = None
    normalized_host = ""
    host_kind = "name"
    is_absolute = False

    try:
        # Pre-normalize backslashes for parsing insight but keep flag.
        candidate = stripped.replace("\\", "/") if has_backslash else stripped
        # Handle scheme-relative
        if candidate.startswith("//"):
            parts = urlsplit("http:" + candidate)
            scheme = ""  # scheme-relative
        else:
            parts = urlsplit(candidate)
            scheme = (parts.scheme or "").lower()
        username = parts.username or ""
        password = parts.password or ""
        hostname = parts.hostname or ""
        # urlsplit may keep brackets in hostname oddly; normalize
        if hostname:
            hostname = hostname
        try:
            port = parts.port
        except ValueError:
            port = None
            error = "invalid-port"
        path = parts.path or ""
        query = parts.query or ""
        fragment = parts.fragment or ""
        is_absolute = bool(scheme) or is_scheme_relative
        if hostname:
            decoded = _decode_percent(hostname)
            normalized_host, host_kind = _normalize_hostname(decoded)
        elif scheme in ("mailto", "data", "javascript", "blob"):
            normalized_host = ""
            host_kind = "opaque"
        else:
            normalized_host = ""
            host_kind = "none"
    except Exception as exc:  # noqa: BLE001 - defensive parse boundary
        error = f"parse-error:{type(exc).__name__}"

    # Additional structural signals
    if scheme and not SCHEME_RE.fullmatch(scheme):
        error = error or "invalid-scheme"

    return ParsedURL(
        raw=raw,
        scheme=scheme,
        username=username,
        password=password,
        hostname=hostname or "",
        port=port,
        path=path,
        query=query,
        fragment=fragment,
        has_userinfo=bool(
            username
            or password
            or (
                "@" in raw.split("?", 1)[0].split("#", 1)[0]
                and (scheme or is_scheme_relative)
            )
        ),
        has_backslash=has_backslash,
        has_controls=has_controls,
        has_whitespace=has_whitespace,
        has_at="@" in raw,
        is_scheme_relative=is_scheme_relative,
        is_absolute=is_absolute,
        parse_error=error,
        normalized_host=normalized_host,
        host_kind=host_kind,
    )
