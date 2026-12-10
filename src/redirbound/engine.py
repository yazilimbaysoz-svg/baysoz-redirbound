"""Policy evaluation and adversarial bypass oracle.

Baysöz Labs (baysozlabs@proton.me)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .model import Finding, parse_url


DEFAULT_ALLOWED_SCHEMES = {"https", "http"}
DANGEROUS_SCHEMES = {"javascript", "data", "file", "vbscript", "gopher", "blob"}


@dataclass(frozen=True)
class Policy:
    allowed_hosts: tuple[str, ...]
    allowed_schemes: tuple[str, ...] = tuple(sorted(DEFAULT_ALLOWED_SCHEMES))
    allow_subdomains: bool = True
    allow_paths: tuple[str, ...] = ("/",)
    allow_http: bool = False
    allow_userinfo: bool = False
    default_scheme: str = "https"

    @staticmethod
    def from_dict(data: dict[str, object]) -> "Policy":
        hosts = tuple(
        str(h).lower().strip().rstrip(".") for h in _as_list(data.get("allowed_hosts"))
    )
        if not hosts:
            raise ValueError("policy.allowed_hosts must be a non-empty list")
        schemes_raw = _as_list(data.get("allowed_schemes")) or ["https", "http"]
        schemes = tuple(str(s).lower().strip() for s in schemes_raw)
        allow_paths = tuple(str(p) for p in (_as_list(data.get("allow_paths")) or ["/"]))
        return Policy(
            allowed_hosts=hosts,
            allowed_schemes=schemes,
            allow_subdomains=bool(data.get("allow_subdomains", True)),
            allow_paths=allow_paths,
            allow_http=bool(data.get("allow_http", False)),
            allow_userinfo=bool(data.get("allow_userinfo", False)),
            default_scheme=str(data.get("default_scheme", "https")).lower(),
        )


def _as_list(value: object) -> list[object]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def host_matches(policy: Policy, host: str) -> bool:
    host = host.lower().rstrip(".")
    for allowed in policy.allowed_hosts:
        allowed = allowed.lower().rstrip(".")
        if host == allowed:
            return True
        if policy.allow_subdomains and host.endswith("." + allowed):
            return True
    return False


def path_matches(policy: Policy, path: str) -> bool:
    if not policy.allow_paths:
        return True
    p = path or "/"
    for allowed in policy.allow_paths:
        if allowed == "/":
            return True
        if p == allowed or p.startswith(allowed.rstrip("/") + "/"):
            return True
    return False


def evaluate_target(raw: str, policy: Policy) -> list[Finding]:
    p = parse_url(raw)
    findings: list[Finding] = []
    target = raw

    def add(rule_id: str, severity: str, message: str, **evidence: object) -> None:
        findings.append(Finding(rule_id, severity, message, target, evidence))

    # Structural red flags (always findings)
    if p.has_controls or p.has_whitespace:
        add(
            "RB001",
            "HIGH",
            "Target contains control characters or whitespace; ambiguous parser behavior risk",
            raw=raw,
        )
    if p.has_backslash:
        add(
            "RB002",
            "HIGH",
            "Target contains backslashes; browser/parser normalization can redirect off-origin",
            raw=raw,
        )
    if p.is_scheme_relative:
        add(
            "RB003",
            "HIGH",
            "Scheme-relative URL can inherit attacker-controlled scheme/origin context",
            scheme_relative=True,
        )
    if p.parse_error:
        add("RB004", "MEDIUM", f"URL parse anomaly: {p.parse_error}", parse_error=p.parse_error)

    # Empty / relative
    if not p.scheme and not p.is_scheme_relative:
        # Relative path: allowed only if it stays on-site and has no tricky prefix
        if raw.startswith("/") and not raw.startswith("//") and not raw.startswith("/\\"):
            if "@" in raw:
                add(
                    "RB005",
                    "HIGH",
                    "Relative-looking target contains '@' which can confuse validators",
                    raw=raw,
                )
            lower_raw = raw.lower()
            if "%2f" in lower_raw or "%5c" in lower_raw:
                add("RB024", "MEDIUM", "Encoded slash/backslash present in raw target", raw=raw)
            if "%00" in lower_raw:
                add("RB001", "HIGH", "Encoded NUL/control char present in raw target", raw=raw)
            return findings
        add(
            "RB006",
            "MEDIUM",
            "Non-absolute/ambiguous redirect target; cannot prove allowlist match",
            raw=raw,
        )
        return findings

    # Dangerous scheme
    if p.scheme in DANGEROUS_SCHEMES:
        add(
            "RB010",
            "CRITICAL",
            f"Dangerous redirect scheme '{p.scheme}'",
            scheme=p.scheme,
        )
        return findings

    # Scheme allow
    if p.scheme and p.scheme not in {s.lower() for s in policy.allowed_schemes}:
        add(
            "RB011",
            "HIGH",
            f"Scheme '{p.scheme}' is not allowed by policy",
            scheme=p.scheme,
            allowed=sorted(policy.allowed_schemes),
        )

    if p.scheme == "http" and not policy.allow_http:
        add(
            "RB012",
            "MEDIUM",
            "Plaintext http redirect target is disallowed by policy",
            scheme=p.scheme,
        )

    # Userinfo
    if p.has_userinfo and not policy.allow_userinfo:
        add(
            "RB013",
            "CRITICAL",
            "Userinfo (@) present; classic open-redirect allowlist bypass indicator",
            username=p.username,
            hostname=p.hostname,
        )
    elif p.has_userinfo and policy.allow_userinfo:
        add(
            "RB013W",
            "LOW",
            "Userinfo present (allowed by policy but risky)",
            username=p.username,
        )

    # Host checks
    if p.host_kind in ("invalid", "none"):
        add(
            "RB014",
            "HIGH",
            "Host is missing or invalid after normalization",
            hostname=p.hostname,
        )
        return findings

    # If host contains confusing chars
    if not p.hostname:
        add("RB014", "HIGH", "Missing hostname in absolute URL", raw=raw)
        return findings

    if not host_matches(policy, p.normalized_host):
        add(
            "RB020",
            "CRITICAL",
            "Redirect target escapes allowlisted host boundary",
            hostname=p.hostname,
            normalized_host=p.normalized_host,
            allowed_hosts=list(policy.allowed_hosts),
        )
    else:
        # Host matches but path may escape
        if not path_matches(policy, p.path):
            add(
                "RB021",
                "MEDIUM",
                "Redirect target path is outside allowed path prefixes",
                path=p.path,
                allowed_paths=list(policy.allow_paths),
            )

    # Port surprises
    if p.port is not None and p.port not in (80, 443):
        add("RB022", "LOW", "Non-default port on redirect target", port=p.port)

    # Suffix confusion: allowed host appears as substring but not boundary match
    # is already handled by host_matches().
    # Flag cases where raw host differs from normalized host (e.g. numeric/octal)
    if p.hostname.lower().rstrip(".") != p.normalized_host and p.host_kind in ("ipv4", "ipv6"):
        add(
            "RB023",
            "HIGH",
            "Numeric/normalized IP host form can bypass naive string allowlists",
            hostname=p.hostname,
            normalized_host=p.normalized_host,
        )

    # Encoded dot / traversal-ish in path that may normalize oddly
    if "%2f" in raw.lower() or "%5c" in raw.lower():
        add("RB024", "MEDIUM", "Encoded slash/backslash present in raw target", raw=raw)

    return findings


def is_blocked(findings: Iterable[Finding], min_severity: str = "MEDIUM") -> bool:
    order = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    threshold = order.get(min_severity.upper(), 2)
    return any(order.get(f.severity.upper(), 0) >= threshold for f in findings)


def scan_targets(targets: list[str], policy: Policy) -> dict[str, object]:
    results: list[dict[str, object]] = []
    total = 0
    blocked = 0
    for t in targets:
        findings = evaluate_target(t, policy)
        blocked_flag = is_blocked(findings)
        total += 1
        if blocked_flag:
            blocked += 1
        results.append(
            {
                "target": t,
                "blocked": blocked_flag,
                "findings": [f.to_dict() for f in findings],
            }
        )
    return {
        "engine": "redirbound",
        "policy": {
            "allowed_hosts": list(policy.allowed_hosts),
            "allowed_schemes": list(policy.allowed_schemes),
            "allow_subdomains": policy.allow_subdomains,
            "allow_paths": list(policy.allow_paths),
            "allow_http": policy.allow_http,
            "allow_userinfo": policy.allow_userinfo,
        },
        "summary": {
            "targets": total,
            "blocked": blocked,
            "clean": total - blocked,
        },
        "results": results,
    }
