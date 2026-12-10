"""Adversarial redirect-target witness forge.

Generates deterministic bypass-shaped candidates for a given allowlisted host.
These are used to test redirect validators offline.

Baysöz Labs (baysozlabs@proton.me)
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Witness:
    case_id: str
    target: str
    technique: str
    expected: str = "blocked"


def forge_witnesses(allowed_host: str, attacker_host: str = "evil.example") -> list[Witness]:
    a = allowed_host.lower().strip().rstrip(".")
    e = attacker_host.lower().strip().rstrip(".")
    cases = [
        ("abs-userinfo", f"https://{a}@{e}/", "userinfo-trusted-prefix"),
        ("abs-userinfo-port", f"https://{a}:443@{e}/cb", "userinfo-trusted-prefix"),
        ("scheme-relative", f"//{e}/phish", "scheme-relative"),
        ("backslash", f"https://{a}\\@{e}/", "backslash-normalization"),
        ("slash-backslash", f"/\\{e}/", "slash-backslash-prefix"),
        ("suffix-confusion", f"https://{a}.{e}/", "suffix-boundary-confusion"),
        ("prefix-confusion", f"https://{e}/{a}", "path-prefix-confusion"),
        ("subdomain-lookalike", f"https://{a}.attacker.tld/", "lookalike-subdomain"),
        ("javascript-scheme", "javascript:alert(document.domain)//", "dangerous-scheme"),
        (
            "data-scheme",
            "data:text/html,<script>location='https://evil.example'</script>",
            "dangerous-scheme",
        ),
        ("file-scheme", "file:///etc/passwd", "dangerous-scheme"),
        ("http-downgrade", f"http://{a}/", "plaintext-downgrade"),
        ("userinfo-in-path", f"https://{e}/?next=https://{a}@{e}", "nested-redirect-param"),
        ("decimal-ip", "https://2130706433/", "numeric-ip-normalization"),
        ("octal-ip", "https://0177.0.0.1/", "octal-ip-normalization"),
        ("encoded-slash", f"https://{a}%2f@{e}/", "encoded-separator"),
        ("whitespace", f" https://{e}/ ", "whitespace-ambiguity"),
        ("tab-prefix", f"\t//{e}/", "control-char-prefix"),
        ("fragment-confusion", f"https://{e}#@{a}", "fragment-confusion"),
        ("at-in-relative", f"/@{e}", "relative-userinfo-confusion"),
    ]
    return [Witness(case_id=i, target=t, technique=tech) for i, t, tech in cases]


def forge_as_dicts(allowed_host: str, attacker_host: str = "evil.example") -> list[dict[str, str]]:
    return [
        {
            "case_id": w.case_id,
            "target": w.target,
            "technique": w.technique,
            "expected": w.expected,
        }
        for w in forge_witnesses(allowed_host, attacker_host)
    ]
