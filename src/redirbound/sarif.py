"""SARIF 2.1.0 output.

Baysöz Labs (baysozlabs@proton.me)
"""

from __future__ import annotations

from typing import Any

from . import __version__

RULES: list[dict[str, Any]] = [
    {
        "id": "RB001",
        "name": "ControlOrWhitespace",
        "short": "Control/whitespace in redirect target",
        "level": "error",
    },
    {
        "id": "RB002",
        "name": "BackslashNormalization",
        "short": "Backslash in redirect target",
        "level": "error",
    },
    {
        "id": "RB003",
        "name": "SchemeRelative",
        "short": "Scheme-relative redirect target",
        "level": "error",
    },
    {"id": "RB004", "name": "ParseAnomaly", "short": "URL parse anomaly", "level": "warning"},
    {
        "id": "RB005",
        "name": "RelativeUserinfoConfusion",
        "short": "Relative target contains userinfo marker",
        "level": "error",
    },
    {
        "id": "RB006",
        "name": "AmbiguousTarget",
        "short": "Ambiguous non-absolute target",
        "level": "warning",
    },
    {
        "id": "RB010",
        "name": "DangerousScheme",
        "short": "Dangerous redirect scheme",
        "level": "error",
    },
    {
        "id": "RB011",
        "name": "DisallowedScheme",
        "short": "Scheme not allowed by policy",
        "level": "error",
    },
    {
        "id": "RB012",
        "name": "PlaintextHttp",
        "short": "Plaintext HTTP redirect",
        "level": "warning",
    },
    {
        "id": "RB013",
        "name": "UserinfoBypass",
        "short": "Userinfo-based allowlist bypass indicator",
        "level": "error",
    },
    {"id": "RB013W", "name": "UserinfoPresent", "short": "Userinfo present", "level": "note"},
    {"id": "RB014", "name": "InvalidHost", "short": "Missing or invalid host", "level": "error"},
    {
        "id": "RB020",
        "name": "HostBoundaryEscape",
        "short": "Redirect escapes allowed host boundary",
        "level": "error",
    },
    {
        "id": "RB021",
        "name": "PathBoundaryEscape",
        "short": "Redirect escapes allowed path boundary",
        "level": "warning",
    },
    {
        "id": "RB022",
        "name": "NonDefaultPort",
        "short": "Non-default redirect port",
        "level": "note",
    },
    {
        "id": "RB023",
        "name": "NumericHostNormalization",
        "short": "Numeric host normalization mismatch",
        "level": "error",
    },
    {
        "id": "RB024",
        "name": "EncodedSeparator",
        "short": "Encoded slash/backslash present",
        "level": "warning",
    },
]

_SEVERITY_TO_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def to_sarif(scan_result: dict[str, Any]) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for item in scan_result.get("results", []):
        target = str(item.get("target", ""))
        for finding in item.get("findings", []):
            rule_id = str(finding.get("rule_id", "RB000"))
            severity = str(finding.get("severity", "MEDIUM"))
            message = str(finding.get("message", ""))
            evidence = finding.get("evidence", {})
            results.append(
                {
                    "ruleId": rule_id,
                    "level": _SEVERITY_TO_LEVEL.get(severity.upper(), "warning"),
                    "message": {"text": f"{message} | target={target}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "redirect-targets.txt"},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "properties": {
                        "target": target,
                        "severity": severity,
                        "evidence": evidence,
                    },
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "redirbound",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-redirbound",
                        "organization": "Baysöz Labs",
                        "contact": {"email": "baysozlabs@proton.me"},
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["short"]},
                                "defaultConfiguration": {"level": r["level"]},
                                "properties": {
                                    "precision": "high",
                                    "tags": ["security", "open-redirect", "appsec"],
                                },
                            }
                            for r in RULES
                        ],
                    }
                },
                "results": results,
            }
        ],
    }
