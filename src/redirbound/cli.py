"""CLI for redirbound.

Baysöz Labs (baysozlabs@proton.me)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __email__, __version__
from .engine import Policy, scan_targets
from .forge import forge_as_dicts
from .sarif import to_sarif

BANNER = f"redirbound {__version__} — Baysöz Labs ({__email__})"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="redirbound",
        description=(
            "Offline open-redirect allowlist bypass oracle and adversarial witness forge. "
            "Built by Baysöz Labs (baysozlabs@proton.me)."
        ),
        epilog="Baysöz Labs — baysozlabs@proton.me — https://github.com/yazilimbaysoz-svg",
    )
    p.add_argument("--version", action="version", version=BANNER)
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan redirect targets against an allowlist policy")
    scan.add_argument("--policy", required=True, help="Path to policy JSON file")
    scan.add_argument("--target", action="append", default=[], help="Redirect target (repeatable)")
    scan.add_argument("--targets-file", help="File with one redirect target per line")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="medium",
    )
    scan.add_argument("--out", help="Write output to file instead of stdout")

    forge = sub.add_parser(
        "forge",
        help="Generate adversarial bypass witnesses for an allowlisted host",
    )
    forge.add_argument(
        "--allow-host",
        required=True,
        help="Trusted allowlisted host (e.g. app.example.com)",
    )
    forge.add_argument(
        "--attacker-host",
        default="evil.example",
        help="Attacker-controlled host",
    )
    forge.add_argument("--format", choices=["text", "json"], default="text")
    forge.add_argument("--out", help="Write output to file instead of stdout")

    explain = sub.add_parser("explain", help="Explain a rule ID")
    explain.add_argument("rule_id")

    return p


def _load_targets(args: argparse.Namespace) -> list[str]:
    targets: list[str] = list(args.target or [])
    if args.targets_file:
        raw = Path(args.targets_file).read_text(encoding="utf-8")
        for line in raw.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            targets.append(s)
    if not targets:
        raise ValueError("no targets provided: use --target or --targets-file")
    return targets


def _load_policy(path: str) -> Policy:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("policy JSON must be an object")
    return Policy.from_dict(data)


def _severity_rank(name: str) -> int:
    return {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(name.lower(), 2)


def _should_fail(result: dict[str, Any], fail_on: str) -> bool:
    threshold = _severity_rank(fail_on)
    if threshold == 0:
        return False
    for item in result.get("results", []):
        for f in item.get("findings", []):
            sev = str(f.get("severity", "LOW")).lower()
            if _severity_rank(sev) >= threshold:
                return True
    return False


def _render_text(result: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(BANNER)
    s = result["summary"]
    lines.append(
        f"targets={s['targets']} blocked={s['blocked']} clean={s['clean']}"
    )
    for item in result.get("results", []):
        status = "BLOCKED" if item["blocked"] else "CLEAN"
        lines.append(f"[{status}] {item['target']}")
        for f in item.get("findings", []):
            lines.append(f"  - {f['severity']} {f['rule_id']}: {f['message']}")
    return "\n".join(lines)


RULE_EXPLAIN: dict[str, str] = {
    "RB001": (
        "Control characters or whitespace can make different parsers see different URLs."
    ),
    "RB002": (
        "Backslashes are normalized by some browsers but treated as path chars by others, "
        "enabling host confusion."
    ),
    "RB003": (
        "Scheme-relative URLs (//evil.example) inherit context and bypass naive scheme checks."
    ),
    "RB004": (
        "The URL could not be parsed cleanly; reject or normalize before allowlist comparison."
    ),
    "RB005": (
        "A relative-looking target contains '@', which can be reinterpreted as "
        "userinfo/host by some stacks."
    ),
    "RB006": (
        "The target is not an absolute URL and cannot be proven to stay within "
        "the allowlist boundary."
    ),
    "RB010": (
        "Dangerous schemes like javascript: or data: execute or render attacker content."
    ),
    "RB011": "The URL scheme is not in the allowlist (e.g., https only).",
    "RB012": "Plaintext http enables downgrade/MITM on redirect flows.",
    "RB013": (
        "Userinfo ('user@host') makes 'https://trusted@evil' look trusted to string checks "
        "but sends users to evil."
    ),
    "RB013W": "Userinfo is present; risky even when explicitly allowed.",
    "RB014": "The host is missing or invalid after normalization.",
    "RB020": "The normalized host is outside the allowlisted host boundary.",
    "RB021": "The path escapes the allowed path prefixes.",
    "RB022": "Non-default ports may reach unintended services on an otherwise trusted host.",
    "RB023": (
        "Numeric/octal IP forms can bypass string-based allowlists and normalize to "
        "unexpected hosts."
    ),
    "RB024": (
        "Encoded separators (%2f/%5c) can change how downstream components parse the URL."
    ),
}


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text + ("\n" if not text.endswith("\n") else ""), encoding="utf-8")
    else:
        sys.stdout.write(text + ("\n" if not text.endswith("\n") else ""))


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "explain":
        rid = args.rule_id.upper().strip()
        msg = RULE_EXPLAIN.get(rid)
        if not msg:
            sys.stderr.write(f"unknown rule: {rid}\n")
            return 2
        sys.stdout.write(f"{rid}: {msg}\n")
        return 0

    if args.command == "forge":
        items = forge_as_dicts(args.allow_host, args.attacker_host)
        if args.format == "json":
            payload = {
                "engine": "redirbound",
                "allow_host": args.allow_host,
                "witnesses": items,
            }
            _emit(json.dumps(payload, indent=2), args.out)
        else:
            lines = [
                BANNER,
                (
                    f"allow_host={args.allow_host} attacker_host={args.attacker_host} "
                    f"witnesses={len(items)}"
                ),
            ]
            for w in items:
                lines.append(f"- {w['case_id']}: {w['target']} ({w['technique']})")
            _emit("\n".join(lines), args.out)
        return 0

    if args.command == "scan":
        try:
            policy = _load_policy(args.policy)
            targets = _load_targets(args)
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"error: {exc}\n")
            return 2
        result = scan_targets(targets, policy)
        if args.format == "json":
            _emit(json.dumps(result, indent=2), args.out)
        elif args.format == "sarif":
            _emit(json.dumps(to_sarif(result), indent=2), args.out)
        else:
            _emit(_render_text(result), args.out)
        return 1 if _should_fail(result, args.fail_on) else 0

    parser.print_help()
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
