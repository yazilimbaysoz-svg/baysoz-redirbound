# redirbound

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-redirbound/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-redirbound/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-0a7ea4)](https://sarifweb.azurewebsites.net/)
[![Baysöz Labs](https://img.shields.io/badge/Bays%C3%B6z%20Labs-appsec--redteam-6f42c1)](https://github.com/yazilimbaysoz-svg)

**Offline open-redirect allowlist bypass oracle and adversarial witness forge.**

Built by **Baysöz Labs** (`baysozlabs@proton.me`) — https://github.com/yazilimbaysoz-svg

`redirbound` answers a red-team/appsec question that string checks get wrong:

> "Does this redirect target *actually* stay inside the allowlist after real-world URL normalization?"

It parses and canonicalizes redirect targets, evaluates them against an explicit policy, forges bypass-shaped witnesses, and emits deterministic text/JSON/SARIF 2.1.0 for CI gates. No network. No services. No LLMs.

## Why

Open redirect bugs survive because validators compare strings while browsers/parsers normalize URLs differently. Common bypasses:

| Bypass shape | Example | Why it slips through |
|---|---|---|
| Userinfo confusion | `https://trusted.example@evil.example/` | prefix check sees trusted host |
| Scheme-relative | `//evil.example/phish` | scheme check skipped |
| Backslash normalization | `https://trusted.example\@evil.example/` | parser normalization differs |
| Numeric/octal IP | `https://0177.0.0.1/` | string allowlist never matches, but host is loopback |
| Dangerous scheme | `javascript:alert(1)` | no scheme allowlist |
| Suffix confusion | `https://trusted.example.evil.example/` | bad regex boundary |

## Install

```bash
uv venv
uv pip install -e .
```

For development:

```bash
uv pip install -e ".[dev]"
uv pip install pytest ruff
```

## Quick start

Create a policy:

```json
{
  "allowed_hosts": ["app.example.com"],
  "allowed_schemes": ["https"],
  "allow_subdomains": true,
  "allow_paths": ["/", "/callback"],
  "allow_http": false,
  "allow_userinfo": false
}
```

Scan targets:

```bash
redirbound scan --policy policy.json \
  --target "https://app.example.com/callback?code=ok" \
  --target "https://app.example.com@evil.example/" \
  --target "//evil.example/phish" \
  --target "javascript:alert(1)"
```

## Real CLI output

```text
$ redirbound --version
redirbound 0.1.0 — Baysöz Labs (baysozlabs@proton.me)

$ redirbound scan --policy policy.json --target "https://app.example.com/callback?code=ok" --target "https://app.example.com@evil.example/" --target "//evil.example/phish" --target "javascript:alert(1)" --target "https://0177.0.0.1/" --fail-on medium
redirbound 0.1.0 — Baysöz Labs (baysozlabs@proton.me)
targets=5 blocked=4 clean=1
[CLEAN] https://app.example.com/callback?code=ok
[BLOCKED] https://app.example.com@evil.example/
  - CRITICAL RB013: Userinfo (@) present; classic open-redirect allowlist bypass indicator
  - CRITICAL RB020: Redirect target escapes allowlisted host boundary
[BLOCKED] //evil.example/phish
  - HIGH RB003: Scheme-relative URL can inherit attacker-controlled scheme/origin context
  - CRITICAL RB020: Redirect target escapes allowlisted host boundary
[BLOCKED] javascript:alert(1)
  - CRITICAL RB010: Dangerous redirect scheme 'javascript'
[BLOCKED] https://0177.0.0.1/
  - CRITICAL RB020: Redirect target escapes allowlisted host boundary
  - HIGH RB023: Numeric/normalized IP host form can bypass naive string allowlists
```

## Adversarial witness forge

Generate deterministic bypass candidates for a trusted host:

```bash
redirbound forge --allow-host app.example.com --format json
```

```text
$ redirbound forge --allow-host app.example.com
redirbound 0.1.0 — Baysöz Labs (baysozlabs@proton.me)
allow_host=app.example.com attacker_host=evil.example witnesses=20
- abs-userinfo: https://app.example.com@evil.example/ (userinfo-trusted-prefix)
- abs-userinfo-port: https://app.example.com:443@evil.example/cb (userinfo-trusted-prefix)
- scheme-relative: //evil.example/phish (scheme-relative)
- backslash: https://app.example.com\@evil.example/ (backslash-normalization)
- slash-backslash: /\evil.example/ (slash-backslash-prefix)
...
```

## SARIF for CI

```bash
redirbound scan --policy policy.json --targets-file targets.txt --format sarif --out redirbound.sarif --fail-on high
```

The SARIF 2.1.0 output includes rule IDs, severities, evidence, and Baysöz Labs tool metadata.

## Commands

```text
redirbound scan    --policy POLICY --target URL [--target URL] [--targets-file FILE]
                   [--format text|json|sarif] [--fail-on none|low|medium|high|critical] [--out FILE]
redirbound forge   --allow-host HOST [--attacker-host HOST] [--format text|json] [--out FILE]
redirbound explain RULE_ID
```

## Rule IDs

| Rule | Severity | Meaning |
|---|---|---|
| RB001 | HIGH | Control chars / whitespace in target |
| RB002 | HIGH | Backslash normalization confusion |
| RB003 | HIGH | Scheme-relative URL |
| RB004 | MEDIUM | Parse anomaly |
| RB005 | HIGH | Relative target contains `@` confusion |
| RB006 | MEDIUM | Ambiguous non-absolute target |
| RB010 | CRITICAL | Dangerous scheme (`javascript:`, `data:`, etc.) |
| RB011 | HIGH | Scheme not allowed by policy |
| RB012 | MEDIUM | Plaintext HTTP disallowed |
| RB013 | CRITICAL | Userinfo allowlist bypass indicator |
| RB014 | HIGH | Missing/invalid host |
| RB020 | CRITICAL | Host escapes allowlist boundary |
| RB021 | MEDIUM | Path escapes allowed prefixes |
| RB022 | LOW | Non-default port |
| RB023 | HIGH | Numeric/octal IP normalization mismatch |
| RB024 | MEDIUM | Encoded separator present |

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```text
CLI (scan/forge/explain)
  -> model.py      parse + canonicalize raw URL
  -> engine.py     evaluate against Policy, emit Findings
  -> forge.py      deterministic adversarial witnesses
  -> sarif.py      SARIF 2.1.0 report
```

## Quality gates

```bash
uv venv && uv pip install -e . && uv pip install pytest && uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities to **baysozlabs@proton.me**.

## License

MIT — Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>. See [LICENSE](LICENSE).

## Attribution

This project is built and maintained by **Baysöz Labs** (`baysozlabs@proton.me`).
Repository: https://github.com/yazilimbaysoz-svg/baysoz-redirbound
