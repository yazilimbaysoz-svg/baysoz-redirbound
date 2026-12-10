# Market Research — redirbound

**Baysöz Labs** (baysozlabs@proton.me, https://github.com/yazilimbaysoz-svg)

## Problem

Open redirect vulnerabilities remain one of the most abused primitives in real-world appsec and red-team operations. They are used for phishing, OAuth/OIDC token theft, allowlist bypass chains, and trust-boundary confusion. The root cause is rarely "missing a check" and more often **URL interpretation drift** between:

- string-prefix allowlist validators (`startswith("https://trusted.example")`)
- framework URL parsers (`urllib`, WHATWG-style parsers, reverse proxies, browsers)
- security middleware that normalizes backslashes, userinfo, or scheme-relative forms differently

## Ecosystem signals (live GitHub scan, 2026-12-10)

A `gh search repos` survey for open-redirect scanners shows a sparse, low-maturity landscape:

| Repo | Stars | Lang | Gap |
|---|---:|---|---|
| aldo-moreno-leon/ORtester | 28 | Python | dynamic scanner, out of date, no policy model, no SARIF |
| KendoClaw1/Open-Redirection-Scanner | 20 | Python | simple reflection scanner, no bypass oracle |
| 0ur4n05/ops_scanner | 18 | Python | no canonicalization/differential evidence |
| rootDR/ex-redirect | 15 | Python | archive-driven, not a validator gate |
| yourpwnguy/redirx | 5 | Go | closest in spirit, but live-scanning oriented; no offline deterministic CI policy oracle |

Related URL-validation bypass references exist (PortSwigger url-cheatsheet-data, 65 stars) but they are data/knowledge artifacts, not CI-enforceable policy oracles.

## Pain points

1. **No offline deterministic gate.** Most tools require live targets; teams cannot gate redirect-allowlist logic in CI before deployment.
2. **String checks miss parser differentials.** `https://trusted.example@evil.example` passes naive prefix checks but redirects off-origin.
3. **No adversarial witness corpus.** Red teams need reproducible bypass-shaped payloads tied to a policy, not ad-hoc lists.
4. **No SARIF.** Findings are not machine-ingestible for code scanning / PR gates.
5. **Normalization blind spots.** Backslashes, scheme-relative URLs, numeric/octal IPs, encoded separators, and userinfo are inconsistently handled.

## Why redirbound

`redirbound` is an offline, deterministic **redirect allowlist oracle** and **adversarial witness forge**:

- Evaluates candidate redirect targets against an explicit policy (allowed hosts/schemes/paths/userinfo/http).
- Applies canonicalization-aware checks (host normalization, numeric/octal IP parsing, userinfo, backslash, scheme-relative, control chars).
- Forges deterministic bypass witnesses for a given trusted host to test validators.
- Emits text/JSON/SARIF 2.1.0 for CI gates.
- Zero network access, zero heavy services, zero LLMs.

## Target users

- AppSec engineers gating redirect/return_to/next/url parameters.
- Red teams generating reproducible bypass evidence for reports.
- Platform teams validating OAuth callback / SSO return URL allowlists.
- CI pipelines enforcing redirect policy as code.

## Differentiation

| Capability | Typical scanner | redirbound |
|---|---|---|
| Offline/deterministic | No | Yes |
| Policy-as-code | No | JSON policy |
| Bypass witness forge | No | Deterministic corpus |
| Numeric/octal IP normalization | Rare | Yes |
| SARIF 2.1.0 | Rare | Yes |
| CI gate exit codes | Rare | Yes |
| Network required | Usually | No |

## 2026-2027 relevance

AI-assisted code generation increases the volume of redirect handlers and "quick" allowlist checks. The defect class is stable, high-impact, and easy to regress. A deterministic offline oracle fits shift-left pipelines and complements dynamic DAST by proving policy intent before runtime.

---

Built by **Baysöz Labs** — baysozlabs@proton.me
