# Security Policy — redirbound

**Baysöz Labs** (baysozlabs@proton.me)

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability

Report security issues privately to **baysozlabs@proton.me**.

Please include:
- affected version (`redirbound --version`)
- reproduction input (policy JSON and target string)
- expected vs actual behavior
- impact assessment (bypass class, affected validator pattern)

Do not open public issues for exploitable vulnerabilities before coordinated disclosure.

## Security model

redirbound is an offline analyzer. Its own security posture:

- **No network access.** The tool does not fetch URLs or resolve DNS.
- **No shell execution.** Inputs are parsed as data, not commands.
- **No deserialization of unsafe formats.** Policy is JSON only.
- **Defensive parsing.** URL parsing errors are captured as findings/results, not crashes.
- **Deterministic output.** Same inputs produce same findings.

## Safe use

- Treat scan targets as untrusted data.
- Use redirbound as a CI gate; do not treat a CLEAN result as a proof of runtime safety across every parser/proxy.
- Pair with integration tests for your actual framework redirect handler.

## Dependency posture

Runtime dependencies: Python standard library only.
Dev dependencies: pytest, ruff, semgrep (CI/dev).

---

Built by **Baysöz Labs** — baysozlabs@proton.me
