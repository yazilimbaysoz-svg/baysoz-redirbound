# Changelog

All notable changes to this project are documented here.

## [0.1.0] - 2026-12-10

### Added
- Initial release of `redirbound` by **Baysöz Labs** (baysozlabs@proton.me).
- Offline redirect allowlist policy engine with canonicalization-aware URL parsing.
- Rules for userinfo bypass, scheme-relative URLs, backslash normalization, dangerous schemes, host boundary escape, numeric/octal IP normalization, control chars, and encoded separators.
- Deterministic adversarial witness forge (`redirbound forge`).
- Text, JSON, and SARIF 2.1.0 output formats.
- CLI commands: `scan`, `forge`, `explain`.
- Pytest suite, Ruff config, Semgrep-compatible codebase, and GitHub Actions CI.

---

Built by **Baysöz Labs** — baysozlabs@proton.me
