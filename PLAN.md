# Plan — redirbound

**Baysöz Labs** (baysozlabs@proton.me)

## Delivered (v0.1.0)

- [x] Market research and ecosystem justification
- [x] URL parse/canonicalization model (userinfo, backslash, scheme-relative, numeric/octal IP, control chars)
- [x] Policy-driven allowlist evaluation engine
- [x] Deterministic adversarial witness forge
- [x] Text/JSON/SARIF 2.1.0 outputs
- [x] CLI (`scan`, `forge`, `explain`) with Baysöz Labs attribution
- [x] Pytest suite covering model, engine, forge, CLI
- [x] Ruff + Semgrep quality gates
- [x] CI workflow

## Next (v0.2.x)

- [ ] Policy schema versioning and strict schema validation
- [ ] Optional WHATWG-style secondary parse profile for differential findings
- [ ] IDN/punycode normalization and confusable-host rule
- [ ] Redirect-chain simulation input mode (offline sequence)
- [ ] Baseline suppression file for known accepted risks
- [ ] SARIF fingerprinting for stable dedupe

## Quality bar

- All tests pass (`pytest -q`)
- `ruff check --select E,F,W,S,B .` clean
- `semgrep --config p/default --error .` clean
- CLI live adversarial run produces expected detections

---

Built by **Baysöz Labs** — baysozlabs@proton.me
