# Architecture — redirbound

**Baysöz Labs** (baysozlabs@proton.me)

## Overview

`redirbound` is a small, pure-Python CLI/library that evaluates redirect targets against an explicit allowlist policy and emits deterministic findings.

```text
                    +-------------------+
 targets (CLI/file) |                   |  policy.json
        +---------->+   cli.py          +<-----------+
                    |  (argparse)       |
                    +---------+---------+
                              |
                              v
                    +-------------------+
                    |   engine.py       |
                    | policy evaluation |
                    +----+---------+----+
                         |         |
                         v         v
               +-------------+  +-----------+
               |  model.py   |  | forge.py  |
               | parse/canon |  | witnesses |
               +-------------+  +-----------+
                         |
                         v
                    +-------------------+
                    |   sarif.py        |
                    | SARIF 2.1.0       |
                    +-------------------+
                              |
                              v
                      text / json / sarif
```

## Modules

### `model.py`
- `parse_url(raw)`: parses a raw redirect target using `urllib.parse.urlsplit` plus defensive checks.
- Produces `ParsedURL` with canonical signals: scheme, hostname, normalized_host, host_kind (name/ipv4/ipv6/invalid), userinfo, backslash/control/whitespace flags, scheme-relative flag, parse errors.
- Host normalization:
  - lowercases and strips trailing dot
  - decodes percent-encoding for host inspection
  - normalizes IPv4 dotted quads, decimal integers, and octal-looking dotted quads to canonical IPv4
  - normalizes IPv6 via `ipaddress`

### `engine.py`
- `Policy`: explicit allowlist (hosts, schemes, paths, subdomain/userinfo/http switches).
- `evaluate_target`: emits `Finding` objects with stable rule IDs (RB001–RB024).
- `scan_targets`: aggregates per-target results and summary.
- Exit policy: `--fail-on` threshold maps severities to CI exit code.

### `forge.py`
- Deterministic witness generator for an allowlisted host + attacker host.
- Produces bypass-shaped targets covering userinfo, scheme-relative, backslash, suffix confusion, dangerous schemes, numeric/octal IP, encoded separators, whitespace/control chars.

### `sarif.py`
- Converts scan results to SARIF 2.1.0 with rule catalog and evidence properties.
- Designed for GitHub code scanning / CI artifact ingestion.

### `cli.py`
- Commands: `scan`, `forge`, `explain`.
- Formats: text/json/sarif (scan), text/json (forge).
- Version/help always attribute Baysöz Labs.

## Data flow

1. CLI loads policy JSON and targets.
2. Each target is parsed into `ParsedURL`.
3. Engine applies structural rules, then scheme/userinfo/host/path rules.
4. Findings are ranked by severity and rendered.
5. Process exits non-zero when findings meet `--fail-on`.

## Trust boundaries

- Input targets are untrusted strings (attacker-controlled).
- Policy is trusted local configuration.
- No network, no DNS resolution, no remote fetches.
- No shell evaluation; all parsing is in-process.

## Extensibility

- Add rules by extending `RULES` in `sarif.py` and evaluation in `engine.py`.
- Add new witness techniques in `forge.py`.
- Policy schema is versionable JSON (future: schema version field).

---

Built by **Baysöz Labs** — baysozlabs@proton.me
