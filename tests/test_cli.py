import json
import subprocess
import sys
from pathlib import Path


def run(*args: str, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "redirbound.cli", *args],
        text=True,
        capture_output=True,
        cwd=cwd,
        check=False,
    )


def test_version():
    r = run("--version")
    assert r.returncode == 0
    assert "Baysöz Labs" in r.stdout
    assert "baysozlabs@proton.me" in r.stdout


def test_help_mentions_baysoz():
    r = run("--help")
    assert r.returncode == 0
    assert "Baysöz Labs" in r.stdout
    assert "baysozlabs@proton.me" in r.stdout


def test_scan_text_blocks_bypass(tmp_path: Path):
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps({"allowed_hosts": ["app.example.com"], "allowed_schemes": ["https"]}),
        encoding="utf-8",
    )
    r = run("scan", "--policy", str(policy), "--target", "https://app.example.com@evil.example/x")
    assert r.returncode == 1
    assert "BLOCKED" in r.stdout
    assert "RB013" in r.stdout


def test_scan_json_clean(tmp_path: Path):
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps({"allowed_hosts": ["app.example.com"], "allowed_schemes": ["https"]}),
        encoding="utf-8",
    )
    r = run(
        "scan",
        "--policy",
        str(policy),
        "--target",
        "https://app.example.com/ok",
        "--format",
        "json",
        "--fail-on",
        "high",
    )
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["summary"]["clean"] == 1


def test_scan_sarif_output(tmp_path: Path):
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps({"allowed_hosts": ["app.example.com"], "allowed_schemes": ["https"]}),
        encoding="utf-8",
    )
    r = run(
        "scan",
        "--policy",
        str(policy),
        "--target",
        "https://evil.example",
        "--format",
        "sarif",
    )
    assert r.returncode == 1
    data = json.loads(r.stdout)
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "redirbound"


def test_forge_json():
    r = run("forge", "--allow-host", "app.example.com", "--format", "json")
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["engine"] == "redirbound"
    assert len(data["witnesses"]) >= 10
    ids = {w["case_id"] for w in data["witnesses"]}
    assert "abs-userinfo" in ids
    assert "javascript-scheme" in ids


def test_explain_rule():
    r = run("explain", "RB013")
    assert r.returncode == 0
    assert "userinfo" in r.stdout.lower()
