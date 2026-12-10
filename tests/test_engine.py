from redirbound.engine import Policy, evaluate_target, is_blocked, scan_targets


def policy(**overrides):
    base = {
        "allowed_hosts": ["app.example.com"],
        "allowed_schemes": ["https"],
        "allow_subdomains": True,
        "allow_paths": ["/", "/callback"],
        "allow_http": False,
        "allow_userinfo": False,
    }
    base.update(overrides)
    return Policy.from_dict(base)


def rule_ids(target, pol=None):
    pol = pol or policy()
    return {f.rule_id for f in evaluate_target(target, pol)}


def test_allows_clean_relative():
    assert rule_ids("/callback?ok=1") == set()


def test_blocks_encoded_backslash_relative():
    ids = rule_ids("/%5cevil.example/")
    assert "RB024" in ids


def test_allows_clean_absolute():
    assert rule_ids("https://app.example.com/callback?code=abc") == set()


def test_allows_subdomain_when_enabled():
    assert "RB020" not in rule_ids("https://api.app.example.com/v1/cb")


def test_blocks_subdomain_when_disabled():
    ids = rule_ids("https://api.app.example.com/v1/cb", policy(allow_subdomains=False))
    assert "RB020" in ids


def test_blocks_userinfo_bypass():
    ids = rule_ids("https://app.example.com@evil.example/")
    assert "RB013" in ids


def test_blocks_scheme_relative():
    ids = rule_ids("//evil.example/phish")
    assert "RB003" in ids


def test_blocks_backslash_confusion():
    ids = rule_ids("https://app.example.com\\@evil.example/")
    assert "RB002" in ids


def test_blocks_javascript_scheme():
    ids = rule_ids("javascript:alert(1)")
    assert "RB010" in ids


def test_blocks_data_scheme():
    ids = rule_ids("data:text/html,<h1>x</h1>")
    assert "RB010" in ids


def test_blocks_host_escape():
    ids = rule_ids("https://evil.example/")
    assert "RB020" in ids


def test_blocks_lookalike_suffix():
    ids = rule_ids("https://app.example.com.evil.example/")
    assert "RB020" in ids


def test_blocks_http_when_disallowed():
    ids = rule_ids("http://app.example.com/callback")
    assert "RB012" in ids


def test_blocks_numeric_ip():
    ids = rule_ids("https://2130706433/")
    assert "RB020" in ids or "RB023" in ids


def test_blocks_octal_ip():
    ids = rule_ids("https://0177.0.0.1/")
    assert "RB023" in ids or "RB020" in ids


def test_blocks_encoded_separator():
    ids = rule_ids("https://app.example.com%2f@evil.example/")
    assert "RB024" in ids or "RB013" in ids


def test_scan_targets_summary():
    result = scan_targets(
        ["https://app.example.com/ok", "https://evil.example/bad"],
        policy(),
    )
    assert result["summary"]["targets"] == 2
    assert result["summary"]["blocked"] == 1
    assert result["summary"]["clean"] == 1


def test_is_blocked_respects_threshold():
    findings = evaluate_target("https://app.example.com:8443/ok", policy())
    # only LOW non-default port
    assert is_blocked(findings, "high") is False
    assert is_blocked(findings, "low") is True
