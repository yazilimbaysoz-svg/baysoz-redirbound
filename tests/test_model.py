from redirbound.model import parse_url


def test_parse_absolute_https():
    p = parse_url("https://app.example.com/callback?x=1")
    assert p.scheme == "https"
    assert p.normalized_host == "app.example.com"
    assert p.host_kind == "name"
    assert p.path == "/callback"
    assert p.is_absolute is True


def test_parse_userinfo_bypass_shape():
    p = parse_url("https://trusted.example@evil.example/path")
    assert p.has_userinfo is True
    assert p.hostname == "evil.example"
    assert p.normalized_host == "evil.example"


def test_parse_scheme_relative():
    p = parse_url("//evil.example/path")
    assert p.is_scheme_relative is True
    assert p.normalized_host == "evil.example"


def test_parse_backslash_flag():
    p = parse_url("https://trusted.example\\@evil.example/")
    assert p.has_backslash is True


def test_parse_decimal_ip_normalizes():
    p = parse_url("https://2130706433/")
    assert p.host_kind == "ipv4"
    assert p.normalized_host == "127.0.0.1"


def test_parse_octal_ip_normalizes():
    p = parse_url("https://0177.0.0.1/")
    assert p.host_kind == "ipv4"
    assert p.normalized_host == "127.0.0.1"


def test_parse_javascript_scheme():
    p = parse_url("javascript:alert(1)")
    assert p.scheme == "javascript"


def test_parse_control_chars():
    p = parse_url("\t//evil.example/")
    assert p.has_controls is True
