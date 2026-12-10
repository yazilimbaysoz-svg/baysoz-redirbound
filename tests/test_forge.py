from redirbound.forge import forge_witnesses
from redirbound.engine import Policy, evaluate_target, is_blocked


def test_forge_produces_witnesses():
    ws = forge_witnesses("app.example.com")
    assert len(ws) >= 15
    assert all(w.target for w in ws)


def test_forge_witnesses_are_detected():
    # Most forged witnesses must be blocked by a strict policy.
    policy = Policy.from_dict(
        {
            "allowed_hosts": ["app.example.com"],
            "allowed_schemes": ["https"],
            "allow_subdomains": False,
            "allow_http": False,
            "allow_userinfo": False,
        }
    )
    ws = forge_witnesses("app.example.com")
    blocked = 0
    for w in ws:
        findings = evaluate_target(w.target, policy)
        if is_blocked(findings, "medium"):
            blocked += 1
    # Expect strong detection coverage; allow a small margin for ambiguous cases.
    assert blocked >= 15, f"only blocked {blocked}/{len(ws)}"
