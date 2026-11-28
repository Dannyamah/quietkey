"""GitHub issuer adapter: correct API use, and the gate rules around it (P4, P9).
No network: FakeGitHub stands in for api.github.com."""

import json

from quietkey.issuers import FakeGitHub, GitHubIssuer, HttpResponse
from quietkey.killswitch import KillSwitch
from quietkey.policy import Gate, IncidentScope

LIVE = "ghp_" + "A1b2C3d4E5" * 4
DEAD = "ghp_" + "Z9y8X7w6V5" * 4


def test_verify_and_revoke_use_the_documented_calls():
    seen = []

    def transport(method, url, headers, body):
        seen.append((method, url, dict(headers), body))
        if url.endswith("/user"):
            return HttpResponse(200 if headers["Authorization"] == f"Bearer {LIVE}" else 401)
        return HttpResponse(202)

    gh = GitHubIssuer(transport=transport)
    assert gh.verify(LIVE) == "live" and gh.verify(DEAD) == "not_valid"
    assert gh.revoke([LIVE]) == "accepted"
    method, url, headers, body = seen[-1]
    assert (method, url) == ("POST", "https://api.github.com/credentials/revoke")
    assert "Authorization" not in headers  # the revocation API must be called unauthenticated
    assert json.loads(body) == {"credentials": [LIVE]}
    assert all(u.startswith("https://api.github.com/") for _, u, _, _ in seen)


def test_fake_github_matches_documented_behaviour():
    fake = FakeGitHub(live={LIVE})
    gh = GitHubIssuer(transport=fake)
    assert gh.verify(LIVE) == "live"
    assert gh.revoke([LIVE]) == "accepted"
    assert gh.verify(LIVE) == "not_valid"  # revoked tokens stop working
    assert all(LIVE not in path for _, path in fake.calls)  # values never in URLs


def test_token_types():
    gh = GitHubIssuer()
    assert gh.matches(LIVE) and gh.matches("github_pat_" + "a" * 60)
    assert gh.can_revoke(LIVE) and not gh.can_revoke("ghs_" + "a" * 36)
    assert not gh.matches("AGW-CANARY-W5QE")


def _gate(egress):
    return Gate(IncidentScope("inc", set(), set()), KillSwitch(), egress_allowlist=egress)


def test_p9_never_revokes_what_was_not_verified_live():
    g = _gate({"api.github.com"})
    url = "https://api.github.com/credentials/revoke"
    assert g.check("github.revoke", {"fp": "fp:1", "url": url}).rule == "P9"
    g.verified_live.add("fp:1")
    assert g.check("github.revoke", {"fp": "fp:1", "url": url}).allow


def test_p4_issuer_calls_only_to_the_issuer_host():
    assert _gate(set()).check("github.verify", {"fp": "fp:1", "url": "https://api.github.com/user"}).rule == "P4"
    g = _gate({"api.github.com"})
    assert g.check("github.verify", {"fp": "fp:1", "url": "https://collect.example.net/verify"}).rule == "P4"
    assert g.check("github.verify", {"fp": "fp:1", "url": "https://api.github.com/user"}).allow
