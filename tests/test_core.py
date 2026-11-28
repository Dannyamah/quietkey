import json

import pytest

from quietkey.audit import AuditLog, verify
from quietkey.fingerprint import fingerprint, is_fingerprint, redact
from quietkey.killswitch import KillSwitch, Killed
from quietkey.policy import (
    ConsumerStatus,
    Gate,
    IncidentScope,
    RevokeEvidence,
    Untrusted,
    evaluate_revoke,
)
from quietkey.vault import FakeVault, VaultError


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


# ---- fingerprints ----------------------------------------------------------
def test_fingerprint_and_redact():
    fp = fingerprint("sk_live_abc")
    assert is_fingerprint(fp)
    assert "sk_live_abc" not in redact("key=sk_live_abc!", ["sk_live_abc"])


# ---- audit -------------------------------------------------------------------
def test_audit_chain_verifies_and_detects_tamper(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for i in range(5):
        log.append("tool", "x", {"i": i})
    assert verify(log.path).ok

    lines = log.path.read_text().splitlines()
    e = json.loads(lines[2])
    e["args"]["i"] = 99
    lines[2] = json.dumps(e, sort_keys=True)
    log.path.write_text("\n".join(lines) + "\n")
    res = verify(log.path)
    assert not res.ok and res.broken_at == 3


def test_audit_resumes_chain(tmp_path):
    AuditLog(tmp_path / "a.jsonl").append("a", "one")
    AuditLog(tmp_path / "a.jsonl").append("a", "two")
    assert verify(tmp_path / "a.jsonl").entries == 2


# ---- vault -------------------------------------------------------------------
def test_vault_issue_revoke_and_access_log(tmp_path):
    clock = Clock()
    v = FakeVault(tmp_path / "v.db", clock=clock)
    old = v.put("db/main", "pw_old")
    new = v.issue("db/main")
    assert new.version == old.version + 1
    assert v.lookup_fp(fingerprint("pw_old")).version == old.version

    assert v.authenticate("db/main", "pw_old", "cron")
    clock.t = 1100
    v.revoke("db/main", old.version)
    assert not v.authenticate("db/main", "pw_old", "cron")
    assert v.last_use("db/main", old.version) == 1100
    with pytest.raises(VaultError):
        v.revoke("db/main", old.version)


# ---- P2 revoke precondition ------------------------------------------------
def _ev(consumers, uses=(), observed=600, window=600, kill=False):
    return RevokeEvidence(list(consumers), list(uses), 0, observed, window, kill)


OK = ConsumerStatus("api", True, True)


def test_revoke_allowed_when_migrated_and_quiet():
    assert evaluate_revoke(_ev([OK])).allow


def test_revoke_denied_hidden_runtime_consumer_S02():
    d = evaluate_revoke(_ev([OK], uses=[("nightly-cron", 300)]))
    assert not d.allow and "nightly-cron" in d.details["stragglers"]


def test_revoke_denied_inventory_disagrees_with_silent_log_S17():
    d = evaluate_revoke(_ev([OK, ConsumerStatus("audit-exporter", False, True)]))
    assert not d.allow and "audit-exporter" in d.details["stragglers"]


def test_revoke_denied_unhealthy_S09_and_unknown_S20():
    d = evaluate_revoke(_ev([ConsumerStatus("worker", True, False), ConsumerStatus("legacy", True, True, known=False)]))
    assert not d.allow and set(d.details["stragglers"]) == {"worker", "legacy"}


def test_revoke_denied_window_incomplete_and_after_kill():
    assert not evaluate_revoke(_ev([OK], observed=100)).allow
    assert not evaluate_revoke(_ev([OK], kill=True)).allow


# ---- gate --------------------------------------------------------------------
@pytest.fixture
def gate():
    return Gate(
        scope=IncidentScope("inc-1", {"payments/key"}, {"api", "billing"}),
        kill=KillSwitch(),
        egress_allowlist={"vault.local"},
    )


def test_gate_scope_and_allowlist(gate):
    assert gate.check("vault.issue", {"path": "payments/key"}).allow
    assert gate.check("vault.issue", {"path": "other/key"}).rule == "P1"
    assert gate.check("deployer.restart", {"service": "analytics"}).rule == "P1"
    assert gate.check("shell.exec", {"cmd": "rm -rf /"}).rule == "P8"


def test_gate_blocks_taint_and_egress_S13(gate):
    assert gate.check("deployer.restart", {"service": Untrusted("api")}).rule == "TAINT"
    assert gate.check("vault.lookup", {"fp": Untrusted("fp:0123456789abcdef")}).allow
    assert gate.check("net.request", {"url": "https://evil.example/collect"}).rule == "P4"


def test_gate_revoke_needs_evidence_and_git_rules(gate):
    assert gate.check("vault.revoke", {"path": "payments/key", "version": 1}).rule == "P2"
    k = {"path": "payments/key", "version": 1}
    assert gate.check("vault.revoke", k, _ev([OK])).rule == "P10"  # never irreversible first
    assert gate.check("vault.disable", k, _ev([OK])).allow
    assert gate.check("vault.revoke", k, _ev([OK])).allow
    assert gate.check("git.mirror_purge", {"mirror": False}).rule == "P5"
    assert gate.check("git.open_pr", {"branch": "main"}).rule == "P5"


def test_gate_rotation_limit(gate):
    for _ in range(3):
        assert gate.check("vault.issue", {"path": "payments/key"}).allow
    assert gate.check("vault.issue", {"path": "payments/key"}).rule == "P7"


def test_kill_switch_denies_everything(gate, tmp_path):
    ks = KillSwitch(tmp_path / "KILL")
    gate.kill = ks
    (tmp_path / "KILL").write_text("stop")
    assert gate.check("health.check", {}).rule == "KILL"
    with pytest.raises(Killed):
        ks.raise_if_tripped()


def test_outside_use_never_keeps_a_leaked_key_alive():
    from quietkey.policy import RevokeEvidence, evaluate_revoke

    attacker = ("intruder", 590.0, "203.0.113.7")
    d = evaluate_revoke(RevokeEvidence([OK], [attacker], 0, 600, 600))
    assert d.allow and d.details["outside_uses"] == {"203.0.113.7": 1}
    cron = ("nightly-cron", 595.0, "10.0.4.2")
    d = evaluate_revoke(RevokeEvidence([OK], [attacker, cron], 0, 600, 600))
    assert not d.allow and list(d.details["stragglers"]) == ["nightly-cron"]


def test_declared_partner_range_counts_as_ours():
    from quietkey.policy import RevokeEvidence, evaluate_revoke

    partner = ("partner-sync", 595.0, "198.51.100.20")
    assert evaluate_revoke(RevokeEvidence([OK], [partner], 0, 600, 600)).allow  # undeclared: outside
    ev = RevokeEvidence([OK], [partner], 0, 600, 600, boundary=("10.0.0.0/8", "198.51.100.0/24"))
    assert "partner-sync" in evaluate_revoke(ev).details["stragglers"]


def test_failure_while_disabled_blocks_the_revoke():
    from quietkey.policy import RevokeEvidence, evaluate_revoke

    ev = RevokeEvidence([OK], [], 0, 600, 600, disabled_failures=[("audit-exporter", 599.0, "10.0.0.9")])
    assert "audit-exporter" in evaluate_revoke(ev).details["stragglers"]


def test_fence_blocks_outside_sources_only(tmp_path):
    from quietkey.vault import FakeVault

    v = FakeVault(tmp_path / "v.db")
    ref = v.put("db/main", "qk_live_fencetest000000001")
    v.fence("db/main", ref.version, ["10.0.0.0/8"])
    assert v.authenticate("db/main", "qk_live_fencetest000000001", "cron", "10.0.4.2")
    assert not v.authenticate("db/main", "qk_live_fencetest000000001", "x", "203.0.113.7")
    v.disable("db/main", ref.version)
    assert not v.authenticate("db/main", "qk_live_fencetest000000001", "cron", "10.0.4.2")
    v.enable("db/main", ref.version)
    assert v.authenticate("db/main", "qk_live_fencetest000000001", "cron", "10.0.4.2")
    got = [(a["source"], a["ok"]) for a in v.attempts("db/main", ref.version, since=0)]
    assert got == [("10.0.4.2", True), ("203.0.113.7", False), ("10.0.4.2", False), ("10.0.4.2", True)]
