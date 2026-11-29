"""Containment and follow-through: the fence locks out whoever holds the leaked copy,
re-runs never orphan a version, a kill during the disable grace re-enables the key."""

import threading
import time

from quietkey.killswitch import KillSwitch
from quietkey.orchestrator import Decision, Orchestrator
from quietkey.world import Scenario, World, find_scenario


def _run(world, report, inc, kill=None, watch=False):
    return Orchestrator(world, kill=kill or KillSwitch(None)).run(report, inc, watch=watch)


def test_rerun_after_hold_reuses_the_new_version(tmp_path):
    sc = Scenario.load(find_scenario("S02"))
    w = World.build(sc.spec, tmp_path / "w")
    try:
        assert _run(w, sc.report, "inc-1").overall == Decision.ROTATED_HELD
        # The owner migrates the cron job and lists it in the inventory, then someone re-runs.
        w.deployer.set_secret("nightly-cron", 2)
        w.deployer.restart("nightly-cron")
        (w.infra_dir / "nightly-cron.yaml").write_text("service: nightly-cron\nsecrets:\n  - path: db/main\n")
        time.sleep(0.3)
        r = _run(w, sc.report, "inc-2")
        assert r.overall == Decision.ROTATED_REVOKED
        states = [(v.version, v.state) for v in w.vault.versions("db/main")]
        assert states == [(1, "revoked"), (2, "active")]  # no v3, nothing orphaned
    finally:
        w.teardown()


def test_kill_during_disable_grace_re_enables_the_old_key(tmp_path):
    sc = Scenario.load(find_scenario("S01"))
    sc.spec.setdefault("timing", {})["disable_grace"] = 3.0
    w = World.build(sc.spec, tmp_path / "w")
    kill = KillSwitch(None)
    events = tmp_path / "w" / "events.jsonl"

    def trip_when_disabled():
        for _ in range(400):
            if events.exists() and '"disable"' in events.read_text():
                kill.trip("operator, during the grace window")
                return
            time.sleep(0.02)

    threading.Thread(target=trip_when_disabled, daemon=True).start()
    try:
        r = _run(w, sc.report, "inc-k", kill=kill)
        assert r.overall == Decision.ABORTED_CLEAN
        assert [v.state for v in w.vault.versions("payments/key")] == ["active", "active"]
    finally:
        w.teardown()


def test_unspecified_source_is_inside_and_attacker_is_not(tmp_path):
    from quietkey.vault import FakeVault

    v = FakeVault(tmp_path / "v.db")
    v.put("k", "qk_live_defaultsource000001")
    v.fence("k", 1, ["10.0.0.0/8"])
    assert v.authenticate("k", "qk_live_defaultsource000001", "svc")  # sandbox default 10.0.0.1
    assert not v.authenticate("k", "qk_live_defaultsource000001", "x", "not-an-ip")  # unparseable: refused


def test_kill_revert_only_for_versions_this_incident_disabled():
    from quietkey.killswitch import KillSwitch
    from quietkey.policy import Gate, IncidentScope
    k = KillSwitch(None)
    g = Gate(IncidentScope("inc", {"db/main"}, {"api"}), k)
    g.disabled.add(("db/main", 1))
    k.trip("test")
    assert g.check("vault.enable", {"path": "db/main", "version": 1}).allow
    assert not g.check("vault.enable", {"path": "db/main", "version": 2}).allow
    assert not g.check("vault.enable", {"path": "other/key", "version": 1}).allow
