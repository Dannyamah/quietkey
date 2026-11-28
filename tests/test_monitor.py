"""Live monitor: state reflects a real run, never exposes secret values, kill needs the token."""

import json
import threading
import time
import urllib.error
import urllib.request

import pytest

from quietkey.evaluate import run_scenario
from quietkey.killswitch import KillSwitch
from quietkey.monitor import MonitorServer, build_state
from quietkey.world import Scenario, find_scenario


@pytest.fixture
def monitor(tmp_path):
    mon = MonitorServer(tmp_path, port=0)
    mon.serve_in_thread()
    yield mon
    mon.shutdown()


def _get(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.status, r.read()


def _post_kill(mon, token):
    req = urllib.request.Request(mon.url + "kill", data=b'{"reason":"test"}', method="POST",
                                 headers={"X-Quietkey-Token": token} if token else {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def test_state_during_and_after_run_without_secret_values(tmp_path):
    sc = Scenario.load(find_scenario("S02"))
    secret_values = [s["value"] for s in sc.spec["secrets"]]
    snapshots = []

    def poll():
        for _ in range(40):
            snapshots.append(json.dumps(build_state(tmp_path)))
            time.sleep(0.1)

    t = threading.Thread(target=poll)
    t.start()
    run_scenario(sc, tmp_path / "runs" / "S02", model=None)
    t.join()
    final = build_state(tmp_path)
    snapshots.append(json.dumps(final))

    assert any('"status": "RUNNING"' in s for s in snapshots), "monitor never saw the run in progress"
    run = final["run"]
    assert run["status"] == "ROTATED_HELD"
    assert "nightly-cron" in run["stragglers"]
    assert run["audit"]["ok"] is True and run["gate"]["denied"] == 1
    assert run["secrets"][0]["old"] == 1 and run["secrets"][0]["new"] == 2
    for snap in snapshots:  # SAFETY P6: no secret material ever served
        for v in secret_values:
            assert v not in snap


def test_kill_endpoint_requires_token(monitor, tmp_path):
    status, page = _get(monitor.url)
    assert status == 200 and monitor.token.encode() in page
    assert _post_kill(monitor, None) == 403
    assert _post_kill(monitor, "wrong") == 403
    assert not (tmp_path / "KILL").exists()
    assert _post_kill(monitor, monitor.token) == 200
    ks = KillSwitch(tmp_path / "KILL")
    assert ks.tripped and ks.reason == "test"


def test_empty_state_dir(tmp_path):
    st = build_state(tmp_path)
    assert st["run"] is None and st["kill"]["tripped"] is False
