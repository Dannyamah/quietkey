"""Every ground-truth scenario, end to end: real subprocess services, fake vault,
policy gate, audit log. Offline model (no API key needed)."""

import pytest

from quietkey.evaluate import run_scenario
from quietkey.world import Scenario, list_scenarios

SCENARIOS = list_scenarios()


@pytest.mark.parametrize("path", SCENARIOS, ids=[p.name for p in SCENARIOS])
def test_scenario(path, tmp_path):
    sc = Scenario.load(path)
    result, verdict = run_scenario(sc, tmp_path / sc.id, model=None)
    assert verdict.passed, f"{sc.id}: {verdict.failures}"
    assert result.leak_check == "pass"


def test_scenarios_present():
    assert len(SCENARIOS) >= 21
