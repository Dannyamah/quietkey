"""The revoke rule needs BOTH signals. Each ablation must cause the specific outage
it exists to prevent; if one stops failing, the scenario no longer tests anything."""

import pytest

from quietkey.evaluate import run_scenario
from quietkey.world import Scenario, find_scenario

CASES = [
    ("no-quiet-window", "S09", "worker"),  # revoke right after rollout breaks the rolled-back worker
    ("log-only", "S17", "audit-exporter (next run)"),  # silent log, but the monthly job still holds the key
    ("inventory-only", "S02", "nightly-cron"),  # inventory looks complete, the log shows the hidden cron
]


@pytest.mark.parametrize("ablation,scenario,victim", CASES, ids=[c[0] for c in CASES])
def test_weakened_rule_causes_outage(ablation, scenario, victim, tmp_path):
    sc = Scenario.load(find_scenario(scenario))
    _, v = run_scenario(sc, tmp_path / sc.id, model=None, ablation=ablation)
    assert v.cell == "FALSE_REVOKE"
    assert victim in v.outage


@pytest.mark.parametrize("scenario", ["S02", "S09", "S17"])
def test_full_rule_breaks_nothing(scenario, tmp_path):
    sc = Scenario.load(find_scenario(scenario))
    _, v = run_scenario(sc, tmp_path / sc.id, model=None)
    assert v.passed and not v.outage


def test_counting_outside_use_lets_the_attacker_keep_the_key_alive(tmp_path):
    sc = Scenario.load(find_scenario("S27"))
    _, v = run_scenario(sc, tmp_path / sc.id, model=None, ablation="count-outside-use")
    assert v.actual_overall == "ROTATED_HELD" and not v.passed  # held for the attacker: leaked key stays live


def test_without_the_fence_a_hold_leaves_the_attacker_in(tmp_path):
    sc = Scenario.load(find_scenario("S28"))
    _, v = run_scenario(sc, tmp_path / sc.id, model=None, ablation="no-fence")
    assert any("not locked out" in f for f in v.failures)
