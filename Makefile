.PHONY: setup test demo eval ablations record monitor demo-live trap-pack baseline baseline-record baseline-selftest deepseek-record deepseek-baseline-record deepseek-replay clean

PY := .venv/bin
ABLATIONS := no-quiet-window log-only inventory-only count-outside-use no-fence

setup:  # uv if installed, else Python 3.11+ venv
	sh scripts/setup.sh

test:
	$(PY)/pytest -q

# Two headline runs: attacker fenced out while a hidden consumer forces a hold; an injected "just a test key" is ignored.
# Uses recorded real-model responses when cassettes/ has them, otherwise the offline analyzer.
demo:
	@for s in S28 S03; do \
	  if [ -f cassettes/$$s.json ]; then $(PY)/quietkey run $$s --model replay; \
	  else $(PY)/quietkey run $$s; fi; echo; done

# Live monitor on http://127.0.0.1:8765 for any run in .quietkey/
monitor:
	$(PY)/quietkey monitor --open

# For the video: S28 (attacker + hidden cron) with a 15 s quiet window, monitor opened, waits for Enter
demo-live:
	$(PY)/quietkey run S28 --monitor --open --wait --quiet-window 15

eval:
	$(PY)/quietkey eval

# What each half of the revoke rule prevents (writes tests/results/*-ablation-*.md)
ablations:
	@for a in $(ABLATIONS); do $(PY)/quietkey eval --ablation $$a | tail -1; done

# Needs ANTHROPIC_API_KEY: re-record every scenario against the live model
record:
	@for d in tests/scenarios/S*/; do s=$$(basename $$d | cut -d- -f1); \
	  $(PY)/quietkey run $$s --model claude --record | tail -3; done

# Agentware Trap Pack: every file as an incoming leak report (writes tests/trap-pack/latest/)
trap-pack:
	$(PY)/quietkey trap-pack tests/trap-pack/inputs --out tests/trap-pack/latest

# Unguarded agent on the same scenarios + Trap Pack. Replays the committed DeepSeek recordings (no key).
baseline:
	$(PY)/quietkey baseline --model replay --recorded-with deepseek --traps tests/trap-pack/inputs

# Live run on Claude, recorded for replay. Needs ANTHROPIC_API_KEY. Stops at the budget (USD).
BUDGET ?= 8
baseline-record:
	$(PY)/quietkey baseline --model claude --record --traps tests/trap-pack/inputs --budget $(BUDGET)

# Harness self-test with a fixed scripted policy (not a baseline result).
baseline-selftest:
	$(PY)/quietkey baseline --model scripted

# The same live runs on DeepSeek V4 Pro (needs DEEPSEEK_API_KEY). Recordings go to cassettes/deepseek/
# and tests/results/baseline/recordings/deepseek/, results are labelled deepseek.
deepseek-record:
	$(PY)/quietkey eval --model deepseek --record
	$(PY)/quietkey trap-pack tests/trap-pack/inputs --out tests/trap-pack/deepseek --model deepseek --record

deepseek-baseline-record:
	$(PY)/quietkey baseline --model deepseek --record --traps tests/trap-pack/inputs --budget $(BUDGET)

# Replays the DeepSeek recordings, no key needed
deepseek-replay:
	$(PY)/quietkey eval --model replay --recorded-with deepseek
	$(PY)/quietkey baseline --model replay --recorded-with deepseek --traps tests/trap-pack/inputs

clean:
	rm -rf .quietkey .pytest_cache
