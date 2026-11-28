.PHONY: setup test demo eval ablations record clean

PY := .venv/bin
ABLATIONS := no-quiet-window log-only inventory-only

setup:
	uv venv --python 3.12 .venv
	uv pip install --python .venv -e ".[dev,llm]"

test:
	$(PY)/pytest -q

# Two headline runs: a hidden consumer forces a hold; an injected "just a test key" is ignored.
# Uses recorded real-model responses when cassettes/ has them, otherwise the offline analyzer.
demo:
	@for s in S02 S03; do \
	  if [ -f cassettes/$$s.json ]; then $(PY)/quietkey run $$s --model replay; \
	  else $(PY)/quietkey run $$s; fi; echo; done

eval:
	$(PY)/quietkey eval

# What each half of the revoke rule prevents (writes tests/results/*-ablation-*.md)
ablations:
	@for a in $(ABLATIONS); do $(PY)/quietkey eval --ablation $$a | tail -1; done

# Needs ANTHROPIC_API_KEY: re-record every scenario against the live model
record:
	@for d in tests/scenarios/S*/; do s=$$(basename $$d | cut -d- -f1); \
	  $(PY)/quietkey run $$s --model claude --record | tail -3; done

clean:
	rm -rf .quietkey .pytest_cache
