.PHONY: setup test demo eval clean

setup:
	uv venv --python 3.12 .venv
	uv pip install --python .venv -e ".[dev]"

test:
	.venv/bin/pytest -q

demo:
	@echo "replay demo lands once the orchestrator is built"

eval:
	@echo "naive vs guarded harness lands once scenarios are built"

clean:
	rm -rf .quietkey .pytest_cache
