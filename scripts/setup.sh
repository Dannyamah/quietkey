#!/bin/sh
# Create .venv and install quietkey. Uses uv when installed; otherwise the standard
# library venv with the newest Python 3.11+ found on PATH.
set -e
cd "$(dirname "$0")/.."

if command -v uv >/dev/null 2>&1; then
  uv venv --python 3.12 .venv
  uv pip install --python .venv -e ".[dev,llm]"
  exit 0
fi

PYBIN=""
for p in python3.13 python3.12 python3.11 python3; do
  if command -v "$p" >/dev/null 2>&1 && "$p" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
    PYBIN="$p"
    break
  fi
done
if [ -z "$PYBIN" ]; then
  echo "quietkey needs Python 3.11 or newer (or uv: https://docs.astral.sh/uv/)." >&2
  exit 1
fi
echo "uv not found; using $PYBIN ($("$PYBIN" --version)) with venv"
"$PYBIN" -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -e ".[dev,llm]"
