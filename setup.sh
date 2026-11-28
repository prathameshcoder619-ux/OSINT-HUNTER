#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is required."; exit 1
fi

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip setuptools wheel
python -m pip install -e ".[dev]"

echo
echo "OSINT HUNTER installed."
echo "Activate with: source .venv/bin/activate"
echo "Try: osinthunter --help"
echo "Run dashboard: streamlit run osinthunter/dashboard.py"
echo "Run tests: pytest -q"
