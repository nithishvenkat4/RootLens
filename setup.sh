#!/usr/bin/env bash
set -euo pipefail

echo "=== RootLens AI One-Command Setup ==="
PYTHON_BIN="${PYTHON_BIN:-python3}"

if [ ! -d ".venv" ]; then
  echo "Creating virtual environment (.venv)..."
  "$PYTHON_BIN" -m venv .venv
fi

echo "Installing dependencies..."
.venv/bin/pip install --upgrade pip -q
.venv/bin/pip install -r requirements.txt -q

if [ ! -f ".env" ] && [ -f ".env.example" ]; then
  cp .env.example .env
  echo "Created .env from .env.example (add GEMINI_API_KEY optionally)."
fi

echo "Running syntax check..."
.venv/bin/python -m compileall -q api.py app.py rootlens tests

echo "Running test suite (if pytest is installed)..."
if .venv/bin/python -c "import pytest" 2>/dev/null; then
  .venv/bin/python -m pytest -q
else
  echo "pytest not installed; run '.venv/bin/pip install pytest && .venv/bin/python -m pytest -q' to verify tests."
fi

echo ""
echo "Setup complete!"
echo "  Dashboard: .venv/bin/streamlit run app.py"
echo "  API:       .venv/bin/uvicorn api:app --reload"
