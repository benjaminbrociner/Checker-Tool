#!/usr/bin/env bash
# One-time setup: virtualenv, dependencies, .env from the template, app-menu launcher.
# Safe to re-run; it never overwrites an existing .env.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-python3}"
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' \
  || { echo "Python 3.12+ is required (found $("$PYTHON" --version))." >&2; exit 1; }

if [[ ! -d .venv ]]; then
  echo "Creating virtualenv..."
  "$PYTHON" -m venv .venv
fi
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -e '.[dev]'

if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "Created .env from .env.example. Add your API keys there."
fi
chmod 600 .env  # it holds API keys

"$ROOT/scripts/install-desktop-entry.sh"
echo
echo "Done. Open 'Checker-Tool' from your app menu, or run: .venv/bin/checker-app"
