#!/usr/bin/env bash
# Secure Document Management System - one-command launcher.
#   ./run.sh            install dependencies (first run), seed demo data (first run), start the server
#   ./run.sh test       run the full automated security test-suite and regenerate docs/ evidence
#   ./run.sh audit      verify the tamper-evident audit chain from the command line
#   ./run.sh admin NAME create an administrator account (prompts for a password)
#   ./run.sh reset      delete ALL data (database, encrypted blobs, server secrets)
# Environment: DMS_PORT (5000)  DMS_HOST (127.0.0.1)  DMS_DEMO=0 (no demo accounts)  DMS_TLS=1 (self-signed HTTPS)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
export PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

find_python() {
  for candidate in python3 python py; do
    if command -v "$candidate" >/dev/null 2>&1 && \
       "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
      echo "$candidate"; return 0
    fi
  done
  return 1
}

command_name="${1:-start}"
if [ "$command_name" = "help" ] || [ "$command_name" = "-h" ] || [ "$command_name" = "--help" ]; then
  sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0
fi
if [ "$command_name" = "reset" ]; then
  read -r -p "This permanently deletes all users, documents and keys in ./data. Type YES to continue: " answer
  if [ "$answer" = "YES" ]; then rm -rf data && echo "data/ removed."; else echo "Cancelled."; fi
  exit 0
fi

PYTHON_BIN="$(find_python)" || { echo "Python 3.9 or newer is required (python3 --version)." >&2; exit 1; }

if [ ! -d .venv ]; then
  echo ">> Creating virtual environment (.venv)"
  "$PYTHON_BIN" -m venv .venv || { echo "venv failed. On Debian/Ubuntu run: sudo apt install python3-venv" >&2; exit 1; }
fi
if [ -x .venv/bin/python ]; then VENV_PY=".venv/bin/python"; else VENV_PY=".venv/Scripts/python.exe"; fi

wanted="$("$VENV_PY" -c 'import hashlib; print(hashlib.sha256(open("requirements.txt","rb").read()).hexdigest())')"
if [ ! -f .venv/.requirements.sha256 ] || [ "$(cat .venv/.requirements.sha256)" != "$wanted" ]; then
  echo ">> Installing dependencies (needs internet once)"
  "$VENV_PY" -m pip install --quiet --disable-pip-version-check -r requirements.txt
  echo "$wanted" > .venv/.requirements.sha256
fi

case "$command_name" in
  start|run|serve) exec "$VENV_PY" -m app serve ;;
  test)            shift; exec "$VENV_PY" -m tests "$@" ;;
  audit)           exec "$VENV_PY" -m app audit-verify ;;
  admin)           exec "$VENV_PY" -m app create-admin "${2:-admin}" ;;
  *) echo "Unknown command '$command_name'. Try: ./run.sh help" >&2; exit 2 ;;
esac
