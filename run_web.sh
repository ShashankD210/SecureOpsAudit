#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null || {
  echo "Python 3.10 or newer is required." >&2; exit 1; }
exec python3 app.py "$@"
