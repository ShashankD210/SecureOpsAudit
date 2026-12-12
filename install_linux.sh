#!/bin/sh
# Check prerequisites and optionally install a per-user launcher (no sudo needed).
#   ./install_linux.sh           check Python and show how to run
#   ./install_linux.sh --user    copy app.py to ~/.local/share and add ~/.local/bin/secureops-audit
set -eu
cd "$(dirname "$0")"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null || {
  echo "Python 3.10 or newer is required (found: $(python3 --version 2>&1 || echo none))." >&2; exit 1; }
echo "Python OK: $(python3 --version). No pip dependencies are required."
case "${1:-}" in
  --user)
    dest="${XDG_DATA_HOME:-$HOME/.local/share}/secureops-audit-app"; bindir="$HOME/.local/bin"
    mkdir -p "$dest" "$bindir"
    cp app.py "$dest/app.py"
    printf '#!/bin/sh\nexec python3 "%s/app.py" "$@"\n' "$dest" > "$bindir/secureops-audit"
    chmod 755 "$bindir/secureops-audit"
    echo "Installed. Run: secureops-audit   (ensure $bindir is on your PATH)"
    echo "Open http://127.0.0.1:8765" ;;
  "") echo "Run ./run_web.sh to start, or ./install_linux.sh --user to install a launcher." ;;
  *) echo "Usage: $0 [--user]" >&2; exit 2 ;;
esac
