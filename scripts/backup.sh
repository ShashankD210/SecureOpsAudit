#!/bin/sh
set -eu
DB="${XDG_DATA_HOME:-$HOME/.local/share}/secureops-audit/audit.sqlite3"
DEST="${1:-./backups}"
mkdir -p "$DEST"
cp "$DB" "$DEST/audit-$(date +%Y%m%d%H%M%S).sqlite3"
echo "Backup done"
