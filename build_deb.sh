#!/bin/sh
# Build dist/secureops-audit_<version>_all.deb from the files in this directory.
# Single source of truth: app.py and the docs here are copied into the package at build time.
set -eu
cd "$(dirname "$0")"
command -v dpkg-deb >/dev/null 2>&1 || { echo "dpkg-deb not found (install the 'dpkg' package)" >&2; exit 1; }

VERSION=$(sed -n "s/^VERSION = '\(.*\)'$/\1/p" app.py)
CTRL=$(sed -n 's/^Version: //p' debian/DEBIAN/control)
[ -n "$VERSION" ] || { echo "could not read VERSION from app.py" >&2; exit 1; }
[ "$VERSION" = "$CTRL" ] || { echo "version mismatch: app.py=$VERSION control=$CTRL" >&2; exit 1; }

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
cp -r debian/. "$STAGE/"

SHARE="$STAGE/usr/share/secureops-audit"; DOC="$STAGE/usr/share/doc/secureops-audit"
install -d -m 755 "$SHARE" "$DOC"
install -m 644 app.py README.md INTRODUCTION.md "$SHARE/"
gzip -9nc CHANGELOG.md > "$DOC/CHANGELOG.md.gz"; chmod 644 "$DOC/CHANGELOG.md.gz"
cat > "$DOC/copyright" <<EOT
SecureOps Audit - Copyright (c) SecureOps Audit Project.
License: not yet specified. Replace this file with the project's chosen license before distributing the package.
EOT
chmod 644 "$DOC/copyright"
chmod 755 "$STAGE/usr/bin/secureops-audit"

find "$STAGE" -type d -exec chmod 755 {} +
(cd "$STAGE" && find usr -type f -exec md5sum {} + | sort -k2 > DEBIAN/md5sums)
chmod 644 "$STAGE/DEBIAN/md5sums" "$STAGE/DEBIAN/control"
SIZE=$(du -sk "$STAGE/usr" | cut -f1)
printf 'Installed-Size: %s\n' "$SIZE" >> "$STAGE/DEBIAN/control"

mkdir -p dist
OUT="dist/secureops-audit_${VERSION}_all.deb"
dpkg-deb --build --root-owner-group "$STAGE" "$OUT"
echo "Built $OUT"
