#!/usr/bin/env bash
# Sync Beacle static site to oracle2. Usage: ./sync-beacle-site.sh [ssh-host]
set -euo pipefail
HOST="${1:-oracle2}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SITE="$ROOT/site"
DEST="ubuntu@${HOST}:/var/www/beacle/"

rsync -avz \
  "$SITE/index.html" \
  "$SITE/favicon.ico" \
  "$SITE/demo-poster.png" \
  "$DEST"

rsync -avz --delete \
  "$SITE/shots/" \
  "${DEST}shots/"

# the live demo is a local build (site/demo is not in git); skip when absent
if [ -f "$SITE/demo/index.html" ]; then
  rsync -avz --delete "$SITE/demo/" "${DEST}demo/"
fi

echo "Synced to $DEST — reload not required (static files)."