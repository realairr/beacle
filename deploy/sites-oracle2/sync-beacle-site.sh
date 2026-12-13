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

echo "Synced to $DEST — reload not required (static files)."