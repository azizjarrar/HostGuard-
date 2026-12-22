#!/usr/bin/env bash
# Runs on the Azure VM: backs up SQLite, pulls main, sanity-checks Python, reloads PM2.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p data/backups
chmod 700 data data/backups 2>/dev/null || true

if [ ! -f .env ]; then
  echo "WARNING: .env not found in $(pwd) — copy it from your local machine before running AI/email features."
fi

if [ -f data/hostguard.db ]; then
  BACKUP_FILE="data/backups/hostguard-$(date +%Y%m%d-%H%M%S).db"
  python3 - "$BACKUP_FILE" <<'PY'
import sqlite3, sys
src = sqlite3.connect("data/hostguard.db")
dst = sqlite3.connect(sys.argv[1])
try:
    src.backup(dst)
finally:
    dst.close()
    src.close()
PY
  chmod 600 "$BACKUP_FILE" data/hostguard.db 2>/dev/null || true
  echo "Backed up SQLite DB to $BACKUP_FILE"
  # Keep only the 10 most recent backups to avoid filling disk
  ls -1t data/backups/hostguard-*.db 2>/dev/null | tail -n +11 | xargs -r rm -f
fi

PREVIOUS_COMMIT="$(git rev-parse HEAD)"
git fetch origin main
git reset --hard origin/main

# The running processes are only reloaded if the new code compiles and passes its tests
if ! { python3 -m py_compile run_all.py backend/server.py && python3 -m unittest discover -s tests; }; then
  echo "ERROR: new version failed its checks. Restoring $PREVIOUS_COMMIT; nothing was reloaded."
  git reset --hard "$PREVIOUS_COMMIT"
  exit 1
fi

pm2 startOrReload ecosystem.config.cjs --update-env
pm2 save
echo "Deployed HostGuard $(git rev-parse --short HEAD)"
