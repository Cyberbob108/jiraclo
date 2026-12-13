#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${1:-./backups}"
mkdir -p "$BACKUP_DIR"
STAMP="$(date +%Y%m%d_%H%M%S)"
OUT_FILE="$BACKUP_DIR/tracker_${STAMP}.db"

echo "Creating WAL-safe SQLite backup..."
docker compose exec -T app python -c "
import sqlite3
src = sqlite3.connect('/app/data/tracker.db')
dst = sqlite3.connect('/tmp/backup_tracker.db')
src.backup(dst)
dst.close()
src.close()
"
docker compose cp app:/tmp/backup_tracker.db "$OUT_FILE"
docker compose exec -T app rm -f /tmp/backup_tracker.db
echo "Backup saved to: $OUT_FILE"
