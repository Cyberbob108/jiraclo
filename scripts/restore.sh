#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <path-to-backup.db>"
  exit 1
fi

BACKUP_FILE="$1"
if [ ! -f "$BACKUP_FILE" ]; then
  echo "Backup file not found: $BACKUP_FILE"
  exit 1
fi

echo "Stopping app before restoring SQLite database..."
docker compose stop app
docker compose cp "$BACKUP_FILE" app:/app/data/tracker.db
docker compose exec -T app rm -f /app/data/tracker.db-wal /app/data/tracker.db-shm || true
docker compose start app
echo "Restore complete."
