#!/usr/bin/env bash
set -euo pipefail

DB="/var/lib/agent-internet/registry.sqlite3"
BACKUP_DIR="/var/backups/agent-internet"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="${BACKUP_DIR}/registry-${STAMP}.sqlite3"

if [[ ! -f "$DB" ]]; then
    echo "Database not found: $DB" >&2
    exit 1
fi

install -d -o root -g root -m 0700 "$BACKUP_DIR"
sqlite3 "$DB" ".backup '$DEST'"
chmod 0600 "$DEST"

# Keep 14 days of daily backups.
find "$BACKUP_DIR" -type f -name 'registry-*.sqlite3' -mtime +14 -delete

echo "Created SQLite-consistent backup: $DEST"
