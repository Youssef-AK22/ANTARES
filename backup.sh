#!/bin/bash
# backup.sh — one backup per day, keeps last 7, compressed
# Path auto-detected from script location (works on Youssef's laptop and Essam's Pi)
set -euo pipefail

PROJ="${PROJ:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
BK="$PROJ/backups"
LOG="$PROJ/logs/backup.log"
TODAY=$(date +%Y%m%d)

mkdir -p "$BK" "$PROJ/logs"
log() { echo "$(date '+%F %T') [backup] $*" | tee -a "$LOG"; }

if ls "$BK"/antares_backup_${TODAY}_*.tar.gz >/dev/null 2>&1; then
    log "Today's backup already exists — skipping (delete today's file to force)"
    exit 0
fi

FREE_KB=$(df -P "$BK" | awk 'NR==2 {print $4}')
if [ "$FREE_KB" -lt 512000 ]; then
    log "ERROR: only $((FREE_KB/1024)) MB free — aborting"
    exit 1
fi

STAMP=$(date +%Y%m%d_%H%M%S)
OUT="$BK/antares_backup_${STAMP}.tar.gz"

log "Creating $OUT"
tar czf "$OUT" \
    --exclude='venv312' --exclude='venv' --exclude='backups' \
    --exclude='logs' --exclude='__pycache__' \
    --exclude='*.joblib' --exclude='data/*.db*' --exclude='.git' \
    -C "$PROJ" .

if ! tar tzf "$OUT" >/dev/null 2>&1; then
    log "ERROR: verification failed, deleting $OUT"; rm -f "$OUT"; exit 1
fi
log "Created $OUT ($(du -h "$OUT" | cut -f1))"

find "$BK" -maxdepth 1 -name 'antares_backup_*.tar.gz' -mtime +7 -print -delete >> "$LOG"
log "Done. Backups kept: $(ls "$BK"/antares_backup_*.tar.gz 2>/dev/null | wc -l)"
