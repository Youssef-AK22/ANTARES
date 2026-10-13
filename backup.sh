#!/bin/bash
BACKUP_DIR="/home/pi/ANTARES/backups"
mkdir -p $BACKUP_DIR
DATE=$(date +%Y%m%d_%H%M%S)
FILE="$BACKUP_DIR/antares_backup_$DATE.tar.gz"

tar -czf "$FILE" \
    --exclude='*.pyc' \
    --exclude='__pycache__' \
    --exclude='*.db' \
    --exclude='backups' \
    --exclude='logs' \
    /home/pi/ANTARES/

SIZE=$(du -h "$FILE" | cut -f1)
echo "✅ Backup: $FILE ($SIZE)"

# Keep only last 10 backups
ls -t $BACKUP_DIR/antares_backup_*.tar.gz | tail -n +11 | xargs rm -f 2>/dev/null
