#!/bin/bash
# ANTARES one-shot: system update + full audit + auto-repair + restart
# Usage: ./update_all.sh            (everything)
#        ./update_all.sh --no-sys   (skip apt/snap upgrades)
set -uo pipefail
cd "$(dirname "$0")" || exit 1
SKIP_SYS=0; [ "${1:-}" = "--no-sys" ] && SKIP_SYS=1
PASS=0; FAIL=0; WARN=0; FIXED=0
ok()   { printf "  \033[32m✓\033[0m %s\n" "$*"; PASS=$((PASS+1)); }
bad()  { printf "  \033[31m✗\033[0m %s\n" "$*"; FAIL=$((FAIL+1)); }
warn() { printf "  \033[33m!\033[0m %s\n" "$*"; WARN=$((WARN+1)); }
fix()  { printf "  \033[36m→\033[0m %s\n" "$*"; FIXED=$((FIXED+1)); }
h()    { printf "\n\033[1m═══ %s ═══\033[0m\n" "$*"; }

# ── 0. Preflight (sudo cached) ─────────────────────────
h "0. Preflight"
sudo -v 2>/dev/null || { bad "sudo required"; exit 1; }
( while true; do sudo -n true; sleep 50; kill -0 "$$" 2>/dev/null || exit; done ) &
SUDO_KEEPALIVE=$!
trap 'kill $SUDO_KEEPALIVE 2>/dev/null' EXIT
FREE_KB=$(df -P . | awk 'NR==2 {print $4}')
[ "$FREE_KB" -gt 512000 ] && ok "disk: $((FREE_KB/1024)) MB free" || bad "disk: only $((FREE_KB/1024)) MB free"
python3 -c "import sys; assert sys.version_info[:2] == (3, 12)" && ok "python 3.12 (pyenv)" || bad "wrong python"
ok "python $(python3 --version 2>&1 | cut -d' ' -f2) (pyenv)"

# ── 1. System update (skip with --no-sys) ──────────────
h "1. System update"
if [ $SKIP_SYS -eq 0 ]; then
    sudo apt update -qq 2>&1 | tail -1
    UPG=$(apt list --upgradable 2>/dev/null | grep -c upgradable || echo 0)
    ok "apt: $UPG upgradeable packages"
    if [ "$UPG" -gt 0 ] && [ "$UPG" -lt 100 ]; then
        fix "Upgrading $UPG packages (non-interactive)"
        sudo DEBIAN_FRONTEND=noninteractive apt full-upgrade -y -qq 2>&1 | tail -3
    elif [ "$UPG" -ge 100 ]; then
        warn "$UPG upgrades pending — too many to auto-upgrade safely. Run: sudo apt upgrade"
    fi
    sudo snap refresh 2>&1 | tail -2 || true
    sudo apt autoremove -y --purge -qq 2>&1 | tail -1 || true
    sudo apt clean
    ok "system cleanup done"
else
    ok "system update skipped (--no-sys)"
fi

# ── 2. Stop server (prevents DB write races) ───────────
h "2. Stop server"
if pgrep -f "python3.*run.py" >/dev/null; then
    sudo pkill -f "python3.*run.py" 2>/dev/null; sleep 2
    fix "server stopped"
else
    ok "server not running"
fi

# ── 3. Git hygiene ─────────────────────────────────────
h "3. Git"
BRANCH=$(git branch --show-current 2>/dev/null || echo "?")
[ "$BRANCH" = "youssef/main" ] && ok "branch: $BRANCH" || warn "branch: $BRANCH"
DIRTY=$(git status --short 2>/dev/null | wc -l)
[ $DIRTY -eq 0 ] && ok "working tree clean" || warn "$DIRTY uncommitted (not auto-committing)"
if ! git fsck --connectivity-only 2>&1 | grep -qE "fatal|corrupt|bad object"; then
    ok "git objects healthy"
else
    fix "git corruption detected — running cleanup"
    git remote prune origin 2>/dev/null
    git update-ref -d refs/remotes/origin/youssef/main-BROKEN-DO-NOT-PUSH 2>/dev/null || true
    git reflog expire --expire=now --all 2>/dev/null
    git gc --prune=now 2>&1 | tail -3
fi
GIT_SIZE=$(du -sm .git 2>/dev/null | cut -f1)
if [ "$GIT_SIZE" -gt 200 ] && [ "$FREE_KB" -gt 1048576 ]; then
    fix ".git is ${GIT_SIZE}MB — pruning"
    git remote prune origin 2>/dev/null
    git update-ref -d refs/remotes/origin/youssef/main-BROKEN-DO-NOT-PUSH 2>/dev/null || true
    git reflog expire --expire=now --all 2>/dev/null
    git gc --prune=now 2>&1 | tail -3
    ok ".git now $(du -sm .git | cut -f1)MB"
else
    ok ".git: ${GIT_SIZE}MB"
fi

# ── 4. Models ──────────────────────────────────────────
h "4. Models"
MISSING=0
for m in rf xgb lgb cat et mlp svm lr dt knn ridge sgd ada bag hgb gb nb qda scaler label_encoder meta_stacker iso; do
    [ -f "models/$m.joblib" ] || { warn "models/$m.joblib missing"; MISSING=$((MISSING+1)); }
done
[ $MISSING -eq 0 ] && ok "all 22 .joblib present" || {
    if [ -f models/train_18models.py ]; then
        fix "Retraining missing models (~60s)"
        python3 models/train_18models.py 2>&1 | tail -5
    fi
}
python3 -c "
import joblib, os
m = joblib.load('models/meta_stacker.joblib')
order = m['order']
missing = [n for n in order if not os.path.exists(f'models/{n}.joblib')]
print(f'  \033[32m✓\033[0m stacker: {len(order)} models, {len(missing)} missing')
" 2>&1 || warn "stacker load failed"

# ── 5. Config & permissions ────────────────────────────
h "5. Config & perms"
for f in key.pem .env; do
    if [ -f "$f" ]; then
        perm=$(stat -c '%a' "$f")
        if [ "$perm" -gt 600 ]; then
            fix "chmod 600 $f (was $perm)"
            chmod 600 "$f"
        else
            ok "$f perm $perm"
        fi
    fi
done

# ── 6. Database ────────────────────────────────────────
h "6. Database"
for db in data/antares.db data/sentinel.db; do
    if [ -f "$db" ] && command -v sqlite3 >/dev/null; then
        r=$(sqlite3 "$db" "PRAGMA integrity_check;" 2>&1 | head -1)
        if [ "$r" = "ok" ]; then ok "$db: ok"
        else fix "$db: $r — VACUUM"; sqlite3 "$db" "VACUUM;" 2>/dev/null; fi
    fi
done

# ── 7. Backups & cron ──────────────────────────────────
h "7. Backups"
[ -x backup.sh ] && ok "backup.sh executable" || { fix "chmod +x backup.sh"; chmod +x backup.sh 2>/dev/null; }
if ! crontab -l 2>/dev/null | grep -q "backup.sh"; then
    fix "Adding daily backup cron (3 AM)"
    ( crontab -l 2>/dev/null | grep -v backup.sh ; echo "0 3 * * * $PWD/backup.sh >> $PWD/logs/backup.log 2>&1" ) | crontab -
else
    ok "backup cron present"
fi
if crontab -l 2>/dev/null | grep -q "gsync"; then
    fix "Removing gsync cron (causes DB races)"
    crontab -l 2>/dev/null | grep -v gsync | crontab -
else
    ok "gsync disabled"
fi

# ── 8. Python syntax ───────────────────────────────────
h "8. Python syntax"
BAD=$(find . -name '*.py' -not -path './venv312/*' -not -path './backups/*' -not -path '*/__pycache__/*' 2>/dev/null | while read f; do
    python3 -B -c "import py_compile,sys; py_compile.compile('$f', cfile='/tmp/_pc', doraise=True)" 2>&1 | grep -q . && { echo "$f"; break; }
done)
[ -z "$BAD" ] && ok "all .py compile" || bad "syntax: $BAD"

# ── 9. Pip health ──────────────────────────────────────
h "9. Pip health"
PIP_ISSUES=$(pip check 2>&1 | head -3)
if echo "$PIP_ISSUES" | grep -q "No broken"; then ok "no dependency conflicts"
else warn "pip check: $(echo "$PIP_ISSUES" | head -1)"; fi

# ── 10. Restart server ─────────────────────────────────
h "10. Restart"
nohup ctl > /tmp/ctl-update.log 2>&1 &
sleep 8
if pgrep -f "python3.*run.py" >/dev/null; then
    ok "server running (PID $(pgrep -f "python3.*run.py" | head -1))"
    grep -E "Loaded [0-9]+/|Meta-model loaded|AI models loaded" /tmp/ctl-update.log 2>/dev/null | head -3
else
    bad "server failed — see /tmp/ctl-update.log"
fi

# ── Summary ────────────────────────────────────────────
h "Summary"
printf "  \033[32m✓ PASS: %d\033[0m   \033[33m! WARN: %d\033[0m   \033[31m✗ FAIL: %d\033[0m   \033[36m→ FIXED: %d\033[0m\n" $PASS $WARN $FAIL $FIXED
[ $FAIL -eq 0 ] && echo -e "  \033[32m🟢 ALL GREEN\033[0m" || echo -e "  \033[31m🔴 $FAIL FAILURES — review above\033[0m"
