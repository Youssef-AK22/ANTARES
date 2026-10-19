#!/bin/bash
# ANTARES one-shot finalizer
# Git cleanup + Nmap scanner + push + verify
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log()  { echo -e "${GREEN}[✓]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
die()  { echo -e "${RED}[✗]${NC} $*" >&2; exit 1; }
phase(){ echo; echo "════════ $* ════════"; }

PROJ_DIR="${PROJ_DIR:-$HOME/projects/ANTARES}"
BRANCH="${BRANCH:-youssef/main}"
COMMIT_MSG="${COMMIT_MSG:-18-model ensemble + Nmap scanner; clean git}"

cd "$PROJ_DIR" 2>/dev/null || die "Not found: $PROJ_DIR"
[ -d .git ]       || die "Not a git repo"
[ -d venv312 ]    || die "venv312 missing — recreate: python3.12 -m venv venv312"

# ─────────────────────────────────────────────────
phase "1/5  GIT CLEANUP"

git branch -f backup-$(date +%s) 2>/dev/null || true

cat > .gitignore <<'EOF'
__pycache__/
*.py[cod]
*.egg-info/
venv/
venv*/
.venv/
env/
models/*.joblib
models/data/
models/*.txt
models/*.zip
models/*.json
models/*.log
models/catboost_info/
models/training_log.txt
catboost_info/
data/*.db
data/*.db-wal
data/*.db-shm
data/*.json
.env
*.key
key.pem
cert.pem
*.bak
*.bak.*
backups/
logs/
*.log
*.pid
EOF

git rm -r --cached --ignore-unmatch \
    key.pem cert.pem data/ catboost_info/ models/catboost_info/ \
    models/nsl.zip models/KDDTrain.txt models/kdd1.txt models/kdd2.txt models/kdd3.txt \
    models/model_results.json models/training_log.txt \
    core/predictor.py.bak.* 2>/dev/null || true

git add -A
log "Sensitive files untracked, .gitignore hardened"

# ─────────────────────────────────────────────────
phase "2/5  NMAP INSTALL + SUDOERS"

command -v nmap >/dev/null 2>&1 || { log "Installing nmap…"; sudo apt update -qq && sudo apt install -y nmap >/dev/null; }
log "nmap: $(nmap --version | head -1)"

NMAP_BIN=$(command -v nmap)
if ! sudo -n "$NMAP_BIN" --version >/dev/null 2>&1; then
    log "Configuring passwordless sudo for $NMAP_BIN"
    echo "$USER ALL=(ALL) NOPASSWD: $NMAP_BIN" | sudo tee /etc/sudoers.d/nmap-antare >/dev/null
    sudo chmod 0440 /etc/sudoers.d/nmap-antare
    sudo -n "$NMAP_BIN" --version >/dev/null 2>&1 || die "sudoers rule failed"
fi
log "Passwordless nmap OK"

# ─────────────────────────────────────────────────
phase "3/5  NMAP SCANNER MODULE + ROUTE + UI"

cat > utils/vuln_scanner.py <<'EOF'
import subprocess, xml.etree.ElementTree as ET
from utils.logger import get_logger
log = get_logger("vuln_scanner")
NMAP_TIMEOUT = 120

def scan_network(target="192.168.1.0/24"):
    log.info(f"🔍 Nmap scan → {target}")
    try:
        r = subprocess.run(["sudo","-n","nmap","-sV","-T4","--open","-oX","-",target],
                           capture_output=True, text=True, timeout=NMAP_TIMEOUT)
    except subprocess.TimeoutExpired:
        return {"error": f"Scan timed out after {NMAP_TIMEOUT}s"}
    except Exception as e:
        return {"error": f"Spawn failed: {e}"}
    if r.returncode != 0:
        log.warning(f"nmap rc={r.returncode}: {r.stderr[:200]}")
        return {"error": f"nmap failed (rc={r.returncode}). Check sudoers."}
    hosts = []
    try:
        root = ET.fromstring(r.stdout)
        for h in root.findall("host"):
            s = h.find("status")
            if s is None or s.get("state") != "up": continue
            a = h.find("address"); ip = a.get("addr") if a is not None else "?"
            ports = []
            for p in h.findall("ports/port"):
                st = p.find("state")
                if st is None or st.get("state") != "open": continue
                sv = p.find("service")
                ports.append({"port": p.get("portid"),
                              "service": sv.get("name") if sv is not None else "unknown",
                              "version": sv.get("version") if sv is not None else "",
                              "product": sv.get("product") if sv is not None else ""})
            if ports: hosts.append({"ip": ip, "ports": ports})
    except Exception as e:
        log.error(f"XML parse: {e}"); return {"error": "Parse failed"}
    log.info(f"✅ Scan done — {len(hosts)} hosts")
    return {"target": target, "hosts": hosts}
EOF
log "utils/vuln_scanner.py"

if ! grep -q "api_vuln_scan" web/routes.py 2>/dev/null; then
    DECO=""
    if grep -qE "from flask_login import.*login_required|def login_required" web/routes.py; then
        DECO="@login_required"
    fi
    cat >> web/routes.py <<EOF

@app.route('/api/vuln-scan')
$DECO
def api_vuln_scan():
    from flask import request
    from utils.vuln_scanner import scan_network
    return jsonify(scan_network(request.args.get('target','192.168.1.0/24')))
EOF
    log "Route /api/vuln-scan added"
else
    log "Route already exists"
fi

DASH="web/templates/dashboard.html"
if [ -f "$DASH" ] && ! grep -q "runVulnScan" "$DASH"; then
    python3 - "$DASH" <<'PY'
import sys
p = sys.argv[1]; src = open(p).read()
btn = '<button class="btn btn-outline" onclick="runVulnScan()">🛡️ Scan Network</button>\n'
js = '''<script>
function runVulnScan(){const b=event.target;b.disabled=true;const o=b.textContent;b.textContent="Scanning…";
fetch('/api/vuln-scan').then(r=>r.json()).then(d=>{b.disabled=false;b.textContent=o;
if(d.error){alert("Scan error: "+d.error);return;}
if(!d.hosts.length){alert("No open ports on "+d.target);return;}
let m=`✅ ${d.hosts.length} host(s) on ${d.target}\\n\\n`;
d.hosts.forEach(h=>{m+=h.ip+"\\n";h.ports.forEach(p=>{m+=`  • ${p.port}/tcp  ${p.service}  ${p.product} ${p.version}\\n`;});m+="\\n";});
alert(m);}).catch(e=>{b.disabled=false;b.textContent=o;alert("Request failed: "+e);});}
</script>
'''
if '<div class="topbar-actions">' in src and 'runVulnScan' not in src:
    src = src.replace('<div class="topbar-actions">','<div class="topbar-actions">\n'+btn,1)
src = src.replace('</body>', js+'\n</body>',1) if '</body>' in src else src+js
open(p,'w').write(src)
print("dashboard patched")
PY
    log "Dashboard button + JS added"
fi

# ─────────────────────────────────────────────────
phase "4/5  COMMIT + PUSH"

git add -A
LARGE=$(git diff --cached --name-only | xargs -I{} sh -c \
    'test -f "{}" && [ $(stat -c%s "{}") -gt 50000000 ] && echo "{}"' 2>/dev/null)
[ -z "$LARGE" ] || die "Files >50MB still staged: $LARGE"

if git diff --cached --quiet; then warn "Nothing to commit"
else git commit -m "$COMMIT_MSG"; log "Committed"; fi

git push origin "$BRANCH" || die "Push failed — see error above"
log "Pushed to origin/$BRANCH"

# ─────────────────────────────────────────────────
phase "5/5  VERIFY"

echo "History checks (must all be 0):"
echo "  venv312:    $(git log --oneline --all -- venv312 | wc -l)"
echo "  key.pem:    $(git log --oneline --all -- key.pem | wc -l)"
echo "  antares.db: $(git log --oneline --all -- data/antares.db | wc -l)"
echo
echo "On-disk (must all be ✅):"
test -d venv312               && echo "  ✅ venv312"               || echo "  ❌ venv312"
test -f key.pem               && echo "  ✅ key.pem"               || echo "  ❌ key.pem"
test -f data/antares.db       && echo "  ✅ antares.db"            || echo "  ❌ antares.db"
test -f utils/vuln_scanner.py && echo "  ✅ vuln_scanner.py"       || echo "  ❌ vuln_scanner.py"

echo
if command -v ctl >/dev/null 2>&1; then
    warn "Restarting server with ctl…"
    sudo pkill -f "python3.*run.py" 2>/dev/null || true
    sleep 2
    ( ctl > /tmp/ctl.log 2>&1 & ) || true
    sleep 8
    if pgrep -af run.py >/dev/null; then log "Server running"; head -8 /tmp/ctl.log
    else warn "Server didn't start — run 'ctl' manually and check output"; fi
fi

echo
log "DONE. Paste all output above back to Youssef for confirmation."
