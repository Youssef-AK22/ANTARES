"""Maximum sensitivity shield — DEFAULT.
Every packet is evaluated against every rule. AI overrides BENIGN
when confidence suggests model uncertainty. All thresholds at minimum.
"""
import os
from collections import defaultdict, deque
from time import time
from utils.logger import get_logger

log = get_logger("shield")

# HARDCODED MAXIMUM — override only via env var
SHIELD_MODE = os.environ.get("SHIELD_MODE", "maximum").lower()
if SHIELD_MODE not in {"off", "low", "medium", "high", "maximum"}:
    SHIELD_MODE = "maximum"

log.warning(f"🛡️  SHIELD: mode={SHIELD_MODE} (MAXIMUM — all detections at 100% sensitivity)")

DANGEROUS_PORTS = {21, 22, 23, 25, 110, 135, 137, 139, 445, 993, 995,
                   1433, 1434, 1521, 1723, 3306, 3389, 5432, 5900,
                   6379, 9200, 27017, 11211, 8291}

THRESHOLDS = {
    "off":     dict(port_scan=10**6, conn_flood=10**6, syn_flood=10**6, ai=2.0),
    "low":     dict(port_scan=20,    conn_flood=100,  syn_flood=100,  ai=0.85),
    "medium":  dict(port_scan=10,    conn_flood=30,   syn_flood=30,   ai=0.30),
    "high":    dict(port_scan=5,     conn_flood=15,   syn_flood=15,   ai=0.15),
    "maximum": dict(port_scan=2,     conn_flood=5,    syn_flood=5,    ai=0.001),
}
TH = THRESHOLDS[SHIELD_MODE]

_ports_per_ip = defaultdict(lambda: deque(maxlen=1000))
_conns_per_ip = defaultdict(lambda: deque(maxlen=1000))
_syns_per_ip  = defaultdict(lambda: deque(maxlen=1000))
WINDOW = 10.0

LAN_PREFIXES = ("192.168.", "10.", "127.", "172.16.", "172.17.",
                "172.18.", "172.19.", "172.20.", "172.21.", "172.22.",
                "172.23.", "172.24.", "172.25.", "172.26.", "172.27.",
                "172.28.", "172.29.", "172.30.", "172.31.")

def _is_lan(ip):
    return ip.startswith(LAN_PREFIXES)

def _prune(dq, now):
    """Prune old entries. Handles both float deques and (value, time) tuple deques."""
    while dq:
        first = dq[0]
        t = first[1] if isinstance(first, tuple) else first
        if now - t > WINDOW:
            dq.popleft()
        else:
            break
    return dq

def analyze(src_ip, dst_port, tcp_flags, protocol):
    """Return (risk, attack_type) or (None, None). Every rule fires at maximum."""
    if SHIELD_MODE == "off":
        return None, None
    now = time()
    is_lan = _is_lan(src_ip)

    # R1: Dangerous port from external
    if dst_port in DANGEROUS_PORTS and not is_lan:
        return "High", f"External {dst_port} Access"

    # R2: Port scan (2+ distinct ports / 10s)
    dq = _ports_per_ip[src_ip]
    _prune(dq, now)
    if dst_port > 0:
        dq.append((dst_port, now))
    uniq = {p for p, _ in dq}
    if len(uniq) >= TH["port_scan"]:
        return "High", f"Port Scan ({len(uniq)} ports/{int(WINDOW)}s)"

    # R3: Connection flood
    cq = _conns_per_ip[src_ip]
    _prune(cq, now)
    cq.append(now)
    if len(cq) >= TH["conn_flood"]:
        return "High", f"Connection Flood ({len(cq)} conns/{int(WINDOW)}s)"

    # R4: SYN flood
    tf = str(tcp_flags) if tcp_flags else ""
    if "S" in tf and "A" not in tf:
        sq = _syns_per_ip[src_ip]
        _prune(sq, now)
        sq.append(now)
        if len(sq) >= TH["syn_flood"]:
            return "High", f"SYN Flood ({len(sq)} SYNs/{int(WINDOW)}s)"

    # R5: ICMP flood
    if protocol == 1 and len(cq) >= TH["conn_flood"] * 2:
        return "Medium", f"ICMP Flood ({len(cq)} pkts/{int(WINDOW)}s)"

    # R6 (MAXIMUM ONLY): any external connection = Low risk
    if SHIELD_MODE == "maximum" and not is_lan and dst_port > 0:
        return "Low", f"External Connection ({dst_port})"

    return None, None

def evaluate_ai(ai_attack_prob, current_risk, current_conf):
    """Called after AI inference. In maximum mode, uncertain AI → at least Low."""
    if SHIELD_MODE == "off":
        return current_risk
    # Any AI attack probability above threshold
    if ai_attack_prob >= TH["ai"] and current_risk == "Normal":
        return "Medium"
    # AI says Normal but confidence < 0.999 (i.e., some uncertainty)
    if (SHIELD_MODE == "maximum"
        and current_risk == "Normal"
        and current_conf < 0.999):
        return "Low"
    return current_risk

def reset():
    _ports_per_ip.clear()
    _conns_per_ip.clear()
    _syns_per_ip.clear()
