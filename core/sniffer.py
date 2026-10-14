"""Packet capture engine - sniffs network, analyzes with AI, logs results"""
from utils.autoblock import autoblocker
from scapy.all import sniff, IP
import threading, time, queue
from datetime import datetime
from .predictor import predictor
from .database import DB
from utils.port_manager import record, is_closed, close_port
from utils.logger import get_logger
log = get_logger("sniffer")

db = DB()
_stats = {'total_packets': 0, 'suspicious_packets': 0, 'high_risk': 0, 'medium_risk': 0, 'start_time': time.time(), 'packet_rate': 0}
_threats = []
_q = queue.Queue(maxsize=2000)
_active = False
_stop = threading.Event()
_lock = threading.Lock()

def get_stats():
    with _lock:
        e = time.time() - _stats['start_time']
        if e > 0: _stats['packet_rate'] = _stats['total_packets'] / e
        return _stats.copy()

def get_recent(n=10):
    return _threats[-n:]

def process(pkt):
    if not pkt.haslayer(IP): return
    try:
        f = predictor.extract(pkt)
        if not f: return
        risk, conf, at, solution, severity = predictor.predict(f)

        with _lock:
            _stats['total_packets'] += 1
            if risk != "Normal":
                _stats['suspicious_packets'] += 1
                if risk == "High": _stats['high_risk'] += 1
                elif risk == "Medium": _stats['medium_risk'] += 1

        dp = f.get('dst_port', 0)
        record(dp, risk)

        pa = ""
        if risk == "High" and dp in {22, 23, 445, 3389, 3306, 1433}:
            if not is_closed(dp):
                close_port(dp, f"Auto: {at}")
                pa = "port_closed"
                db.close_port_log(dp, f"Auto: {at}")

        # ============= AUTO-BLOCK =============
        if risk == "High" and pkt.haslayer(IP):
            src_ip = pkt[IP].src
            autoblocker.process({
                'src_ip': src_ip,
                'prediction': at,
                'risk': risk,
                'confidence': conf,
            })
        # ======================================

        info = {'src_ip': pkt[IP].src, 'dst_ip': pkt[IP].dst, 'src_port': f.get('src_port', 0),
                'dst_port': dp, 'protocol': str(f.get('protocol', '')), 'length': f.get('length', 0),
                'prediction': risk, 'confidence': conf, 'attack_type': at, 'severity': severity,
                'port_action': pa, 'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
        _q.put(info)
        if risk != "Normal":
            _threats.append(info)
            if len(_threats) > 100: _threats = _threats[-100:]
            log.info(f"⚠ {risk} | {pkt[IP].src} → {pkt[IP].dst}:{dp} | {at} | conf={conf:.2f}")
    except: pass
def _worker():
    batch = []
    while not _stop.is_set():
        try:
            item = _q.get(timeout=1)
            batch.append(item)
            if len(batch) >= 100: db.batch_log(batch); batch = []
            _q.task_done()
        except queue.Empty:
            if batch: db.batch_log(batch); batch = []

def get_default_interface():
    """Auto-detect the active network interface."""
    import subprocess
    try:
        result = subprocess.run(
            ["ip", "route", "get", "8.8.8.8"],
            capture_output=True, text=True
        )
        parts = result.stdout.split()
        if "dev" in parts:
            return parts[parts.index("dev") + 1]
    except Exception:
        pass
    from scapy.arch import get_if_list
    for iface in get_if_list():
        if iface != "lo":
            return iface
    return "eth0"


def start():
    global _active, _stop
    if _active:
        return
    _active = True
    _stop.clear()
    threading.Thread(target=_worker, daemon=True).start()

    iface = get_default_interface()
    log.info(f"📡 Capturing on interface: {iface}")

    def s():
        sniff(iface=iface, prn=process, store=0,
              stop_filter=lambda x: _stop.is_set())

    threading.Thread(target=s, daemon=True).start()
    predictor.load()

def stop():
    global _active
    _active = False; _stop.set()

def running():
    return _active
