"""
Packet Sniffer — Captures traffic, extracts features, runs AI prediction,
auto-blocks high-risk IPs, and correlates threat events.
"""
import time
import threading
import queue
import datetime
from scapy.all import sniff, IP

from core.predictor import predictor
from core.database import DB
from utils.port_manager import close_port, is_closed
from utils.logger import get_logger
from utils.feature_extractor import flow_tracker
from utils.shield import analyze as shield_analyze, evaluate_ai
from utils.correlation import correlator
from utils.autoblock import autoblocker

log = get_logger("sniffer")
db = DB()

_active = False
_stop = threading.Event()
_q = queue.Queue()
_threats = []
_stats = {
    'total_packets': 0,
    'suspicious_packets': 0,
    'high_risk': 0,
    'medium_risk': 0,
    'start_time': time.time(),
    'packet_rate': 0.0
}
_lock = threading.Lock()


def record(port, pred):
    """Hook for port manager stats if needed."""
    pass


def _worker():
    """Background thread to insert packets into the database safely."""
    while not _stop.is_set():
        try:
            item = _q.get(timeout=1)
            # You can batch this or log individually
            db.log(item) 
            _q.task_done()
        except queue.Empty:
            continue
        except Exception as e:
            log.error(f"DB Worker error: {e}")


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


def process(pkt):
    """Called for every single packet captured by Scapy."""
    # Spoofing detection (runs on ALL packets, incl. ARP)
    try:
        from utils.spoof_detector import analyze_all as _spoof_all
        from scapy.all import ARP as _ARP, DNS as _DNS
        _sp_at, _sp_sev, _sp_src = _spoof_all(pkt)
        if _sp_at:
            _proto = "ARP" if pkt.haslayer(_ARP) else ("DNS" if pkt.haslayer(_DNS) else "IP")
            _dst = pkt[IP].dst if pkt.haslayer(IP) else "unknown"
            _q.put({
                "src_ip": _sp_src or "unknown", "dst_ip": _dst,
                "src_port": 0, "dst_port": 0,
                "protocol": _proto, "length": len(pkt),
                "prediction": _sp_sev, "confidence": 1.0,
                "attack_type": _sp_at, "severity": _sp_sev,
                "port_action": "", "solution": "Investigate source IP",
                "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            })
            with _lock:
                _stats["suspicious_packets"] += 1
                if _sp_sev == "High": _stats["high_risk"] += 1
                elif _sp_sev == "Medium": _stats["medium_risk"] += 1
    except Exception as _sp_err:
        log.debug(f"spoof detect failed: {_sp_err}")

    if not pkt.haslayer(IP): 
        return
    # Flow accumulation for AI (7 CIC-IDS features)
    try:
        flow_tracker.add_packet(pkt)
    except Exception as _fe:
        log.debug(f"flow add failed: {_fe}")
    try:
        f = predictor.extract(pkt)
        if not f: 
            return
            
        risk, conf, at, solution, severity = predictor.predict(f)

        # ─── SHIELD: MAXIMUM rule layer (always on, defensive) ───
        _sr, _sat = None, None
        try:
            _sr, _sat = shield_analyze(
                pkt[IP].src,
                f.get('dst_port', 0),
                f.get('tcp_flags', ''),
                f.get('protocol', 0),
            )
        except Exception as _se:
            log.debug(f"shield analyze failed: {_se}")
        if _sr:
            # Shield verdict wins over AI's "Normal"
            if _sr == "High" or risk == "Normal":
                risk = _sr
                at = _sat
                conf = 1.0 if _sr == "High" else max(conf, 0.6)
                severity = _sr if _sr in ("High", "Medium", "Low") else "Medium"
                solution = "Shield: block source IP"

        # ─── SHIELD: AI override (any signal above threshold = alert) ───
        try:
            _ai_prob = (1.0 - float(conf)) if at == "Normal" else float(conf)
            _new = evaluate_ai(_ai_prob, risk, float(conf))
            if _new != risk:
                risk = _new
                if at == "Normal":
                    at = "AI Suspicious"
                severity = _new if _new in ("High", "Medium", "Low") else severity
        except Exception as _e:
            pass


        # 1. Update Stats
        with _lock:
            _stats['total_packets'] += 1
            if risk != "Normal":
                _stats['suspicious_packets'] += 1
                if risk == "High": 
                    _stats['high_risk'] += 1
                elif risk == "Medium": 
                    _stats['medium_risk'] += 1

        dp = f.get('dst_port', 0)
        record(dp, risk)

        # 2. Threat Correlation
        correlated_event = correlator.process(pkt[IP].src, dp)
        if correlated_event:
            log.warning(f"🚨 CORRELATED EVENT: {correlated_event['type']} from {correlated_event['ip']} — {correlated_event['details']}")
            _q.put({
                'src_ip': correlated_event['ip'],
                'dst_ip': 'multiple',
                'src_port': 0,
                'dst_port': 0,
                'protocol': 'TCP',
                'length': 0,
                'prediction': 'High',
                'confidence': 1.0,
                'attack_type': correlated_event['type'],
                'severity': 'High',
                'port_action': '',
                'timestamp': datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            })

        # 3. Automatic Port Closing (if targeted dangerous port)
        pa = ""
        if risk == "High" and dp in {22, 23, 445, 3389, 3306, 1433}:
            if not is_closed(dp):
                close_port(dp, f"Auto: {at}")
                pa = "port_closed"
                db.close_port_log(dp, f"Auto: {at}")

        # 4. Auto-Block (if High risk)
        if risk == "High" and pkt.haslayer(IP):
            src_ip = pkt[IP].src
            autoblocker.process({
                'src_ip': src_ip,
                'prediction': at,
                'risk': risk,
                'confidence': conf,
            })

        # 5. Queue for Database
        info = {
            'src_ip': pkt[IP].src, 
            'dst_ip': pkt[IP].dst, 
            'src_port': f.get('src_port', 0),
            'dst_port': dp, 
            'protocol': str(f.get('protocol', '')), 
            'length': f.get('length', 0),
            'prediction': risk, 
            'confidence': conf, 
            'attack_type': at, 
            'severity': severity,
            'port_action': pa, 
            'timestamp': datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        _q.put(info)

        # 6. Keep in memory for Dashboard
        if risk != "Normal":
            _threats.append(info)
            if len(_threats) > 100: 
                _threats = _threats[-100:]
            
            # Only print HIGH risk to log to avoid spam
            if risk == "High":
                log.warning(f"⚠ HIGH | {pkt[IP].src} → {pkt[IP].dst}:{dp} | {at} | conf={conf:.2f}")

    except Exception as e:
        pass


def _flush_ai_flows():
    """Every 2s, flush expired flows → AI predict → queue for DB if not Normal."""
    log.info("🔄 AI flow flusher started")
    while running():
        time.sleep(2)
        try:
            flows = flow_tracker.flush_expired()
            for key, features in flows:
                try:
                    risk, conf, at, solution, sev = predictor.predict_flow(features)
                    if risk == "Normal":
                        continue
                    info = {
                        'src_ip': key[0], 'dst_ip': key[2],
                        'src_port': key[1], 'dst_port': key[3],
                        'protocol': str(key[4]),
                        'length': int(features[6]),
                        'prediction': risk, 'confidence': float(conf),
                        'attack_type': at, 'severity': sev,
                        'port_action': '', 'solution': solution,
                        'timestamp': datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    }
                    _q.put(info)
                    with _lock:
                        if risk in ("High", "Medium"):
                            _stats['suspicious_packets'] += 1
                            if risk == "High":
                                _stats['high_risk'] += 1
                            elif risk == "Medium":
                                _stats['medium_risk'] += 1
                except Exception as _e:
                    log.debug(f"flow predict failed: {_e}")
        except Exception as _e:
            log.error(f"flush worker error: {_e}")
    log.info("🛑 AI flow flusher stopped")


def start():
    global _active, _stop
    if _active: 
        return
    _active = True
    _stop.clear()
    
    # Start DB background worker
    threading.Thread(target=_worker, daemon=True).start()
    
    # Start Sniffer
    iface = get_default_interface()
    log.info(f"📡 Capturing on interface: {iface}")
    
    def sniff_thread():
        sniff(iface=iface, prn=process, store=0, stop_filter=lambda x: _stop.is_set())
    
    threading.Thread(target=sniff_thread, daemon=True).start()
    
    # Load AI Models
    predictor.load()

    # AI flow flusher
    threading.Thread(target=_flush_ai_flows, daemon=True, name="ai_flush").start()


def stop():
    global _active
    _active = False
    _stop.set()


def running():
    return _active


def get_stats():
    with _lock:
        e = time.time() - _stats['start_time']
        if e > 0: 
            _stats['packet_rate'] = _stats['total_packets'] / e
        return _stats.copy()


def get_recent(n=10):
    return _threats[-n:]
