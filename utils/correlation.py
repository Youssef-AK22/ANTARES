"""
Threat Correlation — Groups individual packets into meaningful attack events.
Prevents alert fatigue by correlating related packets.
"""
import time
from collections import defaultdict
from utils.logger import get_logger

log = get_logger("correlation")

class ThreatCorrelator:
    def __init__(self):
        # Format: { '192.168.1.50': { 'ports': set(), 'count': 0, 'first_seen': time } }
        self.tracker = defaultdict(lambda: {"ports": set(), "count": 0, "first_seen": time.time()})
        
        # Thresholds
        self.PORT_SCAN_THRESHOLD = 10  # Hits on 10 different ports = Port Scan
        self.FLOOD_THRESHOLD = 100     # 100 packets in 5 seconds = Flood
        self.TIME_WINDOW = 5           # Seconds to track
        self.COOLDOWN = 30             # Don't spam the same alert for 30 seconds
        
        self.last_alert_time = {}

    def process(self, src_ip, dst_port):
        """Called for every suspicious packet."""
        now = time.time()
        data = self.tracker[src_ip]

        # Reset if outside the time window
        if now - data["first_seen"] > self.TIME_WINDOW:
            data["ports"].clear()
            data["count"] = 0
            data["first_seen"] = now

        # Update tracker
        data["count"] += 1
        if dst_port:
            data["ports"].add(dst_port)

        # Check for cooldown
        if src_ip in self.last_alert_time:
            if now - self.last_alert_time[src_ip] < self.COOLDOWN:
                return None  # Don't spam alerts

        # --- Evaluate Threat ---
        
        # 1. Port Scan Detection
        if len(data["ports"]) >= self.PORT_SCAN_THRESHOLD:
            self.last_alert_time[src_ip] = now
            return {
                "type": "Port Scan",
                "ip": src_ip,
                "details": f"Scanned {len(data['ports'])} unique ports in {self.TIME_WINDOW}s",
                "severity": "High"
            }

        # 2. Flood/DDoS Detection
        if data["count"] >= self.FLOOD_THRESHOLD:
            self.last_alert_time[src_ip] = now
            return {
                "type": "Traffic Flood",
                "ip": src_ip,
                "details": f"Sent {data['count']} packets in {self.TIME_WINDOW}s",
                "severity": "High"
            }

        return None

    def cleanup(self):
        """Remove old entries to save memory."""
        now = time.time()
        to_delete = []
        for ip, data in self.tracker.items():
            if now - data["first_seen"] > (self.TIME_WINDOW * 2):
                to_delete.append(ip)
        for ip in to_delete:
            del self.tracker[ip]


# Singleton
correlator = ThreatCorrelator()
