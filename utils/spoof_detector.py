"""Spoofing detection: ARP, DNS, IP.

Detects three MITM/spoofing attacks using Scapy packet inspection:
  - ARP spoofing: gratuitous replies + MAC-IP binding changes
  - DNS spoofing: response name != query name
  - IP spoofing: TTL anomalies from non-local sources
"""
from time import time
from utils.logger import get_logger

log = get_logger("spoof_detector")

ALERT_COOLDOWN = 30.0  # seconds — prevents DB flood on repeated alerts


class ARPSpoofDetector:
    """Track MAC<->IP bindings; alert on gratuitous replies or changes."""

    def __init__(self):
        self.bindings = {}       # ip -> (mac, first_seen, last_seen)
        self._last_alert = {}

    def analyze(self, pkt):
        from scapy.all import ARP
        if not pkt.haslayer(ARP):
            return None, None, None
        arp = pkt[ARP]
        src_ip, src_mac, op = arp.psrc, arp.hwsrc, arp.op  # 1=req, 2=reply
        if not src_ip or not src_mac:
            return None, None, None

        now = time()
        existing = self.bindings.get(src_ip)
        if existing is None:
            self.bindings[src_ip] = (src_mac, now, now)
            if op == 2:  # gratuitous reply from unknown binding
                return self._alert(src_ip, "ARP Spoofing (gratuitous)", "High", now)
            return None, None, None

        prev_mac, first_seen, _ = existing
        self.bindings[src_ip] = (prev_mac, first_seen, now)

        if src_mac != prev_mac:
            return self._alert(
                src_ip,
                f"ARP Spoofing (MAC change {prev_mac[:8]}->{src_mac[:8]})",
                "High", now,
            )
        return None, None, None

    def _alert(self, src_ip, at, sev, now):
        key = (src_ip, "ARP")
        if now - self._last_alert.get(key, 0) < ALERT_COOLDOWN:
            return None, None, None
        self._last_alert[key] = now
        log.warning(f"🚨 {at} from {src_ip}")
        return at, sev, src_ip


class DNSSpoofDetector:
    """Track DNS query IDs; alert on name mismatch in responses."""

    def __init__(self, timeout=10.0):
        self.pending = {}        # (trans_id, src, dport) -> (query_name, ts)
        self.timeout = timeout
        self._last_alert = {}

    def analyze(self, pkt):
        from scapy.all import DNS, IP, UDP
        if not pkt.haslayer(DNS) or not pkt.haslayer(UDP):
            return None, None, None
        dns = pkt[DNS]
        trans_id = dns.id

        # Skip mDNS (port 5353) and reverse-lookup PTR queries — query/answer
        # names legitimately differ for those by protocol design
        try:
            qtype = dns.qd.qtype if dns.qd else None
        except Exception:
            qtype = None
        if pkt[UDP].dport == 5353 or pkt[UDP].sport == 5353:
            return None, None, None
        if qtype == 12:  # PTR — reverse lookup, always different names
            return None, None, None

        if dns.qr == 0:  # query
            qname = None
            try:
                if dns.qd:
                    qname = getattr(dns.qd, "qname", None)
            except Exception:
                pass
            if qname:
                name = qname.decode(errors="ignore") if isinstance(qname, bytes) else str(qname)
                key = (trans_id, pkt[IP].src, pkt[UDP].dport)
                self.pending[key] = (name, time())
            return None, None, None

        # response — find outstanding query with same ID
        match = None
        for k in list(self.pending.keys()):
            if k[0] == trans_id:
                match = k
                break
        if match is None:
            return None, None, None

        query_name, _ = self.pending.pop(match)
        answer_name = None
        try:
            if dns.an:
                rrname = getattr(dns.an, "rrname", None)
                if rrname:
                    answer_name = rrname.decode(errors="ignore") if isinstance(rrname, bytes) else str(rrname)
        except Exception:
            pass

        if answer_name:
            q = query_name.rstrip(".").lower()
            a = answer_name.rstrip(".").lower()
            # Skip .local (mDNS) and arpa (reverse DNS) — legitimate different-name cases
            if q.endswith(".local") or q.endswith(".arpa"):
                return None, None, None
            if q != a:
                return self._alert(
                    pkt[IP].src,
                    f"DNS Spoofing ({q} -> {a})",
                    "High",
                )
        return None, None, None

    def _alert(self, src_ip, at, sev):
        now = time()
        key = (src_ip, "DNS")
        if now - self._last_alert.get(key, 0) < ALERT_COOLDOWN:
            return None, None, None
        self._last_alert[key] = now
        log.warning(f"🚨 {at} from {src_ip}")
        return at, sev, src_ip

    def cleanup(self):
        now = time()
        for k in list(self.pending.keys()):
            if now - self.pending[k][1] > self.timeout:
                del self.pending[k]


class IPSpoofDetector:
    """Detect TTL anomalies and internal-source packets on external ifaces."""

    PRIVATE = (
        "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
        "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.",
        "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168.",
        "127.",
    )

    def __init__(self):
        self._last_alert = {}

    def _is_private(self, ip):
        return ip.startswith(self.PRIVATE)

    def analyze(self, pkt):
        from scapy.all import IP
        if not pkt.haslayer(IP):
            return None, None, None
        src = pkt[IP].src
        ttl = pkt[IP].ttl
        # Non-private IP with unusually low TTL — typical of spoofed sources
        if not self._is_private(src) and ttl < 8:
            return self._alert(src, f"IP Spoofing (low TTL={ttl})", "Medium")
        return None, None, None

    def _alert(self, src_ip, at, sev):
        now = time()
        key = (src_ip, "IP")
        if now - self._last_alert.get(key, 0) < ALERT_COOLDOWN:
            return None, None, None
        self._last_alert[key] = now
        log.warning(f"🚨 {at} from {src_ip}")
        return at, sev, src_ip


arp_detector = ARPSpoofDetector()
dns_detector = DNSSpoofDetector()
ip_detector = IPSpoofDetector()


def analyze_all(pkt):
    """Run all detectors in priority order. Returns (attack_type, severity, src_ip) or (None, None, None)."""
    for detector in (arp_detector, dns_detector, ip_detector):
        try:
            at, sev, src = detector.analyze(pkt)
            if at:
                return at, sev, src
        except Exception as e:
            log.debug(f"{detector.__class__.__name__} failed: {e}")
    return None, None, None
