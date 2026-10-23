"""Flow-based feature extractor matching CIC-IDS-2017 columns 1-7."""
import time
from utils.logger import get_logger

log = get_logger("feature_extractor")


class FlowTracker:
    FEATURE_NAMES = [
        "Destination Port", "Flow Duration", "Total Fwd Packets",
        "Total Backward Packets", "Total Length of Fwd Packets",
        "Total Length of Bwd Packets", "Fwd Packet Length Max",
    ]

    def __init__(self, idle_timeout=2.0, max_duration=60.0, max_flows=50000):
        self.idle_timeout = idle_timeout
        self.max_duration = max_duration
        self.max_flows = max_flows
        self.flows = {}

    def _flow_key(self, pkt):
        """Return (canonical_key, is_forward).

        CIC-IDS convention: lower port = server. Forward = client → server.
        canonical_key = (client_ip, client_port, server_ip, server_port, proto)
        so key[3] is always the server's destination port.
        """
        from scapy.all import IP, TCP, UDP
        if not pkt.haslayer(IP):
            return None, None
        proto = pkt[IP].proto
        if pkt.haslayer(TCP):
            sp, dp = pkt[TCP].sport, pkt[TCP].dport
        elif pkt.haslayer(UDP):
            sp, dp = pkt[UDP].sport, pkt[UDP].dport
        else:
            sp = dp = 0

        if sp < dp:
            # source has lower port → source is server → backward
            client_ip, client_port = pkt[IP].dst, dp
            server_ip, server_port = pkt[IP].src, sp
            is_forward = False
        elif sp > dp:
            # source has higher port → source is client → forward
            client_ip, client_port = pkt[IP].src, sp
            server_ip, server_port = pkt[IP].dst, dp
            is_forward = True
        else:
            # ports equal (rare) → fall back to lexicographic IP compare
            if (pkt[IP].src, sp) < (pkt[IP].dst, dp):
                client_ip, client_port = pkt[IP].src, sp
                server_ip, server_port = pkt[IP].dst, dp
                is_forward = True
            else:
                client_ip, client_port = pkt[IP].dst, dp
                server_ip, server_port = pkt[IP].src, sp
                is_forward = False

        key = (client_ip, client_port, server_ip, server_port, proto)
        return key, is_forward

    def add_packet(self, pkt):
        if isinstance(pkt, list):
            for _p in pkt:
                self.add_packet(_p)
            return
        key, is_fwd = self._flow_key(pkt)
        if key is None:
            return
        now = time.time()
        pkt_len = len(pkt)
        if key not in self.flows:
            if len(self.flows) >= self.max_flows:
                oldest = min(self.flows, key=lambda k: self.flows[k]["last_time"])
                del self.flows[oldest]
            self.flows[key] = {
                "start_time": now, "last_time": now,
                "fwd_packets": 0, "bwd_packets": 0,
                "fwd_bytes": 0, "bwd_bytes": 0,
                "fwd_max_len": 0, "dst_port": key[3],
            }
        f = self.flows[key]
        f["last_time"] = now
        if is_fwd:
            f["fwd_packets"] += 1
            f["fwd_bytes"] += pkt_len
            if pkt_len > f["fwd_max_len"]:
                f["fwd_max_len"] = pkt_len
        else:
            f["bwd_packets"] += 1
            f["bwd_bytes"] += pkt_len

    def flush_expired(self):
        now = time.time()
        out = []
        for key, f in list(self.flows.items()):
            idle = now - f["last_time"]
            dur = now - f["start_time"]
            if idle > self.idle_timeout or dur > self.max_duration:
                out.append((key, self._compute_features(f)))
                del self.flows[key]
        return out

    def flush_all(self):
        out = [(k, self._compute_features(f)) for k, f in self.flows.items()]
        self.flows.clear()
        return out

    def _compute_features(self, f):
        duration_us = max(1, int((f["last_time"] - f["start_time"]) * 1_000_000))
        return [
            f["dst_port"],
            duration_us,
            f["fwd_packets"],
            f["bwd_packets"],
            f["fwd_bytes"],
            f["bwd_bytes"],
            f["fwd_max_len"],
        ]

    def __len__(self):
        return len(self.flows)


flow_tracker = FlowTracker()
