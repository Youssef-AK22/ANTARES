"""ANTARES Hexa Analyzer — 6 Packet Capture Engines"""
import subprocess, json, time, threading, os, re
from datetime import datetime
from collections import defaultdict

class HexaAnalyzer:
    def __init__(self):
        self.results = {}
    
    def capture_all(self, interface='wlan0', count=30):
        results = {'scapy': [], 'tshark': [], 'tcpdump': [], 'pyshark': [], 'zeek': [], 'snort': []}
        threads = []
        for func in [self._scapy, self._tshark, self._tcpdump, self._pyshark, self._zeek, self._snort]:
            t = threading.Thread(target=lambda f=func: results.update({f.__name__.replace('_',''): f(interface, count)}), daemon=True)
            t.start(); threads.append(t)
        for t in threads: t.join(timeout=30)
        return results
    
    def _scapy(self, i, c):
        try:
            from scapy.all import sniff, IP
            pkts = []
            def p(pkt):
                if pkt.haslayer(IP): pkts.append({'src': pkt[IP].src, 'dst': pkt[IP].dst, 'len': len(pkt)})
            sniff(iface=i, prn=p, count=c, timeout=10, store=0)
            return pkts
        except: return []
    
    def _tshark(self, i, c):
        try:
            r = subprocess.run(f"sudo timeout 10 tshark -i {i} -c {c} -T json 2>/dev/null", shell=True, capture_output=True, text=True)
            return json.loads(r.stdout) if r.stdout else []
        except: return []
    
    def _tcpdump(self, i, c):
        try:
            subprocess.run(f"sudo timeout 10 tcpdump -i {i} -c {c} -w /tmp/hexa.pcap 2>/dev/null", shell=True)
            return [{'file': '/tmp/hexa.pcap', 'count': c}]
        except: return []
    
    def _pyshark(self, i, c):
        try:
            import pyshark
            cap = pyshark.LiveCapture(interface=i, only_summaries=True)
            cap.sniff(timeout=10, packet_count=c)
            return [{'src': p.source, 'dst': p.destination, 'proto': p.protocol} for p in cap]
        except: return []
    
    def _zeek(self, i, c):
        try:
            subprocess.run(f"sudo timeout 10 zeek -i {i} -C 2>/dev/null", shell=True)
            return [{'engine': 'zeek', 'status': 'captured'}]
        except: return []
    
    def _snort(self, i, c):
        try:
            r = subprocess.run(f"sudo timeout 10 snort -i {i} -A console -q -k none 2>/dev/null", shell=True, capture_output=True, text=True)
            return [{'alert': l} for l in r.stdout.split('\n') if '[**]' in l]
        except: return []

hexa = HexaAnalyzer()
