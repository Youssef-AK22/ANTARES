"""
Triple Packet Analyzer with Voting
Uses tshark, tcpdump, and scapy simultaneously
Votes on the best analysis for each packet
"""
import subprocess, json, time, threading, queue, os, re
from datetime import datetime
from collections import defaultdict

class TripleAnalyzer:
    def __init__(self):
        self.results = {'tshark': [], 'tcpdump': [], 'scapy': []}
        self.votes = []
        self.consensus = []
    
    def capture_tshark(self, interface='wlan0', count=30):
        """Analyzer 1: tshark - Best for protocol decoding"""
        try:
            cmd = f"sudo timeout 15 tshark -i {interface} -c {count} -T json 2>/dev/null"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=20)
            if result.stdout:
                data = json.loads(result.stdout)
                packets = []
                for pkt in data:
                    layers = pkt.get('_source', {}).get('layers', {})
                    parsed = {
                        'analyzer': 'tshark',
                        'time': datetime.now().strftime("%H:%M:%S.%f")[:-3],
                        'length': layers.get('frame', {}).get('frame.len', ['0'])[0],
                        'protocol': self._get_proto_tshark(layers),
                        'src_ip': self._get_src_ip(layers),
                        'dst_ip': self._get_dst_ip(layers),
                        'src_port': self._get_src_port(layers),
                        'dst_port': self._get_dst_port(layers),
                        'info': self._get_info_tshark(layers),
                        'confidence': 0.95  # tshark is very reliable
                    }
                    packets.append(parsed)
                return packets
        except: pass
        return []
    
    def capture_tcpdump(self, interface='wlan0', count=30):
        """Analyzer 2: tcpdump - Best for raw speed"""
        try:
            tmpfile = '/tmp/tcpdump_output.txt'
            cmd = f"sudo timeout 15 tcpdump -i {interface} -c {count} -nn -t 2>/dev/null > {tmpfile}"
            subprocess.run(cmd, shell=True, timeout=20)
            
            packets = []
            if os.path.exists(tmpfile):
                with open(tmpfile) as f:
                    lines = f.readlines()
                
                for line in lines:
                    parsed = self._parse_tcpdump_line(line)
                    if parsed:
                        parsed['analyzer'] = 'tcpdump'
                        parsed['confidence'] = 0.90  # tcpdump is very reliable
                        packets.append(parsed)
                os.remove(tmpfile)
            return packets
        except: pass
        return []
    
    def capture_scapy(self, interface='wlan0', count=30):
        """Analyzer 3: scapy - Best for Python integration"""
        try:
            from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP
            packets_raw = sniff(iface=interface, count=count, timeout=15)
            packets = []
            for pkt in packets_raw:
                parsed = {
                    'analyzer': 'scapy',
                    'time': datetime.now().strftime("%H:%M:%S.%f")[:-3],
                    'length': str(len(pkt)),
                    'protocol': self._get_proto_scapy(pkt),
                    'src_ip': pkt[IP].src if pkt.haslayer(IP) else '',
                    'dst_ip': pkt[IP].dst if pkt.haslayer(IP) else '',
                    'src_port': str(pkt[TCP].sport) if pkt.haslayer(TCP) else (str(pkt[UDP].sport) if pkt.haslayer(UDP) else ''),
                    'dst_port': str(pkt[TCP].dport) if pkt.haslayer(TCP) else (str(pkt[UDP].dport) if pkt.haslayer(UDP) else ''),
                    'info': self._get_info_scapy(pkt),
                    'confidence': 0.85  # scapy is reliable but can miss some
                }
                packets.append(parsed)
            return packets
        except: pass
        return []
    
    def capture_all(self, interface='wlan0', count=30):
        """Run all 3 analyzers in parallel"""
        print(f"🔍 Triple Analysis: {count} packets on {interface}...")
        
        threads = []
        results = {'tshark': [], 'tcpdump': [], 'scapy': []}
        
        def run_tshark():
            results['tshark'] = self.capture_tshark(interface, count)
        
        def run_tcpdump():
            results['tcpdump'] = self.capture_tcpdump(interface, count)
        
        def run_scapy():
            results['scapy'] = self.capture_scapy(interface, count)
        
        t1 = threading.Thread(target=run_tshark); t1.start(); threads.append(t1)
        t2 = threading.Thread(target=run_tcpdump); t2.start(); threads.append(t2)
        t3 = threading.Thread(target=run_scapy); t3.start(); threads.append(t3)
        
        for t in threads:
            t.join(timeout=20)
        
        self.results = results
        
        # VOTING: Compare and find consensus
        self._vote()
        
        return self.get_consensus()
    
    def _vote(self):
        """Voting system - combine all 3 analyzers and vote on best result"""
        all_packets = []
        
        # Collect all packets from all analyzers
        for analyzer_name, packets in self.results.items():
            for p in packets:
                all_packets.append(p)
        
        # Group by timestamp proximity (within 0.5s = same packet)
        groups = defaultdict(list)
        for p in all_packets:
            # Use (src_ip, dst_ip, length) as key
            key = f"{p.get('src_ip','')}:{p.get('dst_ip','')}:{p.get('length','0')}"
            groups[key].append(p)
        
        # Vote on each group
        self.votes = []
        for key, group in groups.items():
            vote = self._vote_on_packet(group)
            self.votes.append(vote)
        
        # Sort by time
        self.votes.sort(key=lambda x: x.get('time', ''))
    
    def _vote_on_packet(self, group):
        """Vote on the best analysis for a packet"""
        if len(group) == 1:
            result = group[0]
            result['agreement'] = 1
            result['analyzers'] = [result['analyzer']]
            return result
        
        # Count agreements
        protocols = defaultdict(int)
        infos = defaultdict(int)
        lengths = defaultdict(int)
        analyzers = [p['analyzer'] for p in group]
        
        for p in group:
            protocols[p.get('protocol', '?')] += 1
            infos[p.get('info', '?')] += 1
            lengths[p.get('length', '0')] += 1
        
        # Best protocol = most voted
        best_proto = max(protocols, key=protocols.get)
        best_info = max(infos, key=infos.get)
        best_len = max(lengths, key=lengths.get)
        
        # Find packet with best agreement
        best_packet = max(group, key=lambda p: (
            (1 if p.get('protocol') == best_proto else 0) +
            (1 if p.get('info') == best_info else 0)
        ))
        
        best_packet['agreement'] = len(group)
        best_packet['analyzers'] = analyzers
        best_packet['vote_confidence'] = len(group) / 3  # 3 analyzers max
        best_packet['protocol'] = best_proto
        best_packet['info'] = best_info
        
        return best_packet
    
    def get_consensus(self):
        """Get the consensus results"""
        return {
            'total_analyzed': len(self.votes),
            'tshark_count': len(self.results.get('tshark', [])),
            'tcpdump_count': len(self.results.get('tcpdump', [])),
            'scapy_count': len(self.results.get('scapy', [])),
            'agreement_rate': self._agreement_rate(),
            'packets': self.votes[:50]  # Top 50
        }
    
    def _agreement_rate(self):
        """Calculate how often analyzers agreed"""
        if not self.votes: return 0
        agreements = sum(1 for v in self.votes if v.get('agreement', 1) >= 2)
        return agreements / len(self.votes)
    
    # ===== PARSING HELPERS =====
    def _get_proto_tshark(self, layers):
        if 'tcp' in layers: return 'TCP'
        if 'udp' in layers: return 'UDP'
        if 'icmp' in layers: return 'ICMP'
        if 'arp' in layers: return 'ARP'
        if 'dns' in layers: return 'DNS'
        if 'http' in layers: return 'HTTP'
        return 'Other'
    
    def _get_proto_scapy(self, pkt):
        from scapy.all import TCP, UDP, ICMP, ARP
        if pkt.haslayer(TCP): return 'TCP'
        if pkt.haslayer(UDP): return 'UDP'
        if pkt.haslayer(ICMP): return 'ICMP'
        if pkt.haslayer(ARP): return 'ARP'
        return 'Other'
    
    def _get_src_ip(self, layers):
        if 'ip' in layers: return layers['ip'].get('ip.src', [''])[0]
        if 'arp' in layers: return layers['arp'].get('arp.src.proto_ipv4', [''])[0]
        return ''
    
    def _get_dst_ip(self, layers):
        if 'ip' in layers: return layers['ip'].get('ip.dst', [''])[0]
        if 'arp' in layers: return layers['arp'].get('arp.dst.proto_ipv4', [''])[0]
        return ''
    
    def _get_src_port(self, layers):
        if 'tcp' in layers: return layers['tcp'].get('tcp.srcport', [''])[0]
        if 'udp' in layers: return layers['udp'].get('udp.srcport', [''])[0]
        return ''
    
    def _get_dst_port(self, layers):
        if 'tcp' in layers: return layers['tcp'].get('tcp.dstport', [''])[0]
        if 'udp' in layers: return layers['udp'].get('udp.dstport', [''])[0]
        return ''
    
    def _get_info_tshark(self, layers):
        if 'dns' in layers:
            return f"DNS: {layers['dns'].get('dns.qry.name', ['Query'])[0]}"
        if 'http' in layers:
            return f"HTTP: {layers['http'].get('http.request.method',['GET'])[0]} {layers['http'].get('http.request.uri',['/'])[0]}"
        if 'tcp' in layers:
            flags = []
            for f in ['tcp.flags.syn','tcp.flags.ack','tcp.flags.fin','tcp.flags.rst']:
                if layers['tcp'].get(f,['0'])[0]=='1': flags.append(f.split('.')[-1].upper())
            return f"TCP {' '.join(flags)}" if flags else "TCP"
        if 'icmp' in layers: return f"ICMP Type {layers['icmp'].get('icmp.type',[''])[0]}"
        return ''
    
    def _get_info_scapy(self, pkt):
        from scapy.all import TCP, UDP, ICMP, ARP
        if pkt.haslayer(TCP):
            flags = pkt[TCP].sprintf('%flags%')
            return f"TCP {flags}"
        if pkt.haslayer(UDP): return f"UDP Len={len(pkt)}"
        if pkt.haslayer(ICMP): return f"ICMP Type={pkt[ICMP].type}"
        if pkt.haslayer(ARP): return f"ARP Op={pkt[ARP].op}"
        return ''
    
    def _parse_tcpdump_line(self, line):
        """Parse tcpdump output line"""
        try:
            # Format: timestamp IP src.port > dst.port: flags
            match = re.match(r'(\d+:\d+:\d+\.\d+)\s+IP\s+(\S+)\.(\S+)\s+>\s+(\S+)\.(\S+):\s+(.+)', line)
            if match:
                time_str, src_ip, src_port, dst_ip, dst_port, info = match.groups()
                proto = 'TCP' if 'S' in info or 'F' in info or 'P' in info or 'R' in info or 'A' in info else 'UDP'
                return {
                    'time': time_str,
                    'protocol': proto,
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'src_port': src_port,
                    'dst_port': dst_port,
                    'info': info.strip()[:50],
                    'length': '0'
                }
        except: pass
        return None

# Singleton
analyzer = TripleAnalyzer()
