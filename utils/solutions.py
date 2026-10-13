"""Security solutions and recommendations for each attack type"""

SOLUTIONS = {
    "Port Scan": {
        "description": "An attacker is scanning your network to find open services.",
        "severity": "Medium",
        "solution": "1. Block the source IP immediately\n2. Close unnecessary ports\n3. Enable rate limiting on firewall\n4. Use port knocking for SSH",
        "prevention": "Use nftables to limit connection rates:\n  sudo nft add rule ip filter input tcp flags syn limit rate 10/second accept"
    },
    "SSH Brute Force": {
        "description": "Someone is trying to guess your SSH password by trying many combinations.",
        "severity": "High",
        "solution": "1. Block the attacking IP: sudo nft add rule ip filter input ip saddr <IP> drop\n2. Change SSH port from 22\n3. Disable password authentication\n4. Use SSH keys only\n5. Enable fail2ban",
        "prevention": "Edit /etc/ssh/sshd_config:\n  PasswordAuthentication no\n  PubkeyAuthentication yes\n  Port 2222"
    },
    "SYN Flood (DoS)": {
        "description": "Your system is being flooded with connection requests, trying to overwhelm it.",
        "severity": "Critical",
        "solution": "1. Enable SYN cookies: echo 1 > /proc/sys/net/ipv4/tcp_syncookies\n2. Rate limit: sudo nft add rule ip filter input tcp flags syn limit rate 50/second\n3. Block source IP\n4. Use cloud DDoS protection",
        "prevention": "Add to /etc/sysctl.conf:\n  net.ipv4.tcp_syncookies=1\n  net.ipv4.tcp_max_syn_backlog=2048"
    },
    "Ping Sweep": {
        "description": "An attacker is mapping your network by pinging multiple IP addresses.",
        "severity": "Low",
        "solution": "1. Block ICMP if not needed: sudo nft add rule ip filter input icmp type echo-request drop\n2. Monitor for follow-up attacks\n3. Ensure firewall is properly configured",
        "prevention": "Disable ICMP responses:\n  echo 1 > /proc/sys/net/ipv4/icmp_echo_ignore_all"
    },
    "SMB Attack": {
        "description": "Attack targeting Windows file sharing (Port 445). Could be ransomware like WannaCry.",
        "severity": "Critical",
        "solution": "1. CLOSE PORT 445 IMMEDIATELY\n2. Disable SMB if not needed: sudo systemctl stop smbd\n3. Block all traffic on port 445\n4. Update system: sudo apt update && sudo apt upgrade\n5. Scan for malware",
        "prevention": "Disable SMB permanently if not needed:\n  sudo systemctl disable smbd\n  sudo nft add rule ip filter input tcp dport 445 drop"
    },
    "RDP Attack": {
        "description": "Someone is trying to access your system via Remote Desktop (Port 3389).",
        "severity": "High",
        "solution": "1. Close port 3389 immediately\n2. Block the source IP\n3. If RDP needed, use VPN first\n4. Enable Network Level Authentication",
        "prevention": "Use VPN for remote access instead of exposing RDP directly."
    },
    "SQL Injection": {
        "description": "Attack attempting to inject malicious SQL commands through database port 3306.",
        "severity": "Critical",
        "solution": "1. Close port 3306 to external access\n2. Use prepared statements in code\n3. Validate all user inputs\n4. Use least privilege database accounts\n5. Enable database firewall",
        "prevention": "Never expose MySQL directly to internet. Use SSH tunnel or VPN."
    },
    "DNS Tunneling": {
        "description": "Data being smuggled through DNS queries - possibly data theft.",
        "severity": "High",
        "solution": "1. Block suspicious DNS traffic\n2. Monitor DNS query sizes (>512 bytes is suspicious)\n3. Use DNSSEC\n4. Check for compromised devices",
        "prevention": "Use a trusted DNS server and monitor query patterns."
    },
    "Data Exfiltration": {
        "description": "Large amounts of data being sent out - possible data theft in progress.",
        "severity": "Critical",
        "solution": "1. Block the destination IP immediately\n2. Identify the source device\n3. Disconnect compromised device\n4. Check for malware\n5. Review access logs",
        "prevention": "Implement Data Loss Prevention (DLP) and monitor outbound traffic patterns."
    },
    "Telnet Attack": {
        "description": "Attack on Telnet (Port 23) - an insecure protocol that transmits passwords in plain text.",
        "severity": "High",
        "solution": "1. Disable Telnet immediately: sudo systemctl stop telnet\n2. Use SSH instead (encrypted)\n3. Close port 23 permanently\n4. Block the attacking IP",
        "prevention": "Never use Telnet. Always use SSH for remote access."
    },
    "Malicious Activity": {
        "description": "Suspicious activity detected that matches known attack patterns.",
        "severity": "Medium",
        "solution": "1. Block the source IP\n2. Review recent logs\n3. Monitor for repeated attempts\n4. Update security rules",
        "prevention": "Keep system updated and monitor regularly."
    },
    "Suspicious Traffic": {
        "description": "Unusual traffic pattern that doesn't match normal behavior.",
        "severity": "Low",
        "solution": "1. Monitor the source\n2. Review traffic pattern\n3. Consider blocking if repeated\n4. Check for false positives",
        "prevention": "Regularly review and update baseline traffic patterns."
    }
}

def get_solution(attack_type):
    """Get solution for an attack type"""
    for key in SOLUTIONS:
        if key in attack_type:
            return SOLUTIONS[key]
    return {
        "description": "Unknown attack pattern detected.",
        "severity": "Medium",
        "solution": "1. Block the source IP\n2. Monitor for repeated attempts\n3. Update AI models",
        "prevention": "Keep system updated and monitor network traffic."
    }
