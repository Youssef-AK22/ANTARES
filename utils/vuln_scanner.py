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
