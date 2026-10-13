"""Port Manager — Single source of truth"""
import json, os, socket, subprocess
from collections import defaultdict
from utils.path_manager import paths
from utils.logger import get_logger
log = get_logger("port_manager")

STATE_FILE = str(paths.blocked_ports_file)
_stats = defaultdict(lambda: {'connections': 0, 'threats': 0})
BLOCKED = {}  # THE one and only source

def _load():
    global BLOCKED
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE) as f:
                BLOCKED = {int(k): v for k, v in json.load(f).items()}
        except:
            BLOCKED = {}
    log.info(f"Port manager: {len(BLOCKED)} ports blocked")

def _save():
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    with open(STATE_FILE, 'w') as f:
        json.dump(BLOCKED, f)

def init():
    _load()
    subprocess.run("sudo nft add table inet antares 2>/dev/null", shell=True)
    subprocess.run("sudo nft add chain inet antares port-block 2>/dev/null", shell=True)
    subprocess.run("sudo nft flush chain inet antares port-block", shell=True)
    for port in BLOCKED:
        subprocess.run(f"sudo nft add rule inet antares port-block tcp dport {port} drop 2>/dev/null", shell=True)
        subprocess.run(f"sudo nft add rule inet antares port-block udp dport {port} drop 2>/dev/null", shell=True)

def record(port, pred): pass

def close_port(port, reason=""):
    port = int(port)
    subprocess.run(f"sudo nft add rule inet antares port-block tcp dport {port} drop 2>/dev/null", shell=True)
    subprocess.run(f"sudo nft add rule inet antares port-block udp dport {port} drop 2>/dev/null", shell=True)
    BLOCKED[port] = True
    _save()
    return True

def open_port(port):
    port = int(port)
    if port in BLOCKED:
        del BLOCKED[port]
        _save()
    subprocess.run("sudo nft flush chain inet antares port-block", shell=True)
    for p in BLOCKED:
        subprocess.run(f"sudo nft add rule inet antares port-block tcp dport {p} drop 2>/dev/null", shell=True)
        subprocess.run(f"sudo nft add rule inet antares port-block udp dport {p} drop 2>/dev/null", shell=True)
    return True

def get_status(ports):
    result = {}
    for port in ports:
        port = int(port)
        if port in BLOCKED:
            result[str(port)] = {'status': 'blocked', 'threats': 0, 'connections': 0}
        else:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.3)
                listening = sock.connect_ex(('127.0.0.1', port)) == 0
                sock.close()
                result[str(port)] = {'status': 'open' if listening else 'closed', 'threats': 0, 'connections': 0}
            except:
                result[str(port)] = {'status': 'closed', 'threats': 0, 'connections': 0}
    return result

def is_closed(port): return int(port) in BLOCKED
def get_blocked_ports(): return list(BLOCKED.keys())
