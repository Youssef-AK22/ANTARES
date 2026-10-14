"""
Auto-Block — Automatically blocks high-risk IPs at the firewall level.
Only blocks FORWARD chain (safe — doesn't kill SSH).
"""
import subprocess
import time
import threading
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.path_manager import paths
from utils.logger import get_logger
from core.database import DB

log = get_logger("autoblock")


# IPs and networks NEVER to block
DEFAULT_WHITELIST = {
    "127.0.0.1",
    "::1",
    "10.0.0.0/8",        # Private range
    "172.16.0.0/12",     # Private range
    "192.168.0.0/16",    # Private range
    "10.174.97.0/24",    # Your current network
    "192.168.1.0/24",    # Your home network
}

# Track recent blocks to avoid duplicates
_recent_blocks = {}
_active_blocks = set()
BLOCK_COOLDOWN = 300  # 5 minutes


class AutoBlocker:
    def __init__(self, enabled=True, threshold=0.75, dry_run=False):
        self.enabled = enabled
        self.threshold = threshold
        self.dry_run = dry_run
        self.whitelist = set(DEFAULT_WHITELIST)
        self.db = DB()
        self.stats = {
            "blocked": 0,
            "skipped_whitelist": 0,
            "skipped_low_score": 0,
            "skipped_cooldown": 0,
            "skipped_already_blocked": 0,
            "errors": 0,
        }

    def add_to_whitelist(self, ip):
        self.whitelist.add(ip)
        log.info(f"Whitelisted: {ip}")

    def remove_from_whitelist(self, ip):
        self.whitelist.discard(ip)
        log.info(f"Removed from whitelist: {ip}")

    def _is_whitelisted(self, ip):
        """Check exact match or subnet match."""
        if ip in self.whitelist:
            return True

        # Subnet check
        try:
            import ipaddress
            addr = ipaddress.ip_address(ip)
            for entry in self.whitelist:
                if "/" in entry:
                    try:
                        net = ipaddress.ip_network(entry, strict=False)
                        if addr in net:
                            return True
                    except Exception:
                        pass
        except Exception:
            pass

        return False

    def should_block(self, ip, score, risk_level):
        """Decide if we should block this IP."""
        if not self.enabled:
            return False, "disabled"

        if self._is_whitelisted(ip):
            return False, "whitelisted"

        if ip in _active_blocks:
            return False, "already_blocked"

        if score < self.threshold:
            return False, "low_score"

        now = time.time()
        if ip in _recent_blocks:
            if now - _recent_blocks[ip] < BLOCK_COOLDOWN:
                return False, "cooldown"

        return True, "ok"

    def block(self, ip, reason="auto"):
        """Block an IP in the background (non-blocking)."""
        if self.dry_run:
            log.info(f"[DRY RUN] Would block {ip} — {reason}")
            return True

        _recent_blocks[ip] = time.time()

        # Background thread — sniffer stays fast
        threading.Thread(
            target=self._do_block,
            args=(ip, reason),
            daemon=True
        ).start()

        return True

    def _do_block(self, ip, reason):
        """Actually block — only FORWARD chain to be safe."""
        try:
            # Only FORWARD — this blocks traffic passing through,
            # but NOT your own SSH/dashboard traffic.
            subprocess.run(
                f"sudo iptables -I FORWARD 1 -s {ip} -j DROP",
                shell=True, check=False, capture_output=True, timeout=5
            )
            subprocess.run(
                f"sudo iptables -I FORWARD 1 -d {ip} -j DROP",
                shell=True, check=False, capture_output=True, timeout=5
            )

            try:
                self.db.block_ip(ip, f"Auto-blocked: {reason}")
            except Exception:
                pass

            self.stats["blocked"] += 1
            _active_blocks.add(ip)
            log.warning(f"🔒 AUTO-BLOCKED {ip} — {reason}")

        except Exception as e:
            self.stats["errors"] += 1
            log.error(f"Failed to block {ip}: {e}")

    def unblock(self, ip):
        """Remove auto-block for an IP."""
        try:
            subprocess.run(
                f"sudo iptables -D FORWARD -s {ip} -j DROP 2>/dev/null",
                shell=True, check=False, capture_output=True, timeout=5
            )
            subprocess.run(
                f"sudo iptables -D FORWARD -d {ip} -j DROP 2>/dev/null",
                shell=True, check=False, capture_output=True, timeout=5
            )

            _recent_blocks.pop(ip, None)
            _active_blocks.discard(ip)

            log.info(f"🔓 UNBLOCKED {ip}")
            return True
        except Exception as e:
            log.error(f"Failed to unblock {ip}: {e}")
            return False

    def process(self, packet_data):
        """Called for every packet with prediction."""
        ip = packet_data.get("src_ip")
        if not ip:
            return

        prediction = packet_data.get("prediction", "Normal")
        risk = packet_data.get("risk", "None")
        score = float(packet_data.get("confidence", 0.0))

        if risk != "High":
            self.stats["skipped_low_score"] += 1
            return

        should, reason = self.should_block(ip, score, risk)

        if should:
            self.block(ip, f"{prediction} ({score:.2f})")
        else:
            if reason == "whitelisted":
                self.stats["skipped_whitelist"] += 1
            elif reason == "cooldown":
                self.stats["skipped_cooldown"] += 1
            elif reason == "already_blocked":
                self.stats["skipped_already_blocked"] += 1
            elif reason == "low_score":
                self.stats["skipped_low_score"] += 1

    def get_stats(self):
        return dict(self.stats)


# Singleton
autoblocker = AutoBlocker(enabled=True, threshold=0.75)


if __name__ == "__main__":
    print("=" * 50)
    print("  AUTOBLOCK TEST")
    print("=" * 50)
    print(f"Enabled:   {autoblocker.enabled}")
    print(f"Threshold: {autoblocker.threshold}")
    print(f"Whitelist: {autoblocker.whitelist}")
    print()
    print("Testing should_block:")
    for ip, score, risk in [
        ("8.8.8.8", 0.90, "High"),
        ("127.0.0.1", 0.90, "High"),
        ("192.168.1.5", 0.90, "High"),
        ("10.174.97.50", 0.90, "High"),
        ("1.2.3.4", 0.50, "Medium"),
    ]:
        should, reason = autoblocker.should_block(ip, score, risk)
        print(f"  {ip:20s} score={score} → block={should} ({reason})")
    print()
    print(f"Stats: {autoblocker.get_stats()}")
