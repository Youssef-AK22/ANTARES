"""
OS Detection — Detects the current operating system and returns
platform-specific tools and paths.
"""
import platform
import shutil
import sys


class OSInfo:
    """Detects OS and provides platform-specific helpers."""

    def __init__(self):
        self.system = platform.system().lower()   # 'linux', 'windows', 'darwin'
        self.release = platform.release()
        self.arch = platform.machine()
        self.is_linux = self.system == "linux"
        self.is_windows = self.system == "windows"
        self.is_mac = self.system == "darwin"

        # Detect if running on Raspberry Pi
        self.is_raspberry_pi = self._detect_pi()

    def _detect_pi(self):
        """Check if running on a Raspberry Pi."""
        if not self.is_linux:
            return False
        try:
            with open("/proc/cpuinfo", "r") as f:
                content = f.read().lower()
                return "raspberry" in content or "bcm" in content
        except Exception:
            return False

    @property
    def firewall_tool(self):
        """Return the firewall tool available on this OS."""
        if self.is_linux:
            return "nftables" if shutil.which("nft") else "iptables"
        if self.is_windows:
            return "windows_filter"   # Windows Filtering Platform
        return "unknown"

    @property
    def capture_backend(self):
        """Return the packet capture backend."""
        if self.is_linux:
            return "libpcap"          # Native
        if self.is_windows:
            return "npcap"            # Requires Npcap installed
        if self.is_mac:
            return "libpcap"
        return "unknown"

    @property
    def has_root(self):
        """Check if running with admin/root privileges."""
        if self.is_linux:
            import os
            return os.geteuid() == 0
        if self.is_windows:
            import ctypes
            try:
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                return False
        return False

    def summary(self):
        """Return a human-readable summary."""
        lines = [
            f"OS:           {self.system} {self.release}",
            f"Architecture: {self.arch}",
            f"Platform:     {'Raspberry Pi' if self.is_raspberry_pi else self.system.title()}",
            f"Firewall:     {self.firewall_tool}",
            f"Capture:      {self.capture_backend}",
            f"Root/Admin:   {'Yes' if self.has_root else 'No'}",
        ]
        return "\n".join(lines)


# Singleton
os_info = OSInfo()


if __name__ == "__main__":
    print("=" * 50)
    print("  AINT-RS OS DETECTION")
    print("=" * 50)
    print(os_info.summary())
    print("=" * 50)
