#!/usr/bin/env python3
import warnings
# Ignore ALL warnings to keep the security logs clean
warnings.filterwarnings("ignore")
import sys
import os
import signal
import warnings
warnings.filterwarnings("ignore")
warnings.filterwarnings("ignore", category=ResourceWarning)
warnings.filterwarnings("ignore", category=UserWarning, module="sklearn")


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.logger import get_logger
from utils.os_detect import os_info
from utils.port_manager import init as pm_init
from core.sniffer import start
from web.routes import app

log = get_logger("main")


def shutdown(sig, frame):
    log.info("Shutting down ANTARES...")
    sys.exit(0)


def main():
    log.info("=" * 50)
    log.info("🛡️  ANTARES v2.0")
    log.info("=" * 50)
    for line in os_info.summary().splitlines():
        log.info(line)
    log.info("=" * 50)

    pm_init()
    start()

    log.info("Dashboard: http://0.0.0.0:5000")
    log.info("=" * 50)

    signal.signal(signal.SIGINT, shutdown)

    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)


if __name__ == "__main__":
    main()
