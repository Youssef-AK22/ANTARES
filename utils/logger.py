"""
Centralized logging for AINT-RS.
All modules use this instead of print().
"""
import logging
import sys
from pathlib import Path
from logging.handlers import RotatingFileHandler

from utils.path_manager import paths


# Log format
LOG_FORMAT = "%(asctime)s | %(levelname)-7s | %(name)-15s | %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

# Colors for console
COLORS = {
    "DEBUG":    "\033[36m",   # Cyan
    "INFO":     "\033[32m",   # Green
    "WARNING":  "\033[33m",   # Yellow
    "ERROR":    "\033[31m",   # Red
    "CRITICAL": "\033[41m",   # Red background
    "RESET":    "\033[0m",
}


class ColoredFormatter(logging.Formatter):
    def format(self, record):
        color = COLORS.get(record.levelname, COLORS["RESET"])
        reset = COLORS["RESET"]
        record.levelname = f"{color}{record.levelname}{reset}"
        return super().format(record)


def setup_logging(level=logging.INFO):
    """Setup logging for the whole project."""
    root = logging.getLogger()
    root.setLevel(level)

    # Remove existing handlers
    for h in root.handlers[:]:
        root.removeHandler(h)

    # Console handler
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(ColoredFormatter(LOG_FORMAT, DATE_FORMAT))
    root.addHandler(console)

    # File handler (rotating, max 10 MB, keep 5 files)
    log_file = paths.logs / "antares.log"
    file_handler = RotatingFileHandler(
        log_file,
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
    )
    file_handler.setFormatter(logging.Formatter(LOG_FORMAT, DATE_FORMAT))
    root.addHandler(file_handler)

    return root


def get_logger(name):
    """Get a logger for a module."""
    return logging.getLogger(name)


# Initialize on import
setup_logging()
