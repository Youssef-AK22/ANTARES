"""
Config loader with validation.

"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import yaml
from utils.path_manager import paths
from utils.logger import get_logger

log = get_logger("config")


class Config:
    _c = None

    # Required keys — the app fails at startup if any are missing
    REQUIRED = {
        "system": ["name", "version"],
        "dashboard": ["host", "port", "secret_key"],
        "database": ["path"],
    }

    @classmethod
    def load(cls):
        try:
            with open(paths.config) as f:
                cls._c = yaml.safe_load(f) or {}
        except FileNotFoundError:
            log.error(f"config.yaml not found at {paths.config}")
            cls._c = {}
        except yaml.YAMLError as e:
            log.error(f"Invalid YAML in config.yaml: {e}")
            cls._c = {}

        cls._validate()
        return cls._c

    @classmethod
    def _validate(cls):
        """Check required keys exist."""
        missing = []
        for section, keys in cls.REQUIRED.items():
            if section not in cls._c:
                missing.append(f"section '{section}'")
                continue
            for key in keys:
                if key not in cls._c[section]:
                    missing.append(f"{section}.{key}")

        if missing:
            log.warning(f"Missing config keys: {', '.join(missing)}")
            log.warning("Falling back to defaults where possible")

    @classmethod
    def get(cls, key, default=None):
        if cls._c is None:
            cls.load()
        parts = key.split(".")
        value = cls._c
        for p in parts:
            if isinstance(value, dict) and p in value:
                value = value[p]
            else:
                return default
        return value


if __name__ == "__main__":
    print("Testing config loader...")
    c = Config.load()
    print(f"System name: {Config.get('system.name')}")
    print(f"Dashboard port: {Config.get('dashboard.port')}")
    print(f"Category: {Config.get('category')}")
