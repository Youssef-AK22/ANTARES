"""
Category Manager — Manages Home / Business / Factory modes.
Each mode enables different features, thresholds, and UI elements.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.path_manager import paths
import yaml


CATEGORY_PROFILES = {
    "home": {
        "name": "Home",
        "icon": "🏠",
        "description": "Simple protection for homes and families",
        "features": {
            "parental_controls": True,
            "guest_wifi": False,
            "advanced_firewall": False,
            "industrial_protocols": False,
            "daily_reports": False,
            "bandwidth_monitor": True,
            "qos": False,
            "load_balancing": False,
        },
        "risk_threshold": {
            "high": 0.75,
            "medium": 0.45,
        },
        "max_devices": 10,
        "show_advanced": False,
    },
    "business": {
        "name": "Small Business",
        "icon": "🏢",
        "description": "Protection for offices and small businesses",
        "features": {
            "parental_controls": False,
            "guest_wifi": True,
            "advanced_firewall": True,
            "industrial_protocols": False,
            "daily_reports": True,
            "bandwidth_monitor": True,
            "qos": True,
            "load_balancing": False,
        },
        "risk_threshold": {
            "high": 0.70,
            "medium": 0.40,
        },
        "max_devices": 50,
        "show_advanced": True,
    },
    "factory": {
        "name": "Factory / Industrial",
        "icon": "🏭",
        "description": "OT/ICS protection for factories and industrial networks",
        "features": {
            "parental_controls": False,
            "guest_wifi": False,
            "advanced_firewall": True,
            "industrial_protocols": True,
            "daily_reports": True,
            "bandwidth_monitor": True,
            "qos": True,
            "load_balancing": True,
        },
        "risk_threshold": {
            "high": 0.80,
            "medium": 0.50,
        },
        "max_devices": 500,
        "show_advanced": True,
    },
}


class CategoryManager:
    def __init__(self):
        self.category = self._load_category()
        self.profile = CATEGORY_PROFILES.get(self.category, CATEGORY_PROFILES["home"])

    def _load_category(self):
        """Read category from config.yaml."""
        try:
            with open(paths.config, "r") as f:
                config = yaml.safe_load(f)
                return config.get("category", "home")
        except Exception:
            return "home"

    def _save_category(self, category):
        """Save category to config.yaml."""
        try:
            with open(paths.config, "r") as f:
                config = yaml.safe_load(f) or {}
        except Exception:
            config = {}
        config["category"] = category
        with open(paths.config, "w") as f:
            yaml.dump(config, f, default_flow_style=False)
        # Reload
        self.category = category
        self.profile = CATEGORY_PROFILES[category]

    def set_category(self, category):
        if category not in CATEGORY_PROFILES:
            return False
        self._save_category(category)
        return True

    def get_profile(self):
        return self.profile

    def is_feature_enabled(self, feature):
        return self.profile["features"].get(feature, False)

    def get_threshold(self, level):
        return self.profile["risk_threshold"].get(level, 0.5)

    def get_all_categories(self):
        return {
            key: {
                "name": v["name"],
                "icon": v["icon"],
                "description": v["description"],
            }
            for key, v in CATEGORY_PROFILES.items()
        }


# Singleton
category_manager = CategoryManager()


if __name__ == "__main__":
    print("=" * 50)
    print("  AINT-RS CATEGORY MANAGER")
    print("=" * 50)
    print(f"Current mode: {category_manager.profile['icon']}  {category_manager.profile['name']}")
    print(f"Description: {category_manager.profile['description']}")
    print(f"Max devices: {category_manager.profile['max_devices']}")
    print(f"Advanced UI: {category_manager.profile['show_advanced']}")
    print("=" * 50)
    print("Features enabled:")
    for feat, enabled in category_manager.profile["features"].items():
        mark = "✅" if enabled else "❌"
        print(f"  {mark} {feat}")
    print("=" * 50)
    print("All categories:")
    for key, info in category_manager.get_all_categories().items():
        print(f"  {info['icon']}  {key}: {info['name']}")
    print("=" * 50)
