"""ANTARES Predictor — AI + Rules Hybrid"""
import os
import joblib
import numpy as np
import hashlib
import warnings

from utils.logger import get_logger
from core.stacking import stacker

log = get_logger("predictor")

# Suppress version mismatch warnings from scikit-learn / xgboost
warnings.filterwarnings("ignore", category=UserWarning, module="sklearn")
warnings.filterwarnings("ignore", message=".*InconsistentVersionWarning.*")
warnings.filterwarnings("ignore", message=".*XGBoost.*")
warnings.filterwarnings("ignore", message=".*serialized model.*")

# Ports considered normal traffic (skip AI check)
NORMAL_PORTS = {5353, 1900, 5355, 123, 67, 68, 53, 57621, 9999}

# Ports considered dangerous (increase risk)
DANGER_PORTS = {22, 23, 445, 3389, 3306, 1433, 21, 8080}


class ThreatPredictor:
    def __init__(self):
        self.models = {}
        self.scaler = None
        self.ok = False

    def load(self):
        """Load all available AI models"""
        model_dir = "models"
        model_files = {
            "rf": ["rf.joblib", "random_forest.joblib"],
            "xgb": ["xgb.joblib", "xgboost.joblib"],
            "lgb": ["lgb.joblib"],
            "cat": ["cat.joblib"],
            "gb": ["gb.joblib", "gradient_boosting.joblib"],
            "et": ["et.joblib"],
            "mlp": ["mlp.joblib"],
            "svm": ["svm.joblib"],
            "sgd": ["sgd.joblib"],
            "lr": ["lr.joblib"],
            "knn": ["knn.joblib"],
            "dt": ["dt.joblib"],
        }

        loaded = 0
        for name, filenames in model_files.items():
            for fn in filenames:
                path = os.path.join(model_dir, fn)
                if os.path.exists(path):
                    try:
                        self.models[name] = joblib.load(path)
                        loaded += 1
                        break
                    except Exception as e:
                        log.warning(f"Failed to load {fn}: {str(e)[:60]}")

        # Load scaler
        scaler_path = os.path.join(model_dir, "scaler.joblib")
        if os.path.exists(scaler_path):
            try:
                self.scaler = joblib.load(scaler_path)
            except Exception as e:
                log.warning(f"Failed to load scaler: {str(e)[:60]}")

        self.ok = loaded >= 3
        if self.ok:
            log.info(f"🧠 {loaded} AI models loaded + Rule Engine")
        else:
            log.info("⚠️ Using Rule Engine only")

        # Load stacking meta-model if available
        stacker.load()

        return True

    def extract(self, pkt):
        """Extract features from a Scapy packet."""
        from scapy.all import IP, TCP, UDP

        if not pkt.haslayer(IP):
            return {}

        proto = pkt[IP].proto
        length = len(pkt)

        if pkt.haslayer(TCP):
            sp = pkt[TCP].sport
            dp = pkt[TCP].dport
            fl = int(pkt[TCP].flags)
        elif pkt.haslayer(UDP):
            sp = pkt[UDP].sport
            dp = pkt[UDP].dport
            fl = 0
        else:
            sp = dp = fl = 0

        return {
            "length": length,
            "protocol": proto,
            "src_port": sp,
            "dst_port": dp,
            "tcp_flags": fl,
            "src_ip_hash": int(hashlib.md5(pkt[IP].src.encode()).hexdigest(), 16) % 1000000,
            "dst_ip_hash": int(hashlib.md5(pkt[IP].dst.encode()).hexdigest(), 16) % 1000000,
        }

    def predict(self, f):
        """Predict threat level for a feature dict."""
        dp = f.get("dst_port", 0)
        fl = f.get("tcp_flags", 0)
        length = f.get("length", 0)
        proto = f.get("protocol", 0)

        # Skip normal services
        if dp in NORMAL_PORTS:
            return "Normal", 0.95, "Normal Traffic", "", "None"

        # ============= AI PREDICTION =============
        ai_score = 0.5
        ai_used = False

        if self.models and self.scaler:
            try:
                features = np.array([[
                    length, proto,
                    f.get("src_port", 0), dp, fl,
                    f.get("src_ip_hash", 0), f.get("dst_ip_hash", 0),
                    length, fl, dp, proto, 10, 5, 1,
                ]])

                # Pad to match scaler input
                if hasattr(self.scaler, "n_features_in_"):
                    n = self.scaler.n_features_in_
                    if features.shape[1] < n:
                        features = np.pad(
                            features,
                            ((0, 0), (0, n - features.shape[1])),
                            constant_values=0,
                        )
                    features = features[:, :n]

                features = self.scaler.transform(features)

                # Collect votes from all base models
                votes = []
                for name, model in self.models.items():
                    try:
                        if hasattr(model, "predict_proba"):
                            proba = model.predict_proba(features)[0]
                            if len(proba) >= 2:
                                votes.append(float(proba[1]))
                    except Exception:
                        pass

                if votes:
                    # Use stacking meta-model if available, else simple average
                    if stacker.is_ready():
                        ai_score = stacker.predict(votes)
                    else:
                        ai_score = sum(votes) / len(votes)
                    ai_used = True

            except Exception as e:
                log.warning(f"AI prediction failed: {str(e)[:80]}")

        # ============= RULE ENGINE BOOST =============
        rule_boost = 0.0

        # Dangerous port
        if dp in DANGER_PORTS:
            rule_boost += 0.15

        # SYN flag with no ACK (potential scan)
        if fl & 0x02 and not (fl & 0x10):
            rule_boost += 0.10

        # Very small packet to dangerous port
        if length < 100 and dp in DANGER_PORTS:
            rule_boost += 0.10

        # FIN scan
        if fl & 0x01 and not (fl & 0x02):
            rule_boost += 0.12

        # XMAS scan (FIN+PSH+URG)
        if (fl & 0x01) and (fl & 0x08) and (fl & 0x20):
            rule_boost += 0.20

        # Combine
        final_score = min(1.0, ai_score + rule_boost)

        # ============= CLASSIFY =============
        if final_score >= 0.75:
            severity = "High"
            risk = "High"
        elif final_score >= 0.45:
            severity = "Medium"
            risk = "Medium"
        else:
            severity = "None"
            risk = "Normal"

        # ============= ATTACK TYPE =============
        attack = "Unknown"
        if fl & 0x02 and not (fl & 0x10):
            attack = "Port Scan"
        elif dp == 22 and fl & 0x10:
            attack = "SSH Brute Force"
        elif dp == 21:
            attack = "FTP Attack"
        elif dp == 445:
            attack = "SMB Attack"
        elif dp == 3389:
            attack = "RDP Attack"
        elif dp == 80 or dp == 443 or dp == 8080:
            if final_score >= 0.6:
                attack = "Web Attack"
        elif fl == 0 and proto == 1:
            attack = "Ping Sweep"
        elif final_score >= 0.75:
            attack = "DDoS"
        elif final_score >= 0.45:
            attack = "Suspicious Traffic"

        # ============= SOLUTION =============
        solution = ""
        if severity == "High":
            solution = f"Block source IP. {attack} detected. Close unused ports."
        elif severity == "Medium":
            solution = f"Monitor source IP. {attack} possible."
        else:
            solution = ""

        # ============= RETURN =============
        if severity in ("High", "Medium"):
            return risk, final_score, attack, solution, severity
        else:
            return "Normal", max(0.9, 1 - final_score), "Normal Traffic", "", "None"


predictor = ThreatPredictor()
