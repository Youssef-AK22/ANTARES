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
        """Load all available AI models (order taken from meta_stacker)."""
        model_dir = "models"

        meta_path = os.path.join(model_dir, "meta_stacker.joblib")
        model_order = []
        if os.path.exists(meta_path):
            try:
                meta = joblib.load(meta_path)
                model_order = meta.get("order", []) or []
            except Exception as e:
                log.warning(f"Failed to read meta_stacker order: {str(e)[:60]}")

        if not model_order:
            model_order = ["rf","xgb","lgb","cat","et","mlp","svm","lr",
                           "dt","knn","ridge","sgd","ada","bag","hgb","gb",
                           "nb","qda"]

        loaded = 0
        for name in model_order:
            path = os.path.join(model_dir, f"{name}.joblib")
            if not os.path.exists(path):
                log.warning(f"Missing model file: {path} (vote will be 0.5)")
                continue
            try:
                self.models[name] = joblib.load(path)
                loaded += 1
            except Exception as e:
                log.warning(f"Failed to load {name}.joblib: {str(e)[:60]}")

        scaler_path = os.path.join(model_dir, "scaler.joblib")
        if os.path.exists(scaler_path):
            try:
                self.scaler = joblib.load(scaler_path)
            except Exception as e:
                log.warning(f"Failed to load scaler: {str(e)[:60]}")

        self.ok = loaded >= 3
        stacker.load()
        log.info(f"Loaded {loaded}/{len(model_order)} models")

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


    def predict_flow(self, features_7):
        """Flow-level AI prediction on CIC-IDS-2017 columns 1-7:
        [dst_port, duration_us, fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes, fwd_max_len]
        Returns (risk, confidence, attack_type, solution, severity)."""
        if not self.models or self.scaler is None:
            return "Normal", 0.5, "Normal Traffic", "", "None"
        try:
            import numpy as _np
            x = self.scaler.transform(_np.array([features_7], dtype=float))
            votes = []
            _order = getattr(self, 'model_order', None)
            if not _order:
                _order = stacker.model_order if getattr(stacker, 'model_order', None) else list(self.models.keys())
            for name in _order:
                m = self.models.get(name)
                if m is None:
                    votes.append(0.5)
                    continue
                try:
                    if hasattr(m, 'predict_proba'):
                        pp = m.predict_proba(x)[0]
                        votes.append(float(pp[1]) if len(pp) >= 2 else float(pp[0]))
                    else:
                        votes.append(float(m.predict(x)[0]))
                except Exception:
                    votes.append(0.5)
            if stacker and stacker.is_ready():
                ai_score = stacker.predict(votes)
            else:
                ai_score = sum(votes) / len(votes) if votes else 0.5
            if ai_score > 0.85:
                variant = self.classify_ddos_variant(features_7)
                return "High", ai_score, variant, "Block source IP", "High"
            elif ai_score > 0.5:
                return "Medium", ai_score, "Suspicious Flow", "Monitor source IP", "Medium"
            elif ai_score > 0.3:
                return "Low", ai_score, "Anomaly", "Log only", "Low"
            return "Normal", ai_score, "Normal Traffic", "", "None"
        except Exception as e:
            log.warning(f"predict_flow failed: {e}")
            return "Normal", 0.5, "Normal Traffic", "", "None"

    def classify_ddos_variant(self, features_7, protocol=6):
        """Split generic 'DDoS' into subtypes using flow features.
        features_7 = [dst_port, dur_us, fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes, fwd_max]
        protocol = 6 (TCP), 17 (UDP), 1 (ICMP)
        """
        try:
            dst_port, dur_us, fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes, fwd_max = features_7
        except Exception:
            return "DDoS"
        dur_s = max(dur_us / 1_000_000.0, 0.001)

        if bwd_bytes > 0 and fwd_bytes > 0:
            ratio = bwd_bytes / fwd_bytes
            if ratio > 100 and dst_port in (53, 123, 1900, 5353):
                return "DDoS Amplification"

        if protocol == 1 and fwd_pkts > 20:
            return "ICMP Flood"

        if protocol == 17 and fwd_pkts > 50 and bwd_pkts < 5:
            return "UDP Flood"

        if fwd_pkts > 100 and bwd_pkts < 5 and dst_port in (80, 443, 22, 21, 25):
            return "SYN Flood"

        if dst_port in (80, 8080, 443) and dur_s > 30 and fwd_pkts < 10:
            return "Slowloris"

        if dst_port in (80, 8080, 443) and fwd_pkts > 20 and dur_s < 5:
            return "HTTP Flood"

        return "DDoS"

predictor = ThreatPredictor()
