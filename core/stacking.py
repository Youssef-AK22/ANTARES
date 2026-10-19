"""
Stacking Meta-Model — Learns optimal weights for the base models.
Works with dict-based models (self.models = {name: model}).
"""
import os
import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_score

from utils.path_manager import paths
from utils.logger import get_logger

log = get_logger("stacking")


class StackingMetaModel:
    def __init__(self):
        self.meta_path = paths.models / "meta_stacker.joblib"
        self.meta_model = None
        self.model_order = []

    def build(self, predictor_instance, X_train, y_train):
        n_samples = X_train.shape[0]
        model_names = list(predictor_instance.models.keys())
        n_models = len(model_names)
        self.model_order = model_names

        log.info(f"Building stacker from {n_models} base models on {n_samples} samples")

        # Apply scaler
        features = X_train
        if hasattr(predictor_instance.scaler, "n_features_in_"):
            n = predictor_instance.scaler.n_features_in_
            if features.shape[1] < n:
                features = np.pad(features,
                                  ((0, 0), (0, n - features.shape[1])),
                                  constant_values=0)
            features = features[:, :n]
        features = predictor_instance.scaler.transform(features)

        # Collect votes
        meta_features = np.zeros((n_samples, n_models))
        for i, name in enumerate(model_names):
            model = predictor_instance.models[name]
            log.info(f"  [{i+1}/{n_models}] {name} — type: {type(model).__name__}")

            if not hasattr(model, "predict_proba"):
                log.warning(f"  [{i+1}/{n_models}] {name} — no predict_proba, using 0.5")
                meta_features[:, i] = 0.5
                continue

            try:
                proba = model.predict_proba(features)
                if proba.ndim == 2 and proba.shape[1] >= 2:
                    meta_features[:, i] = proba[:, 1]
                else:
                    meta_features[:, i] = proba.flatten()
                log.info(f"  [{i+1}/{n_models}] {name} — ok")
            except Exception as e:
                log.warning(f"  [{i+1}/{n_models}] {name} — failed: {str(e)[:80]}")
                meta_features[:, i] = 0.5

        # Train meta-model
        self.meta_model = LogisticRegression(max_iter=1000, C=1.0)
        self.meta_model.fit(meta_features, y_train)

        scores = cross_val_score(self.meta_model, meta_features, y_train, cv=5)
        log.info(f"Meta-model CV accuracy: {scores.mean():.4f} (+/- {scores.std():.4f})")

        # Save
        os.makedirs(os.path.dirname(self.meta_path), exist_ok=True)
        joblib.dump({
            "model": self.meta_model,
            "order": self.model_order,
        }, self.meta_path)
        log.info(f"Saved to {self.meta_path}")
        return self.meta_model

    def load(self):
        if os.path.exists(self.meta_path):
            try:
                data = joblib.load(self.meta_path)
                self.meta_model = data["model"]
                self.model_order = data.get("order", [])
                log.info(f"Meta-model loaded ({len(self.model_order)} base models)")
                return True
            except Exception as e:
                log.warning(f"Failed to load meta-model: {e}")
        return False

    def predict(self, votes):
        if self.meta_model is None:
            return float(np.mean(votes)) if votes else 0.5
        try:
            n_expected = len(self.model_order) if self.model_order else len(votes)
            v = list(votes)
            if len(v) < n_expected:
                v = v + [0.5] * (n_expected - len(v))
            elif len(v) > n_expected:
                v = v[:n_expected]
            X = np.array(v).reshape(1, -1)
            prob = self.meta_model.predict_proba(X)[0, 1]
            return float(prob)
        except Exception as e:
            log.warning(f"Meta prediction failed: {e}")
            return float(np.mean(votes)) if votes else 0.5
    
    def get_weights(self):
        if self.meta_model is None:
            return None
        return self.meta_model.coef_[0].tolist()

    def is_ready(self):
        return self.meta_model is not None


stacker = StackingMetaModel()
