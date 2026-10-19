"""
Train the stacking meta-model on synthetic traffic data.
Run once to create meta_stacker.joblib
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd
import numpy as np
from core.predictor import predictor
from core.stacking import stacker
from utils.path_manager import paths
from utils.logger import get_logger

log = get_logger("train_stacker")


def load_training_data():
    """Load synthetic training data."""
    candidates = [
        paths.models / "data" / "synthetic_train.csv",
        paths.models / "data" / "cic_ids_sample.csv",
        paths.models / "data" / "cic_ids.csv",
    ]

    for f in candidates:
        if os.path.exists(f):
            log.info(f"Loading {f}")
            try:
                df = pd.read_csv(f, nrows=50000)
                log.info(f"Loaded {len(df)} rows, {len(df.columns)} columns")
                return df
            except Exception as e:
                log.warning(f"Failed to load {f}: {e}")

    log.error("No training data found")
    return None


def prepare_features(df):
    """Extract features matching base model expectations."""
    feature_cols = ["length", "protocol", "src_port", "dst_port",
                    "tcp_flags", "src_ip_hash", "dst_ip_hash"]

    missing = [c for c in feature_cols if c not in df.columns]
    if missing:
        log.warning(f"Missing columns: {missing}")
        # Fall back to first 7 numeric columns
        numeric = df.select_dtypes(include=[np.number])
        if numeric.shape[1] < 7:
            log.error("Not enough numeric columns")
            return None, None
        X = numeric.iloc[:, :7].fillna(0).values
    else:
        X = df[feature_cols].fillna(0).values

    # Labels
    if "label" in df.columns:
        y = (df["label"].astype(str).str.upper() != "BENIGN").astype(int).values
    elif "Label" in df.columns:
        y = (df["Label"].astype(str).str.upper() != "BENIGN").astype(int).values
    else:
        log.error("No label column found")
        return None, None

    return X, y


if __name__ == "__main__":
    log.info("=" * 50)
    log.info("  TRAINING STACKING META-MODEL")
    log.info("=" * 50)

    # Load base models
    predictor.load()
    log.info(f"Loaded {len(predictor.models)} base models: {list(predictor.models.keys())}")

    # Load data
    df = load_training_data()
    if df is None:
        log.error("Cannot train without data. Run: python3 models/generate_data.py")
        sys.exit(1)

    # Prepare
    X, y = prepare_features(df)
    if X is None:
        sys.exit(1)

    log.info(f"Features shape: {X.shape}")
    log.info(f"Labels shape: {y.shape}, attack ratio: {y.mean():.3f}")

    # Train
    stacker.build(predictor, X, y)

    log.info("=" * 50)
    log.info("  STACKER TRAINED SUCCESSFULLY")
    log.info("=" * 50)

    weights = stacker.get_weights()
    if weights:
        log.info("Learned weights:")
        for name, w in zip(stacker.model_order, weights):
            log.info(f"  {name:20s} {w:+.4f}")
