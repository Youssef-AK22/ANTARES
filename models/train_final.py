import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd
import numpy as np
import joblib
import gc
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.naive_bayes import GaussianNB
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
from utils.logger import get_logger

log = get_logger("train_final")

def train():
    data_path = "models/data/cic_ids_real.csv"
    log.info("Loading dataset...")
    df = pd.read_csv(data_path)
    
    # 1. Find the label column (string column)
    label_col = None
    for col in df.columns:
        if df[col].dtype == 'object' or 'label' in col.lower():
            label_col = col
            break
            
    if not label_col:
        log.error("Could not find label column!")
        return

    # 2. Extract Labels and Features
    y_raw = df[label_col].astype(str).values
    X_df = df.drop(columns=[label_col])
    
    # Keep only numeric features, fill NaNs
    X_df = X_df.select_dtypes(include=[np.number])
    X_df = X_df.fillna(0).replace([np.inf, -np.inf], 0)
    
    # Ensure exactly 7 features for the sniffer
    if X_df.shape[1] < 7:
        for i in range(X_df.shape[1], 7):
            X_df[f'filler_{i}'] = 0
    X = X_df.iloc[:, :7].values
    
    # 3. Encode Labels
    le = LabelEncoder()
    y = le.fit_transform(y_raw)
    joblib.dump(le, 'models/label_encoder.joblib')
    
    # 4. Scale Features
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    joblib.dump(scaler, 'models/scaler.joblib')
    
    X_train, X_test, y_train, y_test = train_test_split(X_scaled, y, test_size=0.2, random_state=42)
    
    # 5. Safe Models (Using thread_count=1 or n_jobs=1 to prevent VM crashes)
    models = {
        'rf': RandomForestClassifier(n_estimators=50, n_jobs=1),
        'xgb': XGBClassifier(n_estimators=50, n_jobs=1, eval_metric='logloss'),
        'lgb': LGBMClassifier(n_estimators=50, n_jobs=1, verbose=-1),
        'et': ExtraTreesClassifier(n_estimators=50, n_jobs=1),
        'lr': LogisticRegression(max_iter=200),
        'dt': DecisionTreeClassifier(),
        'nb': GaussianNB()
    }
    
    log.info("Training Models (VM-Safe Mode)...")
    for name, model in models.items():
        try:
            model.fit(X_train, y_train)
            acc = model.score(X_test, y_test)
            log.info(f"  ✅ {name:4s} accuracy: {acc:.4f}")
            joblib.dump(model, f'models/{name}.joblib')
            del model
            gc.collect()
        except Exception as e:
            log.error(f"  ❌ {name} failed: {e}")
        
    log.info("Training Isolation Forest...")
    iso = IsolationForest(contamination=0.1, n_jobs=1)
    iso.fit(X_train)
    joblib.dump(iso, 'models/iso.joblib')
    
    log.info("✅ ALL MODELS TRAINED AND SAVED!")

if __name__ == "__main__":
    train()
