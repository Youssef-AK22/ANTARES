import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd
import numpy as np
import joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.svm import SVC
from sklearn.neural_network import MLPClassifier
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
from catboost import CatBoostClassifier

from utils.logger import get_logger
log = get_logger("train_ultimate")

def train():
    log.info("Loading real dataset...")
    df = pd.read_csv("models/data/cic_ids_real.csv")
    
    # 1. Clean Data: Keep only numeric columns
    df = df.select_dtypes(include=[np.number])
    df = df.fillna(0).replace([np.inf, -np.inf], 0)
    
    # 2. Find the label column (usually the last one)
    X = df.iloc[:, :-1].values
    y_raw = df.iloc[:, -1].values
    
    # 3. Encode Labels (e.g., 'BENIGN' -> 0, 'DDoS' -> 1)
    le = LabelEncoder()
    y = le.fit_transform(y_raw)
    
    # 4. Scale Features
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    joblib.dump(scaler, 'models/scaler.joblib')
    joblib.dump(le, 'models/label_encoder.joblib')
    
    # 5. Train/Test Split
    X_train, X_test, y_train, y_test = train_test_split(X_scaled, y, test_size=0.2, random_state=42)
    
    # 6. Define the Ultimate Models
    models = {
        'rf': RandomForestClassifier(n_estimators=200, n_jobs=-1),
        'xgb': XGBClassifier(n_estimators=200, n_jobs=-1, eval_metric='logloss'),
        'lgb': LGBMClassifier(n_estimators=200, n_jobs=-1, verbose=-1),
        'cat': CatBoostClassifier(iterations=200, verbose=0),
        'et': ExtraTreesClassifier(n_estimators=200, n_jobs=-1),
        'mlp': MLPClassifier(hidden_layer_sizes=(128, 64), max_iter=1000),
        'svm': SVC(probability=True),
        'lr': LogisticRegression(max_iter=1000),
        'dt': DecisionTreeClassifier(),
        'knn': KNeighborsClassifier(),
        'sgd': SGDClassifier(loss='log_loss')
    }
    
    # 7. Train and Evaluate
    log.info("Training 11 AI models on REAL data...")
    for name, model in models.items():
        model.fit(X_train, y_train)
        acc = model.score(X_test, y_test)
        log.info(f"  ✅ {name} accuracy: {acc:.4f}")
        joblib.dump(model, f'models/{name}.joblib')
        
    # 8. Train Anomaly Detector (Zero-Day)
    log.info("Training Isolation Forest (Zero-Day Detection)...")
    iso = IsolationForest(contamination=0.1, n_jobs=-1)
    iso.fit(X_train)
    joblib.dump(iso, 'models/iso.joblib')
    
    log.info("✅ ALL MODELS TRAINED AND SAVED")

if __name__ == "__main__":
    train()
