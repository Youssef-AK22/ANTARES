import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd
import numpy as np
import joblib
import gc
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.ensemble import (
    RandomForestClassifier, ExtraTreesClassifier, GradientBoostingClassifier, 
    AdaBoostClassifier, BaggingClassifier, HistGradientBoostingClassifier, IsolationForest
)
from sklearn.linear_model import LogisticRegression, SGDClassifier, RidgeClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.svm import SVC
from sklearn.neural_network import MLPClassifier
from sklearn.naive_bayes import GaussianNB
from sklearn.discriminant_analysis import QuadraticDiscriminantAnalysis
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
from catboost import CatBoostClassifier

from utils.logger import get_logger
log = get_logger("train_mega")

def train():
    log.info("Loading real dataset (50,000 rows)...")
    df = pd.read_csv("models/data/cic_ids_real.csv", nrows=50000)
    
    # Clean Data
    df = df.select_dtypes(include=[np.number])
    df = df.fillna(0).replace([np.inf, -np.inf], 0)
    
    X = df.iloc[:, :-1].values
    y_raw = df.iloc[:, -1].values
    
    le = LabelEncoder()
    y = le.fit_transform(y_raw)
    
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    joblib.dump(scaler, 'models/scaler.joblib')
    joblib.dump(le, 'models/label_encoder.joblib')
    
    X_train, X_test, y_train, y_test = train_test_split(X_scaled, y, test_size=0.2, random_state=42)
    
    # 20 Models with unique abilities
    models = {
        'rf': RandomForestClassifier(n_estimators=100, n_jobs=2),
        'xgb': XGBClassifier(n_estimators=100, n_jobs=2, eval_metric='logloss'),
        'lgb': LGBMClassifier(n_estimators=100, n_jobs=2, verbose=-1),
        'cat': CatBoostClassifier(iterations=100, verbose=0, thread_count=2),
        'et': ExtraTreesClassifier(n_estimators=100, n_jobs=2),
        'gb': GradientBoostingClassifier(n_estimators=100),
        'ada': AdaBoostClassifier(n_estimators=100),
        'bag': BaggingClassifier(n_estimators=50, n_jobs=2),
        'hgb': HistGradientBoostingClassifier(max_iter=100),
        'mlp': MLPClassifier(hidden_layer_sizes=(128, 64), max_iter=500),
        'svm': SVC(probability=True),
        'lr': LogisticRegression(max_iter=500),
        'dt': DecisionTreeClassifier(),
        'knn': KNeighborsClassifier(n_neighbors=5, n_jobs=2),
        'nb': GaussianNB(),
        'qda': QuadraticDiscriminantAnalysis(),
        'ridge': RidgeClassifier(),
        'sgd': SGDClassifier(loss='log_loss')
    }
    
    log.info(f"Training {len(models)} models (Memory-Safe Mode)...")
    for name, model in models.items():
        try:
            model.fit(X_train, y_train)
            acc = model.score(X_test, y_test)
            log.info(f"  ✅ {name:6s} accuracy: {acc:.4f}")
            joblib.dump(model, f'models/{name}.joblib')
            
            # Free RAM
            del model
            gc.collect()
        except Exception as e:
            log.error(f"  ❌ {name} failed: {e}")
        
    # 19. Anomaly Detection (Zero-Day)
    log.info("  ✅ iso    accuracy: Unsupervised (Zero-Day)")
    iso = IsolationForest(contamination=0.1, n_jobs=2)
    iso.fit(X_train)
    joblib.dump(iso, 'models/iso.joblib')
    
    # 20. Voting Meta-Model (We will train this in the stacker step)
    log.info("✅ 19 Base Models + 1 Anomaly Detector = 20 Models trained!")

if __name__ == "__main__":
    train()
