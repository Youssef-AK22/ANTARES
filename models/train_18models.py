import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd
import numpy as np
import joblib
import gc
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.ensemble import (
    RandomForestClassifier, ExtraTreesClassifier, IsolationForest,
    AdaBoostClassifier, BaggingClassifier, HistGradientBoostingClassifier,
    GradientBoostingClassifier
)
from sklearn.linear_model import LogisticRegression, RidgeClassifier, SGDClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.naive_bayes import GaussianNB
from sklearn.discriminant_analysis import QuadraticDiscriminantAnalysis
from sklearn.neural_network import MLPClassifier
from sklearn.svm import SVC
from sklearn.neighbors import KNeighborsClassifier
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
from catboost import CatBoostClassifier
from utils.logger import get_logger

log = get_logger("train_18models")

def train():
    df = pd.read_csv("models/data/cic_ids_real.csv", nrows=20000)
    label_col = [c for c in df.columns if df[c].dtype == 'object' or 'label' in c.lower()][0]
    
    y_raw = df[label_col].astype(str).values
    X_df = df.drop(columns=[label_col]).select_dtypes(include=[np.number]).fillna(0).replace([np.inf, -np.inf], 0)
    X = X_df.iloc[:, :7].values
    
    le = LabelEncoder()
    y = le.fit_transform(y_raw)
    joblib.dump(le, 'models/label_encoder.joblib')
    
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    joblib.dump(scaler, 'models/scaler.joblib')
    
    X_train, X_test, y_train, y_test = train_test_split(X_scaled, y, test_size=0.2, random_state=42)
    
    # 18 Models
    models = {
        'rf': RandomForestClassifier(n_estimators=50, n_jobs=1),
        'xgb': XGBClassifier(n_estimators=50, n_jobs=1, eval_metric='logloss'),
        'lgb': LGBMClassifier(n_estimators=50, n_jobs=1, verbose=-1),
        'cat': CatBoostClassifier(iterations=50, verbose=0, thread_count=1),
        'et': ExtraTreesClassifier(n_estimators=50, n_jobs=1),
        'mlp': MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=200),
        'svm': SVC(probability=True),
        'lr': LogisticRegression(max_iter=100),
        'dt': DecisionTreeClassifier(),
        'knn': KNeighborsClassifier(n_jobs=1),
        'ridge': RidgeClassifier(),
        'sgd': SGDClassifier(loss='log_loss'),
        'ada': AdaBoostClassifier(n_estimators=50),
        'bag': BaggingClassifier(n_estimators=30, n_jobs=1),
        'hgb': HistGradientBoostingClassifier(max_iter=50),
        'gb': GradientBoostingClassifier(n_estimators=50),
        'nb': GaussianNB(),
        'qda': QuadraticDiscriminantAnalysis(reg_param=0.1)
    }
    
    log.info("Training 18 models...")
    for name, model in models.items():
        try:
            model.fit(X_train, y_train)
            acc = model.score(X_test, y_test)
            log.info(f"  ✅ {name:6s} accuracy: {acc:.4f}")
            joblib.dump(model, f'models/{name}.joblib')
            del model
            gc.collect()
        except Exception as e:
            log.error(f"  ❌ {name} failed: {e}")
            
    # Isolation Forest
    iso = IsolationForest(contamination=0.1, n_jobs=1)
    iso.fit(X_train)
    joblib.dump(iso, 'models/iso.joblib')

    # Train 18-model Stacker
    log.info("Training 18-model Stacker...")
    model_names = [n for n in models.keys() if os.path.exists(f'models/{n}.joblib')]
    meta_features = np.zeros((len(X_train), len(model_names)))
    
    for i, name in enumerate(model_names):
        m = joblib.load(f'models/{name}.joblib')
        if hasattr(m, 'predict_proba'):
            meta_features[:, i] = m.predict_proba(X_train)[:, 1]
        else:
            meta_features[:, i] = m.predict(X_train)
            
    meta_model = LogisticRegression(max_iter=1000)
    meta_model.fit(meta_features, y_train)
    joblib.dump({'model': meta_model, 'order': model_names}, 'models/meta_stacker.joblib')
    
    log.info("✅ 18-MODEL ENSEMBLE + STACKER TRAINED!")

if __name__ == "__main__":
    train()
