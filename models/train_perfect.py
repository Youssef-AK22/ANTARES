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
from sklearn.neural_network import MLPClassifier
from sklearn.svm import SVC
from sklearn.neighbors import KNeighborsClassifier
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
from catboost import CatBoostClassifier

from utils.logger import get_logger
log = get_logger("train_perfect")

def train():
    data_path = "models/data/cic_ids_real.csv"
    log.info("Loading dataset...")
    # Use 20,000 rows for perfect balance of speed and accuracy
    df = pd.read_csv(data_path, nrows=20000)
    
    # 1. Find label column
    label_col = None
    for col in df.columns:
        if df[col].dtype == 'object' or 'label' in col.lower():
            label_col = col
            break
            
    # 2. Extract exactly 7 features
    y_raw = df[label_col].astype(str).values
    X_df = df.drop(columns=[label_col]).select_dtypes(include=[np.number])
    X_df = X_df.fillna(0).replace([np.inf, -np.inf], 0)
    
    if X_df.shape[1] < 7:
        for i in range(X_df.shape[1], 7):
            X_df[f'filler_{i}'] = 0
    X = X_df.iloc[:, :7].values
    
    # 3. Encode and Scale
    le = LabelEncoder()
    y = le.fit_transform(y_raw)
    joblib.dump(le, 'models/label_encoder.joblib')
    
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    joblib.dump(scaler, 'models/scaler.joblib')
    
    X_train, X_test, y_train, y_test = train_test_split(X_scaled, y, test_size=0.2, random_state=42)
    
    # 4. Train 10 Base Models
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
        'knn': KNeighborsClassifier(n_jobs=1)
    }
    
    log.info("Training 10 base models...")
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
            
    # 5. Train Isolation Forest
    iso = IsolationForest(contamination=0.1, n_jobs=1)
    iso.fit(X_train)
    joblib.dump(iso, 'models/iso.joblib')

    # 6. Train Stacker (Perfect Alignment)
    log.info("Training Stacker...")
    meta_features = np.zeros((len(X_train), 10))
    model_names = ['rf', 'xgb', 'lgb', 'cat', 'et', 'mlp', 'svm', 'lr', 'dt', 'knn']
    
    for i, name in enumerate(model_names):
        m = joblib.load(f'models/{name}.joblib')
        if hasattr(m, 'predict_proba'):
            meta_features[:, i] = m.predict_proba(X_train)[:, 1]
        else:
            meta_features[:, i] = m.predict(X_train)
            
    meta_model = LogisticRegression(max_iter=1000)
    meta_model.fit(meta_features, y_train)
    acc = meta_model.score(meta_features, y_train)
    
    joblib.dump({'model': meta_model, 'order': model_names}, 'models/meta_stacker.joblib')
    log.info(f"✅ STACKER ACCURACY: {acc:.4f}")

if __name__ == "__main__":
    train()
