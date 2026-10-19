"""Train 4-model ensemble on realistic network data"""
import numpy as np, pandas as pd, joblib, os
from sklearn.ensemble import RandomForestClassifier, IsolationForest, GradientBoostingClassifier
from xgboost import XGBClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.utils import resample
from sklearn.metrics import accuracy_score, f1_score

print("🧠 Training ANTARES AI Ensemble...")
np.random.seed(42)
n, na = 20000, 4000
nn = n - na

# Normal traffic
nd = {'length': np.random.normal(300, 150, nn).clip(40, 1500).astype(int), 'protocol': np.random.choice([6, 17], nn, p=[0.8, 0.2]), 'src_port': np.random.randint(49152, 65535, nn), 'dst_port': np.random.choice([80, 443, 53, 8080, 22], nn), 'tcp_flags': np.random.choice([16, 24, 17, 25], nn, p=[0.5, 0.3, 0.1, 0.1]), 'src_ip_hash': np.random.randint(100000, 999999, nn), 'dst_ip_hash': np.random.randint(100000, 999999, nn), 'payload_snippet': ['normal'] * nn, 'label': [0] * nn}
ad = {'length': np.random.choice([60, 44, 1500, 80, 100], na), 'protocol': np.random.choice([6, 1, 17], na, p=[0.6, 0.2, 0.2]), 'src_port': np.random.randint(1, 1024, na), 'dst_port': np.random.choice([22, 23, 445, 3389, 3306], na), 'tcp_flags': np.random.choice([2, 18, 0], na, p=[0.6, 0.2, 0.2]), 'src_ip_hash': np.random.randint(1, 50000, na), 'dst_ip_hash': np.random.randint(100000, 999999, na), 'payload_snippet': np.random.choice(['scan', 'brute', 'flood', 'exploit', 'exfil'], na), 'label': [1] * na}

df = pd.concat([pd.DataFrame(nd), pd.DataFrame(ad)]).sample(frac=1).reset_index(drop=True)
df = pd.concat([df[df.label==0], resample(df[df.label==1], replace=True, n_samples=len(df[df.label==0]), random_state=42)])

le = LabelEncoder(); df['pe'] = le.fit_transform(df['payload_snippet']); df['pe2'] = le.fit_transform(df['protocol'].astype(str))
X = df[['length', 'pe2', 'src_port', 'dst_port', 'tcp_flags', 'src_ip_hash', 'dst_ip_hash', 'pe']].values; y = df['label'].values
sc = StandardScaler(); X = sc.fit_transform(X)
xt, xv, yt, yv = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

# Train 4 models
xgb = XGBClassifier(n_estimators=200, max_depth=8, learning_rate=0.1, random_state=42); xgb.fit(xt, yt)
rf = RandomForestClassifier(n_estimators=200, max_depth=15, random_state=42, n_jobs=-1); rf.fit(xt, yt)
gb = GradientBoostingClassifier(n_estimators=100, max_depth=5, random_state=42); gb.fit(xt, yt)
iso = IsolationForest(n_estimators=150, contamination=0.1, random_state=42, n_jobs=-1); iso.fit(xt)

# Evaluate
xp = xgb.predict(xv); rp = rf.predict(xv); gp = gb.predict(xv); ip = (iso.predict(xv) == -1).astype(int)
ens = ((xp + rp + gp + ip) >= 2).astype(int)

print(f"XGBoost:          Acc={accuracy_score(yv,xp):.4f} F1={f1_score(yv,xp):.4f}")
print(f"Random Forest:    Acc={accuracy_score(yv,rp):.4f} F1={f1_score(yv,rp):.4f}")
print(f"Gradient Boosting:Acc={accuracy_score(yv,gp):.4f} F1={f1_score(yv,gp):.4f}")
print(f"Isolation Forest: Acc={accuracy_score(yv,ip):.4f}")
print(f"ENSEMBLE (4):     Acc={accuracy_score(yv,ens):.4f} F1={f1_score(yv,ens):.4f}")

os.makedirs(os.path.dirname(os.path.abspath(__file__)), exist_ok=True)
for m, n in [(xgb, 'xgboost'), (rf, 'random_forest'), (gb, 'gradient_boosting'), (iso, 'isolation_forest'), (sc, 'scaler'), (le, 'label_encoder')]:
    joblib.dump(m, f'{n}.joblib')
print("✅ All models saved")
