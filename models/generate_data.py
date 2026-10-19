"""
Generate synthetic network traffic for stacker training.
Creates 7 features matching the base models' expectations.
"""
import numpy as np
import pandas as pd
import os

np.random.seed(42)

N_NORMAL = 25000
N_ATTACK = 25000
N_TOTAL = N_NORMAL + N_ATTACK

# Features: length, protocol, src_port, dst_port, tcp_flags, src_ip_hash, dst_ip_hash
# Normal traffic — variety of real-world patterns
normal = np.column_stack([
    np.random.normal(500, 200, N_NORMAL).clip(64, 1500),        # length
    np.random.choice([6, 17], N_NORMAL),                         # protocol
    np.random.randint(1024, 65535, N_NORMAL),                    # src_port
    np.random.choice([80, 443, 53, 993, 995], N_NORMAL),         # dst_port
    np.random.choice([16, 24, 18], N_NORMAL),                    # tcp_flags
    np.random.randint(0, 999999, N_NORMAL),                      # src_ip_hash
    np.random.randint(0, 999999, N_NORMAL),                      # dst_ip_hash
])

# Attack traffic — port scans, brute force, DDoS
attack = np.column_stack([
    np.random.normal(60, 20, N_ATTACK).clip(40, 1500),           # small packets
    np.random.choice([6, 6, 6, 17], N_ATTACK),                   # mostly TCP
    np.random.randint(1024, 65535, N_ATTACK),
    np.random.choice([22, 23, 445, 3389, 3306, 21], N_ATTACK),   # dangerous ports
    np.random.choice([2, 2, 2, 16], N_ATTACK),                   # SYN-heavy
    np.random.randint(0, 999999, N_ATTACK),
    np.random.randint(0, 999999, N_ATTACK),
])

X = np.vstack([normal, attack])
y = np.hstack([np.zeros(N_NORMAL), np.ones(N_ATTACK)])

# Shuffle
idx = np.random.permutation(N_TOTAL)
X = X[idx]
y = y[idx]

columns = ["length", "protocol", "src_port", "dst_port", "tcp_flags",
           "src_ip_hash", "dst_ip_hash"]

df = pd.DataFrame(X, columns=columns)
df["label"] = np.where(y == 1, "ATTACK", "BENIGN")

os.makedirs("models/data", exist_ok=True)
out = "models/data/synthetic_train.csv"
df.to_csv(out, index=False)

print(f"✅ Generated {len(df)} rows -> {out}")
print(f"   Normal:  {(y == 0).sum()}")
print(f"   Attack:  {(y == 1).sum()}")
print()
print("Sample rows:")
print(df.head())
