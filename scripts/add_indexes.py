"""
Add indexes to the ANTARES database.
Safe to run multiple times — uses CREATE INDEX IF NOT EXISTS.
"""
import sqlite3
import sys
from pathlib import Path

# Find the database
db_path = Path(__file__).parent.parent / "data" / "antares.db"

if not db_path.exists():
    print(f"❌ Database not found: {db_path}")
    sys.exit(1)

print(f"📦 Opening: {db_path}")

conn = sqlite3.connect(str(db_path))
cur = conn.cursor()

indexes = [
    ("idx_packets_timestamp",   "packets",    "timestamp"),
    ("idx_packets_severity",    "packets",    "severity"),
    ("idx_packets_src_ip",      "packets",    "src_ip"),
    ("idx_packets_attack_type", "packets",    "attack_type"),
    ("idx_blocked_ips",         "blocked_ips", "ip_address"),
]

for name, table, column in indexes:
    try:
        cur.execute(f"CREATE INDEX IF NOT EXISTS {name} ON {table}({column})")
        print(f"  ✅ {name}")
    except sqlite3.Error as e:
        print(f"  ❌ {name}: {e}")

conn.commit()
conn.close()

print("\n✅ All indexes applied")
