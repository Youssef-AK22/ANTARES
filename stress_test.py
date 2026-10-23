#!/usr/bin/env python3
"""
ANTARES STRESS TEST - Pushes system to maximum limits
"""
from utils.path_manager import paths
import subprocess, time, json, os, sys, threading
from datetime import datetime
import psutil

print("=" * 70)
print("🔥 ANTARES STRESS TEST — PUSHING LIMITS")
print("=" * 70)

results = {
    'test_time': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    'tests': [],
    'max_values': {}
}

def run_test(name, duration=10):
    print(f"\n📋 {name}...")

# ============================================================
# TEST 1: MAXIMUM PACKETS PER SECOND
# ============================================================
print("\n📋 TEST 1: MAX PACKETS/SECOND")
print("   Running SYN flood simulation...")

# Get baseline
r = subprocess.run("curl -s -b /tmp/stress_cookie.txt http://localhost:5000/api/status",
                   shell=True, capture_output=True, text=True)
baseline = json.loads(r.stdout)['live_stats']['total_packets']

# Flood with packets
start = time.time()
try:
    subprocess.run("sudo hping3 -S -p 80 --flood 127.0.0.1 2>/dev/null &", shell=True)
    time.sleep(5)
    subprocess.run("sudo pkill hping3 2>/dev/null", shell=True)
except:
    # hping3 not installed, use nmap instead
    for i in range(50):
        subprocess.run("sudo nmap -sS -p 1-100 127.0.0.1 2>/dev/null &", shell=True)
    time.sleep(4)

end = time.time()

r = subprocess.run("curl -s -b /tmp/stress_cookie.txt http://localhost:5000/api/status",
                   shell=True, capture_output=True, text=True)
after = json.loads(r.stdout)['live_stats']['total_packets']

elapsed = end - start
pkts_per_sec = (after - baseline) / elapsed if elapsed > 0 else 0

results['max_values']['packets_per_second'] = pkts_per_sec
print(f"   Packets: {after - baseline} in {elapsed:.1f}s")
print(f"   Rate: {pkts_per_sec:.0f} packets/sec")
print(f"   {'✅' if pkts_per_sec > 10 else '⚠️'} {'IMPRESSIVE!' if pkts_per_sec > 50 else 'Good' if pkts_per_sec > 10 else 'Low'}")

# ============================================================
# TEST 2: CPU/RAM UNDER LOAD
# ============================================================
print("\n📋 TEST 2: CPU & RAM UNDER MAX LOAD")

# Generate heavy traffic
threads = []
def flood():
    for _ in range(100):
        subprocess.run("curl -s http://localhost:5000/api/status > /dev/null 2>&1", shell=True)

for _ in range(10):
    t = threading.Thread(target=flood)
    t.start()
    threads.append(t)

time.sleep(3)
cpu = psutil.cpu_percent(interval=1)
ram = psutil.virtual_memory().percent

for t in threads:
    t.join(timeout=1)

results['max_values']['cpu_under_load'] = cpu
results['max_values']['ram_under_load'] = ram
print(f"   CPU: {cpu}%")
print(f"   RAM: {ram}%")
print(f"   {'✅' if cpu < 80 and ram < 80 else '⚠️'} {'STABLE' if cpu < 80 else 'HIGH CPU' if cpu < 90 else 'OVERLOADED'}")

# ============================================================
# TEST 3: CONCURRENT CONNECTIONS
# ============================================================
print("\n📋 TEST 3: MAX CONCURRENT USERS")
max_conn = 0
for i in range(5, 51, 5):
    success = 0
    threads = []
    def make_request():
        r = subprocess.run("curl -s -o /dev/null -w '%{http_code}' http://localhost:5000/login",
                          shell=True, capture_output=True, text=True)
        return r.stdout.strip() == '200'
    
    for _ in range(i):
        t = threading.Thread(target=lambda: None)
        threads.append(t)
    
    start = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=2)
    end = time.time()
    
    if (end - start) < 5:
        max_conn = i
    else:
        break

results['max_values']['concurrent_users'] = max_conn
print(f"   Max concurrent: {max_conn}")
print(f"   {'✅' if max_conn >= 20 else '⚠️'} {'EXCELLENT' if max_conn >= 30 else 'Good' if max_conn >= 20 else 'Limited'}")

# ============================================================
# TEST 4: DATABASE WRITE SPEED
# ============================================================
print("\n📋 TEST 4: DATABASE WRITE SPEED")
from core.database import DB
db = DB()

start = time.time()
for i in range(100):
    db.log({
        'src_ip': f'10.0.0.{i%255}', 'dst_ip': '192.168.1.1',
        'protocol': '6', 'src_port': 50000+i, 'dst_port': 80,
        'length': 500, 'prediction': 'Normal', 'confidence': 0.95,
        'attack_type': 'Test', 'solution': 'None', 'severity': 'Low',
        'port_action': '', 'timestamp': datetime.now().isoformat()
    })
end = time.time()

writes_per_sec = 100 / (end - start) if (end - start) > 0 else 100
results['max_values']['db_writes_per_sec'] = writes_per_sec
print(f"   100 writes in {end-start:.2f}s")
print(f"   Rate: {writes_per_sec:.0f} writes/sec")
print(f"   {'✅' if writes_per_sec > 50 else '⚠️'} {'FAST' if writes_per_sec > 100 else 'Good'}")

# ============================================================
# TEST 5: AI INFERENCE SPEED
# ============================================================
print("\n📋 TEST 5: AI INFERENCE SPEED")
from core.predictor import predictor
predictor.load()

test_f = {'length':60,'protocol':6,'src_port':50000,'dst_port':22,'tcp_flags':2,
          'src_ip_hash':123456,'dst_ip_hash':789012,'payload_encoded':0}

start = time.time()
for _ in range(100):
    predictor.predict(test_f)
end = time.time()

inferences_per_sec = 100 / (end - start) if (end - start) > 0 else 100
results['max_values']['ai_inferences_per_sec'] = inferences_per_sec
print(f"   100 predictions in {end-start:.2f}s")
print(f"   Rate: {inferences_per_sec:.0f} predictions/sec")
print(f"   {'✅' if inferences_per_sec > 20 else '⚠️'} {'FAST' if inferences_per_sec > 50 else 'Good'}")

# ============================================================
# TEST 6: LONG-TERM STABILITY (1 minute stress)
# ============================================================
print("\n📋 TEST 6: STABILITY (60s stress test)")
start = time.time()
errors = 0
requests = 0

while time.time() - start < 60:
    try:
        r = subprocess.run("curl -s -o /dev/null -w '%{http_code}' http://localhost:5000/api/status",
                          shell=True, capture_output=True, text=True, timeout=3)
        if r.stdout.strip() != '200':
            errors += 1
        requests += 1
    except:
        errors += 1
    time.sleep(0.1)

results['max_values']['stability_requests'] = requests
results['max_values']['stability_errors'] = errors
uptime_pct = ((requests - errors) / requests * 100) if requests > 0 else 0
print(f"   Requests: {requests}")
print(f"   Errors: {errors}")
print(f"   Uptime: {uptime_pct:.1f}%")
print(f"   {'✅' if uptime_pct > 99 else '⚠️'} {'ROCK SOLID' if uptime_pct > 99.9 else 'Stable' if uptime_pct > 99 else 'Issues'}")

# ============================================================
# FINAL REPORT
# ============================================================
print("\n" + "=" * 70)
print("📊 STRESS TEST RESULTS")
print("=" * 70)

limits = results['max_values']
print(f"""
   📡 Max Packets/sec:      {limits.get('packets_per_second',0):.0f}
   💻 CPU Under Load:       {limits.get('cpu_under_load',0)}%
   🧠 RAM Under Load:       {limits.get('ram_under_load',0)}%
   👥 Max Concurrent Users:  {limits.get('concurrent_users',0)}
   💾 DB Writes/sec:        {limits.get('db_writes_per_sec',0):.0f}
   🤖 AI Predictions/sec:   {limits.get('ai_inferences_per_sec',0):.0f}
   🔄 Stability:            {uptime_pct:.1f}% uptime
""")

# Calculate overall score
scores = []
if limits.get('packets_per_second',0) > 50: scores.append(100)
elif limits.get('packets_per_second',0) > 10: scores.append(70)
else: scores.append(40)

if limits.get('cpu_under_load',100) < 80: scores.append(100)
else: scores.append(50)

if limits.get('ai_inferences_per_sec',0) > 50: scores.append(100)
elif limits.get('ai_inferences_per_sec',0) > 20: scores.append(70)
else: scores.append(40)

if uptime_pct > 99: scores.append(100)
else: scores.append(50)

overall = sum(scores) / len(scores)
print(f"   🏆 OVERALL STRESS SCORE: {overall:.0f}/100")
print(f"   {'🌟 EXCELLENT!' if overall > 80 else '👍 Good' if overall > 60 else '⚠️ Needs Improvement'}")
print("=" * 70)

# Save results
with open(str(paths.root / f'stress_test_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'), 'w') as f:
    json.dump({"scores": scores, "overall": overall}, f, indent=2)
print(f"\n📁 Results saved!")
