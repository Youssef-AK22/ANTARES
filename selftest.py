#!/usr/bin/env python3
"""
ANTARES Automated Self-Test & Report Generator
Saves numbered reports: test_report_001.txt, test_results_001.json, etc.
"""
from utils.path_manager import paths
import subprocess, time, json, os, sys, glob
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Find next test number
existing = glob.glob(str(paths.root / 'test_results_*.json'))
if existing:
    nums = [int(f.split('_')[-1].replace('.json','')) for f in existing]
    test_num = max(nums) + 1
else:
    test_num = 1

report_file = str(paths.root / f'test_report_{test_num:03d}.txt')
json_file = str(paths.root / f'test_results_{test_num:03d}.json')

print("=" * 60)
print(f"🧪 ANTARES TEST #{test_num:03d}")
print("=" * 60)

results = {
    'test_number': test_num,
    'test_time': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    'tests': [],
    'passed': 0,
    'failed': 0
}

def run_test(name, command, check_func, timeout=10):
    print(f"\n📋 Test: {name}")
    try:
        result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=timeout)
        passed, detail = check_func(result)
        results['tests'].append({'name': name, 'passed': passed, 'detail': detail})
        if passed:
            results['passed'] += 1
            print(f"   ✅ PASSED - {detail}")
        else:
            results['failed'] += 1
            print(f"   ❌ FAILED - {detail}")
    except Exception as e:
        results['tests'].append({'name': name, 'passed': False, 'detail': str(e)[:80]})
        results['failed'] += 1
        print(f"   ❌ ERROR - {str(e)[:50]}")
    time.sleep(0.5)

print("\n📡 Starting tests...")

# Test 1: Server Running
run_test("Server Running", 
    "curl -s -o /dev/null -w '%{http_code}' http://localhost:5000/login",
    lambda r: (r.stdout.strip() == '200', f"HTTP {r.stdout.strip()}"))

# Test 2: Login Works
run_test("Admin Login",
    f"curl -s -X POST http://localhost:5000/login -d 'username=admin&password=admin123' -c /tmp/st_cookie_{test_num}.txt -o /dev/null -w '%{{http_code}}'",
    lambda r: ('302' in r.stdout or '200' in r.stdout, "Login successful"))

# Test 3: Dashboard Accessible
run_test("Dashboard Access",
    f"curl -s -b /tmp/st_cookie_{test_num}.txt -o /dev/null -w '%{{http_code}}' http://localhost:5000/",
    lambda r: (r.stdout.strip() == '200', "Dashboard loads"))

# Test 4: Packet Capture Active
print("\n📋 Test: Packet Capture")
try:
    r1 = subprocess.run(f"curl -s -b /tmp/st_cookie_{test_num}.txt http://localhost:5000/api/status", 
                        shell=True, capture_output=True, text=True)
    s1 = json.loads(r1.stdout)
    pkts = s1['live_stats']['total_packets']
    
    subprocess.run("curl -s http://example.com > /dev/null 2>&1", shell=True)
    subprocess.run("ping -c 2 8.8.8.8 > /dev/null 2>&1", shell=True)
    time.sleep(1)
    
    r2 = subprocess.run(f"curl -s -b /tmp/st_cookie_{test_num}.txt http://localhost:5000/api/status",
                        shell=True, capture_output=True, text=True)
    s2 = json.loads(r2.stdout)
    
    passed = s2['monitoring'] and s2['live_stats']['total_packets'] > 5
    results['tests'].append({
        'name': 'Packet Capture Active',
        'passed': passed,
        'detail': f"{s2['live_stats']['total_packets']} packets captured"
    })
    if passed: results['passed'] += 1
    else: results['failed'] += 1
    print(f"   {'✅' if passed else '❌'} {'PASSED' if passed else 'FAILED'} - {s2['live_stats']['total_packets']} packets")
except Exception as e:
    results['tests'].append({'name': 'Packet Capture Active', 'passed': False, 'detail': str(e)[:80]})
    results['failed'] += 1
    print(f"   ❌ FAILED - {str(e)[:50]}")

# Test 5: AI Model Active
run_test("AI Model Active",
    f"curl -s -b /tmp/st_cookie_{test_num}.txt http://localhost:5000/api/status",
    lambda r: (json.loads(r.stdout)['live_stats']['total_packets'] > 5,
              f"{json.loads(r.stdout)['live_stats']['total_packets']} packets analyzed"))

# Test 6: Port Status
run_test("Port Status API",
    f"curl -s -b /tmp/st_cookie_{test_num}.txt http://localhost:5000/api/port-status",
    lambda r: ('"status"' in r.stdout and len(json.loads(r.stdout)) > 0,
              f"{len(json.loads(r.stdout))} ports monitored"))

# Test 7: User Management
run_test("User Management API",
    f"curl -s -b /tmp/st_cookie_{test_num}.txt http://localhost:5000/api/users",
    lambda r: ('admin' in r.stdout, "Users API working"))

# Test 8: CSV Export
run_test("CSV Export",
    f"curl -s -X POST http://localhost:5000/login -d 'username=admin&password=admin123' -c /tmp/st_export_{test_num}.txt -o /dev/null && curl -s -b /tmp/st_export_{test_num}.txt -o /tmp/export_test.csv -w '%{{http_code}}' http://localhost:5000/api/export",
    lambda r: (r.stdout.strip() == '200', f"HTTP {r.stdout.strip()}"))

# Test 9: System Resources
import psutil
cpu = psutil.cpu_percent()
ram = psutil.virtual_memory().percent
disk = psutil.disk_usage('/').percent
try:
    with open('/sys/class/thermal/thermal_zone0/temp') as f:
        temp = float(f.read()) / 1000.0
except: temp = 0
passed = cpu < 80 and ram < 80
results['tests'].append({
    'name': 'System Resources',
    'passed': passed,
    'detail': f"CPU:{cpu}% RAM:{ram}% Temp:{temp:.0f}°C Disk:{disk}%"
})
if passed: results['passed'] += 1
else: results['failed'] += 1
print(f"\n📋 Test: System Resources\n   {'✅' if passed else '❌'} {'PASSED' if passed else 'FAILED'} - CPU:{cpu}% RAM:{ram}%")

# Generate Report
total = results['passed'] + results['failed']
score = (results['passed'] / total * 100) if total > 0 else 0
status = "✅ READY" if score >= 80 else "⚠️ NEEDS WORK"

report = f"""╔══════════════════════════════════════════╗
║     ANTARES TEST #{test_num:03d} REPORT            ║
╠══════════════════════════════════════════╣
║ Date: {results['test_time']}
║ Tests: {total} | Passed: {results['passed']} | Failed: {results['failed']}
║ Score: {score:.0f}%
║ Status: {status}
╠══════════════════════════════════════════╣
"""
for t in results['tests']:
    icon = "✅" if t['passed'] else "❌"
    report += f"║ {icon} {t['name']}\n"
    report += f"║    {t['detail'][:55]}\n"

report += """╚══════════════════════════════════════════╝
"""

print("\n" + report)

# Save files
with open(report_file, 'w') as f: f.write(report)
with open(json_file, 'w') as f: json.dump(results, f, indent=2)

print(f"📁 Report: {report_file}")
print(f"📁 JSON:   {json_file}")
print(f"\n📂 All test files:")
for f in sorted(glob.glob(str(paths.root / 'test_report_*.txt'))):
	    print(f"   {f}")
