"""Flask web dashboard - all pages and API endpoints"""
from utils.category_manager import category_manager
from flask import Flask
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_file
from functools import wraps
import time, os
from core.database import DB
from core.sniffer import get_stats, get_recent, start, stop, running
from utils.port_manager import get_status, close_port as pm_close, open_port as pm_open
from utils.config import Config

app = Flask(__name__, static_folder='static', static_url_path='/static')

app.secret_key = Config.get('dashboard.secret_key', 'default')
db = DB()
MP = Config.get('ports.monitored', [22, 80, 443, 445, 3389])

def login_required(f):
    @wraps(f)
    def d(*a, **k):
        if not session.get('user'): return redirect(url_for('login'))
        return f(*a, **k)
    return d

@app.route('/login', methods=['GET', 'POST'])
def login():
    e = None
    if request.method == 'POST':
        u = db.verify_user(request.form['username'], request.form['password'])
        if u:
            session['user'] = u['username']; session['role'] = u['role']
            return redirect(url_for('dashboard'))
        e = "Invalid credentials"
    return render_template('login.html', error=e)

@app.route('/logout')
def logout():
    session.clear(); return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    return render_template('dashboard.html')

@app.route('/threats')
@login_required
def threats():
    return render_template('threats.html')

@app.route('/ports')
@login_required
def ports():
    return render_template('ports.html')

@app.route('/unified')
@login_required
def unified_page():
    return render_template('grafana.html')

@app.route('/packets')
@login_required
def packets_page():
    return render_template('packets.html')

@app.route('/users')
@login_required
def users_page():
    return render_template('users.html')

@app.route('/logs')
@login_required
def logs():
    return render_template('logs.html')

@app.route('/api/status')
@login_required
def api_status():
    s = get_stats()
    return jsonify({'monitoring': running(), 'live_stats': s, 'recent_threats': get_recent()})

@app.route('/api/packets')
@login_required
def api_packets():
    return jsonify(db.get_packets(request.args.get('limit', 50, type=int), request.args.get('offset', 0, type=int), request.args.get('filter', 'all')))

@app.route('/api/port-status')
@login_required
def api_port_status():
    return jsonify(get_status(MP))

@app.route('/api/close-port', methods=['POST'])
@login_required
def api_close_port():
    d = request.json; pm_close(int(d['port']), d.get('reason', 'Manual'))
    db.close_port_log(int(d['port']), d.get('reason', 'Manual'))
    return jsonify({'success': True})

@app.route('/api/open-port', methods=['POST'])
@login_required
def api_open_port():
    pm_open(int(request.json['port']))
    return jsonify({'success': True})

@app.route('/api/block-ip', methods=['POST'])
@login_required
def api_block():
    import subprocess
    d = request.json
    ip = d.get('ip', '')
    reason = d.get('reason', 'Manual')
    db.block_ip(ip, reason)
    subprocess.run(f"sudo iptables -I FORWARD 1 -s {ip} -j DROP", shell=True)
    subprocess.run(f"sudo iptables -I FORWARD 1 -d {ip} -j DROP", shell=True)
    return jsonify({'success': True})

@app.route('/api/toggle-scan', methods=['POST'])
@login_required
def api_toggle():
    if running(): stop(); return jsonify({'monitoring': False})
    start(); return jsonify({'monitoring': True})

@app.route('/api/export')
@login_required
def api_export():
    import csv, io
    from flask import Response
    
    packets = db.get_packets(limit=10000, filter_type='all')
    if not packets:
        return jsonify({'error': 'No data'}), 404
    
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Time', 'Source IP', 'Dest IP', 'Port', 'Protocol', 'Length', 'Prediction', 'Attack Type', 'Confidence'])
    for p in packets:
        writer.writerow([
            p.get('timestamp', ''), p.get('src_ip', ''), p.get('dst_ip', ''),
            p.get('dst_port', ''), p.get('protocol', ''), p.get('length', ''),
            p.get('prediction', ''), p.get('attack_type', ''), p.get('confidence', '')
        ])
    
    output.seek(0)
    return Response(output.getvalue(), mimetype='text/csv',
                   headers={'Content-Disposition': 'attachment;filename=antares_export.csv'})

@app.route('/api/users')
@login_required
def api_users():
    if session.get('role') != 'admin':
        return jsonify({'error': 'Permission denied'}), 403
    return jsonify(db.get_all_users())

@app.route('/api/users/add', methods=['POST'])
@login_required
def api_add_user():
    if session.get('role') != 'admin':
        return jsonify({'error': 'Permission denied'}), 403
    d = request.json
    return jsonify(db.add_user(d['username'], d['password'], d.get('role', 'viewer')))

@app.route('/api/users/delete', methods=['POST'])
@login_required
def api_delete_user():
    if session.get('role') != 'admin':
        return jsonify({'error': 'Permission denied'}), 403
    return jsonify(db.delete_user(request.json.get('user_id')))

@app.route('/api/users/toggle', methods=['POST'])
@login_required
def api_toggle_user():
    if session.get('role') != 'admin':
        return jsonify({'error': 'Permission denied'}), 403
    return jsonify(db.toggle_user(request.json.get('user_id')))

@app.route('/api/change-password', methods=['POST'])
@login_required
def api_change_password():
    d = request.json
    return jsonify(db.change_password(session['user'], d['old_password'], d['new_password']))

@app.route('/api/health')
@login_required
def api_health():
    import psutil
    cpu = psutil.cpu_percent()
    ram = psutil.virtual_memory().percent
    try:
        with open('/sys/class/thermal/thermal_zone0/temp') as f:
            temp = float(f.read()) / 1000.0
    except:
        temp = 0
    return jsonify({'cpu': cpu, 'ram': ram, 'temp': f'{temp:.0f}'})

@app.route('/api/check-username/<username>')
@login_required
def api_check_username(username):
    existing = db.get_all_users()
    exists = any(u['username'] == username for u in existing)
    return jsonify({'exists': exists})

@app.route('/api/users/edit', methods=['POST'])
@login_required
def api_edit_user():
    if session.get('role') != 'admin':
        return jsonify({'error': 'Permission denied'}), 403
    d = request.json
    uid = d.get('user_id')
    new_username = d.get('username', '').strip()
    new_password = d.get('password', '')
    
    if not new_username:
        return jsonify({'success': False, 'message': 'Username required'})
    
    # Check if username already exists (except for this user)
    existing = db.get_all_users()
    for u in existing:
        if u['username'] == new_username and u['id'] != uid:
            return jsonify({'success': False, 'message': 'Username already taken'})
    
    return jsonify(db.edit_user(uid, new_username, new_password))

@app.route('/api/scan-ports')
def api_scan_ports():
    from utils.port_manager import get_status
    ports = [21, 22, 23, 80, 443, 445, 3389, 3306, 8080, 5000]
    status = get_status(ports)
    # Return just the status string for simplicity
    return jsonify({p: s['status'] for p, s in status.items()})

@app.route('/api/scan-one')
@login_required
def api_scan_one():
    port = int(request.args.get('port', 0))
    if port < 1 or port > 65535:
        return jsonify({'found': False})
    import socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)
    result = sock.connect_ex(('127.0.0.1', port))
    sock.close()
    return jsonify({'found': result == 0, 'port': port})

@app.route('/api/scan-range')
@login_required
def api_scan_range():
    import socket
    import threading
    
    try:
        start = int(request.args.get('start', 1))
        end = int(request.args.get('end', 1000))
    except ValueError:
        return jsonify({'error': 'Invalid start or end parameter'}), 400

    # Ensure valid port ranges (0 to 65535)
    start = max(0, min(start, 65535))
    end = max(0, min(end, 65535))
    
    open_ports = []
    lock = threading.Lock()
    
    def check(p):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.1) # 100ms timeout for fast scanning
        if sock.connect_ex(('127.0.0.1', p)) == 0:
            with lock:
                open_ports.append(p)
        sock.close()
        
    threads = []
    for p in range(start, end + 1):
        t = threading.Thread(target=check, args=(p,))
        threads.append(t)
        t.start()
        
        # Limit to 500 concurrent threads so the server doesn't crash
        if len(threads) >= 500:
            for t in threads:
                t.join()
            threads = []
            
    # Join any remaining threads
    for t in threads:
        t.join()
        
    return jsonify({'open_ports': sorted(open_ports)})
@app.route('/api/block-ip-firewall', methods=['POST'])
@login_required
def api_block_ip_firewall():
    d = request.json
    ip = d.get('ip', '')
    if ip:
        # Actually block with nftables
        subprocess.run(f"sudo nft add rule inet antares input ip saddr {ip} drop 2>/dev/null", shell=True)
        # Also log it
        db.block_ip(ip, d.get('reason', 'Manual block'))
        return jsonify({'success': True, 'message': f'IP {ip} BLOCKED by firewall'})
    return jsonify({'success': False, 'error': 'No IP'}), 400

@app.route('/api/unblock-ip', methods=['POST'])
@login_required
def api_unblock_ip():
    import subprocess
    d = request.json
    ip = d.get('ip', '')
    if not ip:
        return jsonify({'success': False, 'error': 'No IP'}), 400
    db.unblock_ip(ip)
    subprocess.run(f"sudo iptables -D FORWARD -s {ip} -j DROP 2>/dev/null", shell=True)
    subprocess.run(f"sudo iptables -D FORWARD -d {ip} -j DROP 2>/dev/null", shell=True)
    return jsonify({"success": True, "message": f"IP {ip} UNBLOCKED"})

# ---------- Category / Setup Routes ----------

@app.route('/setup')
@login_required
def setup():
    return render_template('setup.html',
                           categories=category_manager.get_all_categories(),
                           current=category_manager.category)


@app.route('/api/set-category', methods=['POST'])
@login_required
def api_set_category():
    cat = request.json.get('category', '')
    if category_manager.set_category(cat):
        return jsonify({'success': True, 'category': cat})
    return jsonify({'success': False, 'error': 'Invalid category'}), 400


@app.route('/api/category')
@login_required
def api_category():
    return jsonify({
        'current': category_manager.category,
        'profile': category_manager.get_profile(),
    })
@app.route('/api/update-user', methods=['POST'])
@login_required
def api_update_user():
    import hashlib
    d = request.json
    user_id = d.get('user_id')
    new_password = d.get('new_password')
    new_role = d.get('new_role')
    auth_password = d.get('auth_password')

    if not user_id or not auth_password:
        return jsonify({'success': False, 'message': 'Missing required fields'}), 400

    # 1. Verify the password of the currently logged-in user
    current_username = session.get('user')
    current_user_db = db.verify_user(current_username, auth_password)
    
    if not current_user_db:
        return jsonify({'success': False, 'message': 'Incorrect password. Authorization denied.'}), 401

    # 2. Perform the update
    try:
        conn = db.conn
        cursor = conn.cursor()
        
        # Update role
        if new_role:
            cursor.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
            
        # Update password if provided
        if new_password and len(new_password) > 0:
            new_hash = hashlib.sha256(new_password.encode()).hexdigest()
            cursor.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id))
            
        conn.commit()
        return jsonify({'success': True, 'message': 'User updated successfully'})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/vuln-scan')
@login_required
def api_vuln_scan():
    from flask import request
    from utils.vuln_scanner import scan_network
    return jsonify(scan_network(request.args.get('target','192.168.1.0/24')))
