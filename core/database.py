"""SQLite database with WAL mode for speed, thread-safe connections"""
import sqlite3, threading, os, hashlib
from datetime import datetime

class DB:
    def __init__(self):
        self.path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'antares.db')
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self._local = threading.local()
        self._create_tables()

    @property
    def conn(self):
        if not hasattr(self._local, 'conn') or self._local.conn is None:
            self._local.conn = sqlite3.connect(self.path, check_same_thread=False)
            self._local.conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn.row_factory = sqlite3.Row
        return self._local.conn
    
    def _create_tables(self):
        c = self.conn.cursor()
        c.executescript('''
            CREATE TABLE IF NOT EXISTS packets(id INTEGER PRIMARY KEY AUTOINCREMENT, src_ip TEXT, dst_ip TEXT, protocol TEXT, src_port INTEGER, dst_port INTEGER, length INTEGER, prediction TEXT, confidence REAL, attack_type TEXT, solution TEXT, severity TEXT, port_action TEXT, timestamp TEXT);
            CREATE TABLE IF NOT EXISTS blocked_ips(id INTEGER PRIMARY KEY AUTOINCREMENT, ip_address TEXT, reason TEXT, blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS closed_ports(id INTEGER PRIMARY KEY AUTOINCREMENT, port INTEGER, reason TEXT, closed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT DEFAULT 'user', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, last_login TIMESTAMP, active INTEGER DEFAULT 1);
        ''')
        h = lambda p: hashlib.sha256(p.encode()).hexdigest()
        c.execute("INSERT OR IGNORE INTO users(id,username,password_hash,role,active) VALUES(1,'admin',?,'admin',1)", (h('Sentinel2024!'),))
        c.execute("INSERT OR IGNORE INTO users(id,username,password_hash,role,active) VALUES(2,'viewer',?,'viewer',1)", (h('viewer123'),))
        c.execute("INSERT OR IGNORE INTO users(id,username,password_hash,role,active) VALUES(3,'guest',?,'guest',1)", (h('guest123'),))
        self.conn.commit()
    
    def log(self, data):
        c = self.conn.cursor()
        c.execute("INSERT INTO packets(src_ip,dst_ip,protocol,src_port,dst_port,length,prediction,confidence,attack_type,solution,severity,port_action,timestamp) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (data.get('src_ip',''), data.get('dst_ip',''), str(data.get('protocol','')), data.get('src_port',0), data.get('dst_port',0), data.get('length',0), data.get('prediction','?'), data.get('confidence',0), data.get('attack_type',''), data.get('solution',''), data.get('severity',''), data.get('port_action',''), data.get('timestamp', datetime.now().isoformat())))
        self.conn.commit()
    
    def batch_log(self, lst):
        if not lst: return
        c = self.conn.cursor()
        c.executemany("INSERT INTO packets(src_ip,dst_ip,protocol,src_port,dst_port,length,prediction,confidence,attack_type,solution,severity,port_action,timestamp) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(p.get('src_ip',''), p.get('dst_ip',''), str(p.get('protocol','')), p.get('src_port',0), p.get('dst_port',0), p.get('length',0), p.get('prediction','?'), p.get('confidence',0), p.get('attack_type',''), p.get('solution',''), p.get('severity',''), p.get('port_action',''), p.get('timestamp', datetime.now().isoformat())) for p in lst])
        self.conn.commit()
    
    def get_packets(self, limit=100, offset=0, filter_type='all'):
        c = self.conn.cursor()
        if filter_type and filter_type != 'all':
            c.execute("SELECT * FROM packets WHERE prediction=? ORDER BY id DESC LIMIT ? OFFSET ?", (filter_type, limit, offset))
        else:
            c.execute("SELECT * FROM packets ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset))
        return [dict(r) for r in c.fetchall()]
    
    def get_stats(self):
        c = self.conn.cursor()
        c.execute("SELECT COUNT(*) FROM packets"); total = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM packets WHERE prediction!='Normal'"); threats = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM packets WHERE prediction='High'"); high = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM packets WHERE prediction='Medium'"); medium = c.fetchone()[0]
        return {'total_packets': total, 'total_threats': threats, 'high_risk': high, 'medium_risk': medium}
    
    def get_top_attackers(self, limit=5):
        c = self.conn.cursor()
        c.execute("SELECT src_ip, COUNT(*) as count FROM packets WHERE prediction!='Normal' GROUP BY src_ip ORDER BY count DESC LIMIT ?", (limit,))
        return [{'ip': r['src_ip'], 'count': r['count']} for r in c.fetchall()]
    
    def block_ip(self, ip, reason=""):
        self.conn.cursor().execute("INSERT INTO blocked_ips(ip_address,reason) VALUES(?,?)", (ip, reason))
        self.conn.commit()
    
    def close_port_log(self, port, reason=""):
        self.conn.cursor().execute("INSERT INTO closed_ports(port,reason) VALUES(?,?)", (port, reason))
        self.conn.commit()
    
    def verify_user(self, username, password):
        c = self.conn.cursor()
        h = hashlib.sha256(password.encode()).hexdigest()
        c.execute("SELECT * FROM users WHERE username=? AND password_hash=? AND active=1", (username, h))
        r = c.fetchone()
        return dict(r) if r else None
    
    def export_csv(self, path=None):
        import pandas as pd, os
        if not path: 
            path = f"antares_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        try:
            df = pd.read_sql_query("SELECT * FROM packets", self.conn)
            df.to_csv(path, index=False)
            return path if os.path.exists(path) else None
        except Exception as e:
            print(f"Export error: {e}")
            return None
    

    def get_all_users(self):
        c = self.conn.cursor()
        c.execute("SELECT id, username, role, created_at, last_login, active FROM users ORDER BY id")
        return [dict(r) for r in c.fetchall()]
    
    def add_user(self, username, password, role='viewer'):
        import hashlib
        try:
            h = hashlib.sha256(password.encode()).hexdigest()
            self.conn.cursor().execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)", (username, h, role))
            self.conn.commit()
            return {'success': True, 'message': f'User {username} created'}
        except:
            return {'success': False, 'message': 'Username already exists'}
    
    def delete_user(self, uid):
        c = self.conn.cursor()
        c.execute("SELECT role FROM users WHERE id=?", (uid,))
        r = c.fetchone()
        if r and r['role'] == 'admin':
            return {'success': False, 'message': 'Cannot delete admin'}
        c.execute("DELETE FROM users WHERE id=?", (uid,))
        self.conn.commit()
        return {'success': True, 'message': 'User deleted'}
    
    def toggle_user(self, uid):
        c = self.conn.cursor()
        c.execute("SELECT active, role FROM users WHERE id=?", (uid,))
        r = c.fetchone()
        if r and r['role'] == 'admin':
            return {'success': False, 'message': 'Cannot disable admin'}
        ns = 0 if r['active'] == 1 else 1
        c.execute("UPDATE users SET active=? WHERE id=?", (ns, uid))
        self.conn.commit()
        return {'success': True, 'message': f"User {'enabled' if ns==1 else 'disabled'}"}
    
    def change_password(self, username, old, new):
        import hashlib
        h_old = hashlib.sha256(old.encode()).hexdigest()
        h_new = hashlib.sha256(new.encode()).hexdigest()
        c = self.conn.cursor()
        c.execute("SELECT id FROM users WHERE username=? AND password_hash=?", (username, h_old))
        if not c.fetchone():
            return {'success': False, 'message': 'Current password is incorrect'}
        c.execute("UPDATE users SET password_hash=? WHERE username=?", (h_new, username))
        self.conn.commit()
        return {'success': True, 'message': 'Password updated'}


    def get_all_users(self):
        c = self.conn.cursor()
        c.execute("SELECT id, username, role, created_at, last_login, active FROM users ORDER BY id")
        return [dict(r) for r in c.fetchall()]
    
    def add_user(self, username, password, role='viewer'):
        import hashlib
        try:
            h = hashlib.sha256(password.encode()).hexdigest()
            self.conn.cursor().execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)", (username, h, role))
            self.conn.commit()
            return {'success': True, 'message': f'User {username} created'}
        except:
            return {'success': False, 'message': 'Username already exists'}
    
    def delete_user(self, uid):
        c = self.conn.cursor()
        c.execute("SELECT role FROM users WHERE id=?", (uid,))
        r = c.fetchone()
        if r and r['role'] == 'admin':
            return {'success': False, 'message': 'Cannot delete admin'}
        c.execute("DELETE FROM users WHERE id=?", (uid,))
        self.conn.commit()
        return {'success': True, 'message': 'User deleted'}
    
    def toggle_user(self, uid):
        c = self.conn.cursor()
        c.execute("SELECT active, role FROM users WHERE id=?", (uid,))
        r = c.fetchone()
        if r and r['role'] == 'admin':
            return {'success': False, 'message': 'Cannot disable admin'}
        ns = 0 if r['active'] == 1 else 1
        c.execute("UPDATE users SET active=? WHERE id=?", (ns, uid))
        self.conn.commit()
        return {'success': True, 'message': f"User {'enabled' if ns==1 else 'disabled'}"}
    
    def change_password(self, username, old, new):
        import hashlib
        h_old = hashlib.sha256(old.encode()).hexdigest()
        h_new = hashlib.sha256(new.encode()).hexdigest()
        c = self.conn.cursor()
        c.execute("SELECT id FROM users WHERE username=? AND password_hash=?", (username, h_old))
        if not c.fetchone():
            return {'success': False, 'message': 'Current password is incorrect'}
        c.execute("UPDATE users SET password_hash=? WHERE username=?", (h_new, username))
        self.conn.commit()
        return {'success': True, 'message': 'Password updated'}


    def unblock_ip(self, ip):
        self.conn.cursor().execute("DELETE FROM blocked_ips WHERE ip_address = ?", (ip,))
        self.conn.commit()

    def get_blocked_ips(self):
        cur = self.conn.cursor()
        cur.execute("SELECT ip_address, reason, blocked_at FROM blocked_ips")
        return cur.fetchall()

    def close(self):
        if hasattr(self._local, 'conn') and self._local.conn:
            self._local.conn.close()
