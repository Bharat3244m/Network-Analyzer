import sqlite3
from datetime import datetime
from src.config import config

class DatabaseManager:
    def __init__(self, db_path=None):
        self.db_path = db_path or str(config.DB_PATH)
        self._run(q='''
            CREATE TABLE IF NOT EXISTS devices (mac TEXT PRIMARY KEY, ip TEXT, vendor TEXT, first_seen TEXT, last_seen TEXT, status TEXT);
            CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, mac TEXT, event_type TEXT, timestamp TEXT, description TEXT);
            CREATE TABLE IF NOT EXISTS threats (id INTEGER PRIMARY KEY, mac TEXT, threat_type TEXT, threat_level TEXT, description TEXT, timestamp TEXT);
        ''', script=True)

    def _run(self, q, args=(), fetch='all', many=False, script=False):
        conn = sqlite3.connect(self.db_path)
        cur = conn.cursor()
        
        if script: cur.executescript(q)
        elif many: cur.executemany(q, args)
        else: cur.execute(q, args)
        
        res = cur.fetchone() if fetch == 'one' else cur.fetchall()
        conn.commit()
        conn.close()
        return res

    def bulk_sync_devices(self, devices_data: list, threat_history: dict):
        if not devices_data: return
        now = datetime.now().isoformat()
        
        rows = [(d['mac'], d['ip'], d.get('vendor', 'Unknown'), now, now, 
                 threat_history[d['mac']].threat_level if d['mac'] in threat_history else 'safe') 
                for d in devices_data]
        
        self._run('''
            INSERT INTO devices (mac, ip, vendor, first_seen, last_seen, status)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(mac) DO UPDATE SET 
                ip=excluded.ip, vendor=excluded.vendor, status=excluded.status, last_seen=excluded.last_seen
        ''', rows, many=True)

    def get_device(self, mac):
        return self._run("SELECT * FROM devices WHERE mac = ?", (mac,), 'one')
    
    def get_all_devices(self):
        return self._run("SELECT * FROM devices")
    
    def get_devices_by_status(self, status):
        return self._run("SELECT * FROM devices WHERE status = ?", (status,))
    
    def get_statistics(self):
        queries = {
            'total_devices': "SELECT COUNT(*) FROM devices",
            'online_devices': "SELECT COUNT(*) FROM devices WHERE status = 'online'",
            'total_events': "SELECT COUNT(*) FROM events",
            'total_threats': "SELECT COUNT(*) FROM threats",
            'critical_threats': "SELECT COUNT(*) FROM threats WHERE threat_level = 'critical'"
        }
        return {k: self._run(q, fetch='one')[0] for k, q in queries.items()}