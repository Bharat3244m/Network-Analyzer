import sqlite3
from datetime import datetime
from src.config import config


class DatabaseManager:
    
    def __init__(self, db_path=None):
        self.db_path = db_path or str(config.DB_PATH)
        self._ensure_db_exists()
    
    def _get_connection(self):
        return sqlite3.connect(self.db_path)
    
    def _ensure_db_exists(self):
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''CREATE TABLE IF NOT EXISTS devices (
                        mac TEXT PRIMARY KEY, 
                        ip TEXT, 
                        vendor TEXT, 
                        first_seen TEXT, 
                        last_seen TEXT, 
                        status TEXT)''')

        cursor.execute('''CREATE TABLE IF NOT EXISTS events (
                        id INTEGER PRIMARY KEY, 
                        mac TEXT, 
                        event_type TEXT, 
                        timestamp TEXT,
                        description TEXT)''')

        cursor.execute('''CREATE TABLE IF NOT EXISTS threats (
                        id INTEGER PRIMARY KEY,
                        mac TEXT,
                        threat_type TEXT,
                        threat_level TEXT,
                        description TEXT,
                        timestamp TEXT)''')
        
        conn.commit()
        conn.close()

    def bulk_sync_devices(self, devices_data: list, threat_history: dict):
        if not devices_data:
            return

        conn = self._get_connection()
        cursor = conn.cursor()
        now = datetime.now().isoformat()

        for dev in devices_data:
            mac = dev['mac']
            ip = dev['ip']
            vendor = dev.get('vendor', 'Unknown')
            
            status = threat_history[mac].threat_level if mac in threat_history else 'safe'

            cursor.execute("SELECT mac FROM devices WHERE mac = ?", (mac,))
            if cursor.fetchone() is None:
                cursor.execute(
                    "INSERT INTO devices VALUES (?, ?, ?, ?, ?, ?)",
                    (mac, ip, vendor, now, now, status)
                )
            else:
                cursor.execute(
                    "UPDATE devices SET ip = ?, vendor = ?, status = ?, last_seen = ? WHERE mac = ?",
                    (ip, vendor, status, now, mac)
                )
        
        conn.commit() 
        conn.close()

    
    def get_device(self, mac):
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM devices WHERE mac = ?", (mac,))
        result = cursor.fetchone()
        conn.close()
        return result
    
    def get_all_devices(self):
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM devices")
        results = cursor.fetchall()
        conn.close()
        return results
    
    def get_devices_by_status(self, status):
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM devices WHERE status = ?", (status,))
        results = cursor.fetchall()
        conn.close()
        return results
    
    def get_statistics(self):
        conn = self._get_connection()
        cursor = conn.cursor()
        
        stats = {}
        cursor.execute("SELECT COUNT(*) FROM devices")
        stats['total_devices'] = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM devices WHERE status = 'online'")
        stats['online_devices'] = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM events")
        stats['total_events'] = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM threats")
        stats['total_threats'] = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM threats WHERE threat_level = 'critical'")
        stats['critical_threats'] = cursor.fetchone()[0]
        
        conn.close()
        return stats