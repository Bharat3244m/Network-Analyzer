import sqlite3
from datetime import datetime, timedelta
import csv


class DatabaseManager:
    
    def __init__(self, db_path="data/devices.db"):
        self.db_path = db_path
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

    def add_device(self, mac, ip, vendor="Unknown"):
        conn = self._get_connection()
        cursor = conn.cursor()
        now = datetime.now().isoformat()
        
        try:
            cursor.execute(
                "INSERT INTO devices VALUES (?, ?, ?, ?, ?, ?)",
                (mac, ip, vendor, now, now, 'online')
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False
        finally:
            conn.close()
    
    def update_device(self, mac, ip=None, vendor=None, status=None):
        conn = self._get_connection()
        cursor = conn.cursor()
        now = datetime.now().isoformat()
        
        updates = []
        params = []
        
        if ip is not None:
            updates.append("ip = ?")
            params.append(ip)
        if vendor is not None:
            updates.append("vendor = ?")
            params.append(vendor)
        if status is not None:
            updates.append("status = ?")
            params.append(status)
        
        updates.append("last_seen = ?")
        params.append(now)
        params.append(mac)
        
        if updates:
            query = f"UPDATE devices SET {', '.join(updates)} WHERE mac = ?"
            cursor.execute(query, params)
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
    
    def delete_device(self, mac):
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM devices WHERE mac = ?", (mac,))
        conn.commit()
        conn.close()
    
    def add_event(self, mac, event_type, description=""):
        conn = self._get_connection()
        cursor = conn.cursor()
        now = datetime.now().isoformat()
        
        cursor.execute(
            "INSERT INTO events (mac, event_type, timestamp, description) VALUES (?, ?, ?, ?)",
            (mac, event_type, now, description)
        )
        conn.commit()
        conn.close()
    
    def get_events(self, mac=None, limit=100):
        conn = self._get_connection()
        cursor = conn.cursor()
        
        if mac:
            cursor.execute(
                "SELECT * FROM events WHERE mac = ? ORDER BY timestamp DESC LIMIT ?",
                (mac, limit)
            )
        else:
            cursor.execute(
                "SELECT * FROM events ORDER BY timestamp DESC LIMIT ?",
                (limit,)
            )
        
        results = cursor.fetchall()
        conn.close()
        return results
    
    def get_events_by_type(self, event_type, limit=50):
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM events WHERE event_type = ? ORDER BY timestamp DESC LIMIT ?",
            (event_type, limit)
        )
        results = cursor.fetchall()
        conn.close()
        return results
    
    def add_threat(self, mac, threat_type, description="", threat_level="warning"):
        conn = self._get_connection()
        cursor = conn.cursor()
        now = datetime.now().isoformat()
        
        cursor.execute(
            "INSERT INTO threats (mac, threat_type, threat_level, description, timestamp) VALUES (?, ?, ?, ?, ?)",
            (mac, threat_type, threat_level, description, now)
        )
        conn.commit()
        conn.close()
    
    def get_threats(self, mac=None, limit=100):
        conn = self._get_connection()
        cursor = conn.cursor()
        
        if mac:
            cursor.execute(
                "SELECT * FROM threats WHERE mac = ? ORDER BY timestamp DESC LIMIT ?",
                (mac, limit)
            )
        else:
            cursor.execute(
                "SELECT * FROM threats ORDER BY timestamp DESC LIMIT ?",
                (limit,)
            )
        
        results = cursor.fetchall()
        conn.close()
        return results
    
    def get_critical_threats(self):
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM threats WHERE threat_level = 'critical' ORDER BY timestamp DESC"
        )
        results = cursor.fetchall()
        conn.close()
        return results
    
    def get_device_threat_count(self, mac):
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM threats WHERE mac = ?", (mac,))
        count = cursor.fetchone()[0]
        conn.close()
        return count
    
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
    
    def clear_old_data(self, days=30):
        conn = self._get_connection()
        cursor = conn.cursor()
        cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
        
        cursor.execute("DELETE FROM events WHERE timestamp < ?", (cutoff_date,))
        cursor.execute("DELETE FROM threats WHERE timestamp < ?", (cutoff_date,))
        
        conn.commit()
        conn.close()
    
    def export_to_csv(self, output_path, table='devices'):
        
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute(f"SELECT * FROM {table}")
        
        columns = [description[0] for description in cursor.description]
        rows = cursor.fetchall()
        
        with open(output_path, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(columns)
            writer.writerows(rows)
        
        conn.close()
    
    def get_connection_string(self):
        return f"sqlite:///{self.db_path}"
