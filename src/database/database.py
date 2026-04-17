import sqlite3
from datetime import datetime

DB_PATH = "data/devices.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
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
                    timestamp TEXT)''')
    conn.commit()
    conn.close()

def update_device(mac, ip, hostname):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    now = datetime.now().isoformat()
    cursor.execute("SELECT mac FROM devices WHERE mac=?", (mac,))
    if cursor.fetchone():
        cursor.execute("UPDATE devices SET ip=?, last_seen=? WHERE mac=?", (ip, now, mac))
    else:
        cursor.execute("INSERT INTO devices VALUES (?, ?, ?, ?, ?, ?)", 
                       (mac, ip, hostname, now, now, 'unknown'))
    conn.commit()
    conn.close()

def get_all_devices():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM devices")
    data = cursor.fetchall()
    conn.close()
    return data