import os
import subprocess
from datetime import datetime

_alert_history, ALERT_COOLDOWN = {}, 30

def send_desktop_alert(title, message):
    try:
        sudo_user = os.environ.get('SUDO_USER')
        if not sudo_user:
            subprocess.run(['notify-send', title, message, '-u', 'critical', '-t', '5000'], 
                          timeout=2, capture_output=True)
        subprocess.run(['sudo', '-u', sudo_user, 'DISPLAY=:0', 'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus', 
                        'notify-send', title, message, '-u', 'critical', '-t', '5000'],
                       timeout=2, capture_output=True)
    except Exception as e:
        pass

def should_alert(alert_key):
    now = datetime.now()
    if alert_key in _alert_history and (now - _alert_history[alert_key]).total_seconds() < ALERT_COOLDOWN: return False
    _alert_history[alert_key] = now; return True

def trigger_alert(message, alert_type="general"):
    if should_alert(alert_type):
        print(f"\033[91m⚠️  ALERT: {message}\033[0m")
        send_desktop_alert("Network Analyzer Alert", message)

