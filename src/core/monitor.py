from src.database.database import get_all_devices
from src.alerts import trigger_alert
from src.logger import log_event


def analyze_changes(current_scan):
    known_devices = {d[0]: d for d in get_all_devices()}

    for dev in current_scan:
        mac = dev['mac']
        ip = dev['ip']

        if mac not in known_devices:
            msg = f"New Device Detected: {ip} ({mac})"
            trigger_alert(msg)
            log_event('warning', msg)
        else:
            log_event('info', f"Device Active: {ip} ({mac})")
