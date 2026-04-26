import subprocess
import os
from datetime import datetime, timedelta


# Rate limiting for alerts
_alert_history = {}
ALERT_COOLDOWN = 30  # seconds between similar alerts


def send_desktop_alert(title, message):
    """Send desktop notification using notify-send (Linux) or other methods."""
    try:
        # Try using notify-send with stderr redirected to suppress dbus errors
        subprocess.run(
            ['notify-send', title, message, '-u', 'critical', '-t', '5000'],
            check=False,
            timeout=2,
            stderr=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        # notify-send not available or timed out, silently continue
        pass
    except Exception:
        # Any other error, silently continue
        pass


def should_alert(alert_key):
    """Check if enough time has passed since last similar alert."""
    now = datetime.now()
    
    if alert_key not in _alert_history:
        _alert_history[alert_key] = now
        return True
    
    last_alert = _alert_history[alert_key]
    if (now - last_alert).total_seconds() < ALERT_COOLDOWN:
        return False
    
    _alert_history[alert_key] = now
    return True


def trigger_alert(message, alert_type="general"):
    """Display alert in console and attempt desktop notification with rate limiting."""
    # Check if we should rate-limit this alert
    if not should_alert(alert_type):
        return
    
    # Always print to console
    print(f"\033[91m⚠️  ALERT: {message}\033[0m")
    
    # Try to send desktop notification
    send_desktop_alert("Network Analyzer Alert", message)
