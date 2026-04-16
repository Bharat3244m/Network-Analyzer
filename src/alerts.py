from plyer import notification

def send_notification(title, message):
    try:
        notification.notify(
            title=title,
            message=message,
            app_name="Network Analyzer",
            timeout=10
        )
    except Exception as e:
        print(f"Failed to send notification: {e}")


def trigger_alert(message):
    print(f"\033[91m[ALERT] {message}\033[0m")
    send_notification("Security Alert: Network Analyzer", message)
