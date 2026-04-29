import socket

def get_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80)); return s.getsockname()[0]
    except Exception: return "127.0.0.1"

def get_local_subnet() -> str:
    ip = get_local_ip()
    return "127.0.0.1/24" if ip == "127.0.0.1" else f"{ip.rsplit('.', 1)[0]}.0/24"

