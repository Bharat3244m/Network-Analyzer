import socket

def get_local_ip() -> str:
    """Gets the local IP address and caches it for future calls."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Doesn't need to actually connect to the internet, just needs a routable address
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    except Exception:
        local_ip = "127.0.0.1"
    finally:
        s.close()
    return local_ip

def get_local_subnet() -> str:
    """Derives the /24 subnet from the local IP."""
    local_ip = get_local_ip()
    if local_ip == "127.0.0.1":
        return "127.0.0.1/24"
    
    ip_parts = local_ip.split('.')
    return ".".join(ip_parts[:-1]) + ".0/24"