import socket


def get_local_ip():

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    except Exception:
        local_ip = "127.0.0.1"
    finally:
        s.close()
    return local_ip


def get_local_subnet():

    local_ip = get_local_ip()

    if local_ip == "127.0.0.1":
        return "127.0.0.1/24"
    
    ip_parts = local_ip.split('.')
    subnet = ".".join(ip_parts[:-1]) + ".0/24"
    return subnet
