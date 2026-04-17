import socket

def get_hostname(ip_address):
    try:
        # socket.gethostbyaddr() returns (hostname, aliaslist, ipaddrlist)
        hostname_tuple = socket.gethostbyaddr(ip_address)
        hostname = hostname_tuple[0]  # Get the first element (the hostname string)
        return hostname if hostname else "Unknown"
    except socket.herror as e:
        print(f"  [DNS] No reverse DNS entry for {ip_address}")
        return "Unknown"
    except socket.gaierror as e:
        print(f"  [DNS] Cannot resolve: {e}")
        return "Unknown"
    except Exception as e:
        print(f"  [Error] {e}")
        return "Unknown"

# Test different IPs
test_ips = [
    "10.254.200.207",
    "10.254.200.1",
    "8.8.8.8",  # Google DNS
    "1.1.1.1",  # Cloudflare DNS
]

print("Testing Reverse DNS Lookup:\n")
for ip in test_ips:
    result = get_hostname(ip)
    print(f"{ip:15} -> {result}")