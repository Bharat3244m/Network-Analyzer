import time
import os
from database import init_db, update_device
from src.core.scanner import scan_network
from src.core.identifier import get_hostname
from src.core.monitor import analyze_changes
from ui import display_status
from utils import get_local_subnet

def main():
    os.makedirs('data', exist_ok=True)
    os.makedirs('logs', exist_ok=True)
    
    init_db()
    subnet = get_local_subnet()
    print(f"Starting monitor on {subnet}...")

    while True:
        try:
            current_devices = scan_network(subnet)
            
            for dev in current_devices:
                dev['hostname'] = get_hostname(dev['ip'])
                update_device(dev['mac'], dev['ip'], dev['hostname'])
            
            analyze_changes(current_devices)
            display_status(current_devices)
            
            time.sleep(30)
        except KeyboardInterrupt:
            print("\nShutting down.")
            break

if __name__ == "__main__":
    main()