import time
import os
import sys
from src.database.database import init_db, update_device
from src.core.scanner import scan_network
from src.core.identifier import get_hostname
from src.core.monitor import analyze_changes
from src.ui import display_status
from src.utils import get_local_subnet
from src.logger import log_event

def main():
    if os.name != 'nt' and os.geteuid() != 0:
        print("\033[91m[!] Error: This script must be run with sudo to perform ARP scans.\033[0m")
        sys.exit(1)

    # 2. Setup environment
    os.makedirs('data', exist_ok=True)
    os.makedirs('logs', exist_ok=True)
    
    init_db()
    subnet = get_local_subnet()
    
    log_event('info', f"System initialized. Monitoring subnet: {subnet}")
    print(f"--- Starting Network Analyzer on {subnet} ---")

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
            print("\n[!] Shutdown signal received. Closing database connections.")
            log_event('info', "System shut down by user.")
            break
        except Exception as e:
            log_event('error', f"Unexpected runtime error: {str(e)}")
            print(f"Critial Error: {e}")
            time.sleep(5) # Prevent rapid-fire looping on error

if __name__ == "__main__":
    main()