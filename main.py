import time
import os
import sys
from src.database.database import init_db, update_device
from src.core.scanner import scan_network
from src.utils.identifier import get_vendor_name
from src.core.monitor import analyze_changes
from src.utils.ui import display_status
from src.utils.utils import get_local_subnet
from src.utils.logger import log_event

def main():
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
                vendor = get_vendor_name(dev['mac'])
                dev['vendor'] = vendor 
                update_device(dev['mac'], dev['ip'], dev['vendor'])
            
            analyze_changes(current_devices)
            display_status(current_devices)
            time.sleep(10)
            
        except KeyboardInterrupt:
            print("\n[!] Shutdown signal received. Closing database connections.")
            log_event('info', "System shut down by user.")
            break
        except Exception as e:
            log_event('error', f"Unexpected runtime error: {str(e)}")
            print(f"Critial Error: {e}")
            time.sleep(5) 

if __name__ == "__main__":
    main()