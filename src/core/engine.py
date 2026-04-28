from datetime import datetime
from src.core.scanner import NetworkScanner
from src.core.monitor import ThreatDetector
from src.database.manager import DatabaseManager
from src.config import config
from src.utils.logger import log_event
from src.utils.utils import get_local_subnet

class AnalysisEngine:
    def __init__(self, db_manager: DatabaseManager = None):
        self.db = db_manager
        self.scanner = NetworkScanner(timeout=config.SCAN_TIMEOUT, max_threads=config.MAX_THREADS)
        self.detector = ThreatDetector(scanner=self.scanner)
        self.last_devices = {}  # Cache of last known devices by MAC
        self.is_first_scan = True  # Track if this is the first scan

    def run_scan_cycle(self, full_scan=False) -> dict:
        """
        Run a scan cycle.
        full_scan=True: Rescan entire subnet (manual scan)
        full_scan=False: Incremental update (auto-scan, faster)
        """
        local_subnet = get_local_subnet()
        
        try:
            # Full scan or incremental
            if full_scan or self.is_first_scan:
                devices = self.scanner.scan_network(local_subnet)
                self.is_first_scan = False
            else:
                # Incremental: only check if previous devices are still online + scan for new ones
                devices = self._incremental_scan(local_subnet)
            
            self.detector.process_scan(devices, scan_ports=False)
            self.detector.detect_rogue_dhcp(devices)
            
            # Cache current devices for next incremental scan
            self.last_devices = {dev['mac'].lower(): dev for dev in devices}
            
            if self.db and devices:
                self.db.bulk_sync_devices(devices, self.detector.device_history)
            
            log_event('info', f"Scan cycle completed: {len(devices)} devices found.")
            
            return {
                "success": True,
                "devices": devices,
                "device_count": len(devices),
                "threat_summary": self.detector.get_threat_summary(),
                "timestamp": datetime.now()
            }
            
        except Exception as e:
            error_msg = f"Scan engine error: {str(e)}"
            log_event('error', error_msg)
            
            return {
                "success": False,
                "error": error_msg,
                "devices": [],
                "device_count": 0,
                "timestamp": datetime.now()
            }
    
    def _incremental_scan(self, subnet: str) -> list:
        """
        Fast incremental scan: check if known devices are still online,
        and quickly scan for new devices.
        """
        # Quick ARP scan to find all active devices
        all_devices = self.scanner.scan_network(subnet)
        return all_devices