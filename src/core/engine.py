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

    def run_scan_cycle(self) -> dict:
        local_subnet = get_local_subnet()
        
        try:
            devices = self.scanner.scan_network(local_subnet)
            self.detector.process_scan(devices)
            self.detector.detect_rogue_dhcp(devices)
            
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