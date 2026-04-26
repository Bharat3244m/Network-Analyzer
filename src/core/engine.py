from datetime import datetime
from src.core.scanner import NetworkScanner
from src.core.monitor import ThreatDetector
from src.database.manager import DatabaseManager
from src.config import config
from src.utils.alerts import trigger_alert
from src.utils.logger import log_event
from src.utils.utils import get_local_ip, get_local_subnet

class AnalysisEngine:
    def __init__(self, db_manager: DatabaseManager = None):
        self.db = db_manager
        
        # Initialize the scanner using centralized config
        self.scanner = NetworkScanner(timeout=config.SCAN_TIMEOUT, max_threads=config.MAX_THREADS)
        
        # Inject the scanner into the ThreatDetector so it can utilize multithreaded port scanning
        # Note: We use 'self.detector' to match the Streamlit app.py script provided earlier
        self.detector = ThreatDetector(scanner=self.scanner)

    def run_scan_cycle(self) -> dict:
        """
        Executes a complete cycle: network scan -> threat analysis -> database sync.
        Returns a dictionary with the results for the Streamlit UI.
        """
        local_subnet = get_local_subnet()
        
        try:
            # 1. Perform ARP Network Scan
            devices = self.scanner.scan_network(local_subnet)
            
            # 2. Process devices through Threat Analysis
            self.detector.process_scan(devices)
            self.detector.detect_rogue_dhcp(devices)
            
            # 3. Bulk Sync to Database (O(1) transaction)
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
            
            # Return safe fallback data so the UI doesn't crash
            return {
                "success": False,
                "error": error_msg,
                "devices": [],
                "device_count": 0,
                "timestamp": datetime.now()
            }