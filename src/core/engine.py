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
        self.last_devices = {}
        self.is_first_scan = True

    def run_scan_cycle(self, full_scan=False) -> dict:
        try:
            sub = get_local_subnet()
            devs = self.scanner.scan_network(sub) if full_scan or self.is_first_scan else self._incremental_scan(sub)
            self.is_first_scan = False
            
            self.detector.process_scan(devs, scan_ports=False)
            self.last_devices = {d['mac'].lower(): d for d in devs}
            
            if self.db and devs:
                self.db.bulk_sync_devices(devs, self.detector.device_history)
            
            log_event('info', f"Scan cycle completed: {len(devs)} devices found.")
            return {'success': True, 'devices': devs, 'device_count': len(devs), 'threat_summary': self.detector.get_threat_summary(), 'timestamp': datetime.now()}
            
        except Exception as e:
            log_event('error', err := f"Scan engine error: {e}")
            return {'success': False, 'error': err, 'devices': [], 'device_count': 0, 'timestamp': datetime.now()}
    
    def _incremental_scan(self, subnet: str) -> list:
        return self.scanner.scan_network(subnet)
