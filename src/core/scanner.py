import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Tuple, Optional
from datetime import datetime
from scapy.all import ARP, Ether, srp
from src.utils.identifier import get_vendor_name

class NetworkScanner:    
    def __init__(self, timeout=2, max_threads=10):
        self.timeout, self.max_threads = timeout, max_threads

        self.service_ports = {22: 'SSH', 23: 'Telnet', 80: 'HTTP', 443: 'HTTPS', 3389: 'RDP', 3306: 'MySQL', 5432: 'PostgreSQL', 5984: 'CouchDB', 6379: 'Redis', 27017: 'MongoDB', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt'}

        self.suspicious_ports = {23: 'Telnet (unencrypted)', 3389: 'RDP (potentially exposed)', 27017: 'MongoDB (often unsecured)', 6379: 'Redis (often unsecured)', 5984: 'CouchDB (often unsecured)'}
    
    def scan_network(self, subnet: str) -> List[Dict]:
        try:
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet), timeout=self.timeout, verbose=False)
            return [{'ip': r.psrc, 'mac': r.hwsrc, 'vendor': get_vendor_name(r.hwsrc), 'scan_time': datetime.now().isoformat()} for _, r in ans]
        except Exception as e:
            print(f"Error scanning network: {e}"); return []
    
    def _check_port(self, ip: str, port: int, timeout: float) -> Tuple[int, bool]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout); return port, (s.connect_ex((ip, port)) == 0)
        except Exception: return port, False

    def scan_ports(self, ip: str, ports: Optional[List[int]] = None, timeout: float = None) -> Dict[int, bool]:
        p, t = ports or list(self.service_ports.keys()), timeout or self.timeout
        with ThreadPoolExecutor(self.max_threads) as ex:
            return dict(f.result() for f in as_completed(ex.submit(self._check_port, ip, pt, t) for pt in p))
    
    def get_service_name(self, port: int) -> str:
        return self.service_ports.get(port, f"Unknown ({port})")
    
    def get_suspicious_ports(self, open_ports_dict: Dict[int, bool]) -> List[Tuple[int, str]]:
        return [(p, self.suspicious_ports[p]) for p, is_open in open_ports_dict.items() if is_open and p in self.suspicious_ports]
    
    def analyze_open_ports(self, open_ports_dict: Dict[int, bool]) -> Dict:
        open_ports = [p for p, o in open_ports_dict.items() if o]
        suspicious = self.get_suspicious_ports(open_ports_dict)
        
        risk = 'low'
        if suspicious and len(open_ports) > 5: risk = 'critical'
        elif suspicious: risk = 'medium'
        elif  len(open_ports) > 5: risk = 'high'
        
        return {
            'open_count': len(open_ports), 'suspicious_count': len(suspicious),
            'open_ports': open_ports, 'suspicious_ports': suspicious, 'risk_level': risk,
            'services': {p: self.get_service_name(p) for p in open_ports}
        }