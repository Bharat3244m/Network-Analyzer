import socket
import concurrent.futures
from typing import List, Dict, Tuple, Optional
from datetime import datetime
from scapy.all import ARP, Ether, srp
from src.utils.identifier import get_vendor_name

class NetworkScanner:    
    def __init__(self, timeout=2, max_threads=10):
        self.timeout = timeout
        self.max_threads = max_threads
        
        self.service_ports = {
            22: 'SSH', 23: 'Telnet', 80: 'HTTP', 443: 'HTTPS',
            3389: 'RDP', 3306: 'MySQL', 5432: 'PostgreSQL',
            5984: 'CouchDB', 6379: 'Redis', 27017: 'MongoDB',
            8080: 'HTTP-Alt', 8443: 'HTTPS-Alt'
        }
        
        self.suspicious_ports = {
            23: 'Telnet (unencrypted)',
            3389: 'RDP (potentially exposed)',
            27017: 'MongoDB (often unsecured)',
            6379: 'Redis (often unsecured)',
            5984: 'CouchDB (often unsecured)'
        }
    
    def scan_network(self, subnet: str) -> List[Dict]:
        """Scans the subnet using ARP requests."""
        try:
            arp = ARP(pdst=subnet)
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = ether / arp
            
            result = srp(packet, timeout=self.timeout, verbose=False)[0]
            
            devices = []
            for sent, received in result:
                devices.append({
                    'ip': received.psrc,
                    'mac': received.hwsrc,
                    'vendor': get_vendor_name(received.hwsrc),
                    'scan_time': datetime.now().isoformat()
                })
            
            return devices
        
        except Exception as e:
            print(f"Error scanning network: {e}")
            return []
    
    def _check_port(self, ip: str, port: int, timeout: float) -> Tuple[int, bool]:
        """Worker method for thread pool to check a single port."""
        try:
            # Use context manager for automatic socket cleanup
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                result = sock.connect_ex((ip, port))
                return port, (result == 0)
        except Exception:
            return port, False

    def scan_ports(self, ip: str, ports: Optional[List[int]] = None, timeout: float = None) -> Dict[int, bool]:
        """Scans multiple ports concurrently."""
        if ports is None:
            ports = list(self.service_ports.keys())
        
        if timeout is None:
            timeout = self.timeout
        
        open_ports = {}
        
        # Utilize ThreadPoolExecutor to scan ports in parallel
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            future_to_port = {
                executor.submit(self._check_port, ip, port, timeout): port 
                for port in ports
            }
            
            for future in concurrent.futures.as_completed(future_to_port):
                port, is_open = future.result()
                open_ports[port] = is_open
                
        return open_ports
    
    def is_port_open(self, ip: str, port: int, timeout: float = None) -> bool:
        result = self.scan_ports(ip, [port], timeout)
        return result.get(port, False)
    
    def scan_port_range(self, ip: str, start: int, end: int, timeout: float = None) -> Dict[int, bool]:
        ports = list(range(start, end + 1))
        return self.scan_ports(ip, ports, timeout)
    
    def get_service_name(self, port: int) -> str:
        return self.service_ports.get(port, f"Unknown ({port})")
    
    def is_suspicious_port(self, port: int) -> bool:
        return port in self.suspicious_ports
    
    def get_suspicious_ports(self, open_ports_dict: Dict[int, bool]) -> List[Tuple[int, str]]:
        suspicious = []
        for port, is_open in open_ports_dict.items():
            if is_open and self.is_suspicious_port(port):
                reason = self.suspicious_ports.get(port, "Suspicious")
                suspicious.append((port, reason))
        return suspicious
    
    def analyze_open_ports(self, open_ports_dict: Dict[int, bool]) -> Dict:
        open_ports = {p: is_open for p, is_open in open_ports_dict.items() if is_open}
        suspicious = self.get_suspicious_ports(open_ports_dict)
        
        risk_level = 'low'
        if len(open_ports) > 5:
            risk_level = 'high'
        elif suspicious:
            risk_level = 'medium'
        elif suspicious and len(open_ports) > 5:
            risk_level = 'critical'
        
        return {
            'open_count': len(open_ports),
            'suspicious_count': len(suspicious),
            'open_ports': list(open_ports.keys()),
            'suspicious_ports': suspicious,
            'risk_level': risk_level,
            'services': {p: self.get_service_name(p) for p in open_ports.keys()}
        }