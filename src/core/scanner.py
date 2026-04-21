import socket
from typing import List, Dict, Tuple, Optional
from datetime import datetime
from scapy.all import ARP, Ether, srp
from src.utils.identifier import get_vendor_name


class NetworkScanner:    
    def __init__(self, timeout=2, max_threads=10):
        self.timeout = timeout
        self.max_threads = max_threads
        self.scan_history = []
        self.last_scan_time = None
        self.last_scan_results = None
        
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

        try:
            arp = ARP(pdst=subnet)
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = ether / arp
            
            result = srp(packet, timeout=self.timeout, verbose=False)[0]
            
            devices = []
            for sent, received in result:
                ip = received.psrc
                mac = received.hwsrc
                vendor = get_vendor_name(mac)
                
                device = {
                    'ip': ip,
                    'mac': mac,
                    'vendor': vendor,
                    'scan_time': datetime.now().isoformat()
                }
                devices.append(device)
            
            self.last_scan_time = datetime.now()
            self.last_scan_results = devices
            self.scan_history.append({
                'timestamp': self.last_scan_time.isoformat(),
                'subnet': subnet,
                'device_count': len(devices),
                'devices': devices
            })
            
            return devices
        
        except Exception as e:
            print(f"Error scanning network: {e}")
            return []
    
    def rescan_network(self, subnet: str, force=False) -> List[Dict]:
        if not force and self.last_scan_time:
            elapsed = (datetime.now() - self.last_scan_time).total_seconds()
            if elapsed < 30: 
                return self.last_scan_results
        
        return self.scan_network(subnet)
    
    def scan_ports(self, ip: str, ports: Optional[List[int]] = None, timeout: float = None) -> Dict[int, bool]:
        if ports is None:
            ports = [22, 23, 80, 443, 3306, 3389, 5432, 5984, 6379, 27017, 8080, 8443]
        
        if timeout is None:
            timeout = self.timeout
        
        open_ports = {}
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((ip, port))
                open_ports[port] = (result == 0)
                sock.close()
            except Exception:
                open_ports[port] = False
        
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
    
    def get_scan_history(self, limit: int = 10) -> List[Dict]:
        return self.scan_history[-limit:]
    
    def get_device_scan_count(self, ip: str) -> int:
        count = 0
        for scan in self.scan_history:
            for device in scan['devices']:
                if device['ip'] == ip:
                    count += 1
        return count
    
    def get_last_scan_time(self) -> Optional[datetime]:
        return self.last_scan_time
    
    def get_scan_statistics(self) -> Dict:
        total_scans = len(self.scan_history)
        total_devices_scanned = sum(s['device_count'] for s in self.scan_history)
        
        unique_ips = set()
        for scan in self.scan_history:
            for device in scan['devices']:
                unique_ips.add(device['ip'])
        
        return {
            'total_scans': total_scans,
            'unique_devices': len(unique_ips),
            'total_devices_scanned': total_devices_scanned,
            'avg_devices_per_scan': total_devices_scanned // total_scans if total_scans > 0 else 0,
            'last_scan_time': self.last_scan_time.isoformat() if self.last_scan_time else None
        }
    
    def add_service_port(self, port: int, service: str):
        self.service_ports[port] = service
    
    def add_suspicious_port(self, port: int, reason: str):
        self.suspicious_ports[port] = reason
    
    def get_all_suspicious_ports(self) -> Dict[int, str]:
        return self.suspicious_ports.copy()
    
    def clear_history(self):
        self.scan_history = []
        self.last_scan_time = None
        self.last_scan_results = None
