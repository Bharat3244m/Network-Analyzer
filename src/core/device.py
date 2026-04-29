from datetime import datetime, timedelta
from typing import Dict, Any

class Device:
    def __init__(self, mac: str, ip: str, vendor: str = "Unknown"):
        self.mac, self.ip, self.vendor, self.churn_count = mac, ip, vendor, 0
        self.first_seen = self.last_seen = datetime.now()
        self.threat_level, self.threats, self.open_ports = "safe", {}, {}
        
    def update_activity(self): self.last_seen = datetime.now()
    
    def add_threat(self, threat_type: str, description: str = ""):
        self.threats[threat_type] = {'description': description, 'timestamp': datetime.now()}
        self._update_threat_level()
    
    def _update_threat_level(self):
        c, n = {'ARP_SPOOFING', 'IP_CONFLICT', 'KNOWN_THREAT'}, len(self.threats)
        self.threat_level = "critical" if any(t in self.threats for t in c) else "warning" if n > 2 else "suspicious" if n else "safe"
    
    def is_suspicious_mac(self) -> bool:
        p = self.mac.split(':')
        if self.mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or len(set(p)) <= 2: return True
        try: return bool(int(p[0], 16) & 1)
        except ValueError: return False
    
    def is_unstable(self) -> bool: return self.churn_count >= 5
    
    def is_old_device(self) -> bool: return (datetime.now() - self.first_seen) >= timedelta(hours=24)
    
    def get_threat_summary(self) -> Dict[str, Any]:
        return {'mac': self.mac, 'ip': self.ip, 'vendor': self.vendor, 'threat_level': self.threat_level, 'threat_count': len(self.threats), 'open_ports': len(self.open_ports), 'last_seen': self.last_seen.isoformat()}
    
    def __repr__(self) -> str: return f"Device({self.ip}, {self.mac}, threats={len(self.threats)})"