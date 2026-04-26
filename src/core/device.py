from datetime import datetime, timedelta
from typing import Dict, Any

class Device:
    def __init__(self, mac: str, ip: str, vendor: str = "Unknown"):
        self.mac = mac
        self.ip = ip
        self.vendor = vendor
        self.first_seen = datetime.now()
        self.last_seen = datetime.now()
        
        # Changed default from 'normal' to 'safe' to match your Streamlit UI logic
        self.threat_level = "safe"  
        
        # O(1) Dictionary prevents memory leaks from duplicate threats stacking every scan cycle
        self.threats: Dict[str, Dict[str, Any]] = {}  
        
        self.churn_count = 0  
        self.open_ports = {}
        
    def update_activity(self):
        self.last_seen = datetime.now()
    
    def add_threat(self, threat_type: str, description: str = ""):
        """Adds or updates a threat. Overwrites existing types to prevent unbounded growth."""
        self.threats[threat_type] = {
            'type': threat_type,
            'description': description,
            'timestamp': datetime.now()
        }
        self._update_threat_level()
    
    def _update_threat_level(self):
        # Set lookup is O(1) and faster than list iteration
        critical_types = {'ARP_SPOOFING', 'IP_CONFLICT', 'KNOWN_THREAT'}
        
        if any(t in self.threats for t in critical_types):
            self.threat_level = "critical"
        elif len(self.threats) >= 3:
            self.threat_level = "warning"
        elif len(self.threats) > 0:
            self.threat_level = "suspicious"
        else:
            self.threat_level = "safe"
    
    def is_suspicious_mac(self) -> bool:
        parts = self.mac.split(':')
        
        if self.mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return True
        
        try:
            first_octet = int(parts[0], 16)
            if first_octet & 1 and self.mac != "ff:ff:ff:ff:ff:ff":
                return True
        except ValueError:
            pass
        
        if len(set(parts)) <= 2:
            return True
        
        return False
    
    def is_unstable(self) -> bool:
        return self.churn_count >= 5
    
    def is_old_device(self) -> bool:
        return datetime.now() - self.first_seen >= timedelta(hours=24)
    
    def get_threat_summary(self) -> Dict[str, Any]:
        return {
            'mac': self.mac,
            'ip': self.ip,
            'vendor': self.vendor,
            'threat_level': self.threat_level,
            'threat_count': len(self.threats),
            'open_ports': len(self.open_ports),
            'last_seen': self.last_seen.isoformat(),
        }
    
    def __repr__(self) -> str:
        return f"Device({self.ip}, {self.mac}, threats={len(self.threats)})"