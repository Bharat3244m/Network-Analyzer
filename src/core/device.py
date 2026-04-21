from datetime import datetime, timedelta


class Device:
    
    def __init__(self, mac, ip, vendor="Unknown"):
        self.mac = mac
        self.ip = ip
        self.vendor = vendor
        self.first_seen = datetime.now()
        self.last_seen = datetime.now()
        self.threat_level = "normal"  
        self.threats = []  
        self.churn_count = 0  
        self.open_ports = {}
        
    def update_activity(self):
        self.last_seen = datetime.now()
    
    def add_threat(self, threat_type, description=""):
        self.threats.append({
            'type': threat_type,
            'description': description,
            'timestamp': datetime.now()
        })
        self._update_threat_level()
    
    def _update_threat_level(self):
        critical_threats = [t for t in self.threats 
                          if t['type'] in ['ARP_SPOOFING', 'IP_CONFLICT', 'KNOWN_THREAT']]
        
        if critical_threats:
            self.threat_level = "critical"
        elif len(self.threats) >= 3:
            self.threat_level = "warning"
        else:
            self.threat_level = "normal"
    
    def is_suspicious_mac(self):
        parts = self.mac.split(':')
        
        if self.mac == "00:00:00:00:00:00":
            return True
        
        if self.mac == "ff:ff:ff:ff:ff:ff":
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
    
    def is_unstable(self):
        return self.churn_count >= 5
    
    def is_old_device(self):
        return datetime.now() - self.first_seen >= timedelta(hours=24)
    
    def get_threat_summary(self):
        return {
            'mac': self.mac,
            'ip': self.ip,
            'vendor': self.vendor,
            'threat_level': self.threat_level,
            'threat_count': len(self.threats),
            'open_ports': len(self.open_ports),
            'last_seen': self.last_seen.isoformat(),
        }
    
    def __repr__(self):
        return f"Device({self.ip}, {self.mac}, threats={len(self.threats)})"
