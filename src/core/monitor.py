import ipaddress
from datetime import datetime
from src.core.device import Device
from src.utils.alerts import trigger_alert
from src.utils.logger import log_event

class ThreatDetector:    
    def __init__(self, scanner=None):
        self.scanner = scanner  
        self.device_history, self.scan_history, self.malicious_ip_ranges = {}, [], []
        self.known_threats = {"aa:bb:cc:dd:ee:ff": "Known botnet", "de:ad:be:ef:ca:fe": "Known malware"}
        self.gateway_ips = ['10.254.200.1', '192.168.1.1', '192.168.0.1']
    
    def process_scan(self, current_devices, scan_ports=False):
        current_macs, ip_to_macs = set(), {}
        for d in current_devices:
            ip_to_macs.setdefault(d['ip'], set()).add(d['mac'])
        
        for d in current_devices:
            mac, ip, vendor = d['mac'], d['ip'], d.get('vendor', 'Unknown')
            current_macs.add(mac)
            
            if mac not in self.device_history:
                dev = self.device_history[mac] = Device(mac, ip, vendor)
                self._alert_new_device(dev)
            else:
                dev = self.device_history[mac]
                dev.update_activity()
                self.detect_threats(dev, ip_to_macs, scan_ports)
        
        self.scan_history.append({'timestamp': datetime.now(), 'macs': current_macs, 'devices': current_devices})
        if len(self.scan_history) > 10: self.scan_history.pop(0)
        
        self.detect_abnormal_activity(current_macs)
        return list(self.device_history.values())
    
    def detect_threats(self, device, ip_to_macs, scan_ports=False):
        self._detect_arp_spoofing(device, ip_to_macs)
        self._detect_suspicious_mac(device)
        self._detect_known_threats(device)
        if self.scanner and scan_ports: self._detect_suspicious_services(device)
    
    def _alert_new_device(self, device):
        msg = f"New Device Detected: {device.ip} ({device.mac})"
        trigger_alert(msg, alert_type="new_device"); log_event('warning', msg)
    
    def _detect_suspicious_mac(self, device):
        if device.is_suspicious_mac():
            msg = f"SUSPICIOUS MAC: {device.mac} - Invalid or unusual MAC pattern"
            device.add_threat('SUSPICIOUS_MAC', msg); trigger_alert(msg); log_event('warning', msg)
    
    def _detect_arp_spoofing(self, device, ip_to_macs):
        others = ip_to_macs.get(device.ip, set()) - {device.mac}
        if others:
            msg = f"IP CONFLICT: {device.ip} assigned to both {device.mac} and {', '.join(others)}"
            device.add_threat('IP_CONFLICT', msg); trigger_alert(msg); log_event('critical', msg)
        
        if len(self.scan_history) > 1:
            for p in self.scan_history[-2]['devices']:
                if p['ip'] == device.ip and p['mac'] != device.mac:
                    msg = f"ARP SPOOFING: IP {device.ip} changed from MAC {p['mac']} to {device.mac}"
                    device.add_threat('ARP_SPOOFING', msg); trigger_alert(msg); log_event('critical', msg)
                    break

    
    def _detect_known_threats(self, device):
        mac_l = device.mac.lower()
        if mac_l in self.known_threats:
            msg = f"KNOWN THREAT: {device.mac} ({device.ip}) - {self.known_threats[mac_l]}"
            device.add_threat('KNOWN_THREAT', msg); trigger_alert(msg); log_event('critical', msg)
        
        for r in self.malicious_ip_ranges:
            try:
                if ipaddress.ip_address(device.ip) in ipaddress.ip_network(r, strict=False):
                    msg = f"IP in malicious range: {device.ip}"
                    device.add_threat('MALICIOUS_IP_RANGE', msg); trigger_alert(msg)
            except ValueError: continue
    
    def _detect_suspicious_services(self, device):
        if device.ip in self.gateway_ips: return
        try:
            ports = self.scanner.scan_ports(device.ip, timeout=1)
            device.open_ports = [p for p, is_open in ports.items() if is_open]
            
            for s_port, desc in self.scanner.get_suspicious_ports(ports):
                msg = f"{desc} on {device.ip}"
                device.add_threat(f'SUSPICIOUS_PORT_{s_port}', msg); trigger_alert(msg)
            
            if len(device.open_ports) >= 5:
                msg = f"{device.ip} has {len(device.open_ports)} open ports"
                device.add_threat('MANY_OPEN_PORTS', msg); trigger_alert(msg)
        except Exception as e:
            log_event('error', f"Port scan error for {device.ip}: {e}")

    def detect_abnormal_activity(self, current_macs):
        if len(self.scan_history) < 2: return
        
        prev_macs = self.scan_history[-2]['macs']
        new_devs, lost_devs = current_macs - prev_macs, prev_macs - current_macs
        
        if len(new_devs) >= 5:
            msg = f"DEVICE CHURN: {len(new_devs)} new devices appeared"
            trigger_alert(msg); log_event('warning', msg)
        if len(lost_devs) >= 5:
            log_event('warning', f"NETWORK ANOMALY: {len(lost_devs)} devices disconnected")
        if len(new_devs) >= 10 and len(self.scan_history) <= 3:
            msg = f"POSSIBLE NETWORK SCAN: {len(new_devs)} new devices"
            trigger_alert(msg); log_event('warning', msg)
        
        for mac in new_devs:
            if mac in self.device_history:
                dev = self.device_history[mac]
                dev.churn_count += 1
                if dev.is_unstable():
                    msg = f"UNSTABLE DEVICE: {mac} appeared/disappeared 5+ times"
                    dev.add_threat('UNSTABLE_DEVICE', msg); log_event('warning', msg)
    
    
    def get_threat_summary(self):
        vals = self.device_history.values()
        return {
            'total_devices': len(vals),
            'critical_threats': sum(1 for d in vals if d.threat_level == 'critical'),
            'warning_threats': sum(1 for d in vals if d.threat_level == 'warning'),
            'unstable_devices': sum(1 for d in vals if d.is_unstable()),
            'new_devices_24h': sum(1 for d in vals if not d.is_old_device()),
        }
    
    def get_devices_by_threat_level(self, level='critical'):
        return [d for d in self.device_history.values() if d.threat_level == level]