from src.core.database import DatabaseManager
from src.core.scanner import NetworkScanner
from src.utils.alerts import trigger_alert
from src.utils.logger import log_event
from src.core.device import Device
import ipaddress
from datetime import datetime


class ThreatDetector:    
    def __init__(self):
        self.device_history = {}  
        self.scan_history = [] 
        self.known_threats = {
            "aa:bb:cc:dd:ee:ff": "Known botnet",
            "de:ad:be:ef:ca:fe": "Known malware",
        }
        self.malicious_ip_ranges = [] 
        self.gateway_ips = ['10.254.200.1', '192.168.1.1', '192.168.0.1']
    
    def process_scan(self, current_devices):
        current_macs = set()
        
        for dev_data in current_devices:
            mac = dev_data['mac']
            ip = dev_data['ip']
            vendor = dev_data.get('vendor', 'Unknown')
            current_macs.add(mac)
            
            if mac not in self.device_history:
                device = Device(mac, ip, vendor)
                self.device_history[mac] = device
                self._alert_new_device(device)
            else:
                device = self.device_history[mac]
                device.update_activity()
                self.detect_threats(device, current_devices)
        
        self.scan_history.append({
            'timestamp': datetime.now(),
            'macs': current_macs,
            'devices': current_devices
        })
        
        if len(self.scan_history) > 10:
            self.scan_history.pop(0)
        
        self.detect_abnormal_activity(current_macs)
        
        return list(self.device_history.values())
    
    def detect_threats(self, device, current_devices):
        self._detect_arp_spoofing(device)
        self._detect_ip_conflict(device, current_devices)
        self._detect_suspicious_mac(device)
        self._detect_known_threats(device)
    
    def _alert_new_device(self, device):
        msg = f"New Device Detected: {device.ip} ({device.mac})"
        trigger_alert(msg)
        log_event('warning', msg)
        DatabaseManager.add_event(device.mac, 'NEW_DEVICE')
    
    def _detect_arp_spoofing(self, device):
        if len(self.scan_history) < 2:
            return
        
        prev_scan = self.scan_history[-2]['devices']
        for prev_dev in prev_scan:
            if prev_dev['mac'] == device.mac and prev_dev['ip'] != device.ip:
                threat = 'ARP_SPOOFING'
                msg = f"⚠️ ARP SPOOFING: MAC {device.mac} changed IP from {prev_dev['ip']} to {device.ip}"
                device.add_threat(threat, msg)
                trigger_alert(msg)
                log_event('critical', msg)
                DatabaseManager.add_event(device.mac, threat)
    
    def _detect_ip_conflict(self, device, current_devices):
        for other_dev in current_devices:
            if other_dev['ip'] == device.ip and other_dev['mac'] != device.mac:
                threat = 'IP_CONFLICT'
                msg = f"⚠️ IP CONFLICT: {device.ip} assigned to both {device.mac} and {other_dev['mac']}"
                device.add_threat(threat, msg)
                trigger_alert(msg)
                log_event('critical', msg)
                DatabaseManager.add_event(device.mac, threat)
    
    def _detect_known_threats(self, device):
        if device.mac.lower() in self.known_threats:
            threat = 'KNOWN_THREAT'
            msg = f"⚠️ KNOWN THREAT: {device.mac} ({device.ip}) - {self.known_threats[device.mac.lower()]}"
            device.add_threat(threat, msg)
            trigger_alert(msg)
            log_event('critical', msg)
            DatabaseManager.add_event(device.mac, threat)
        
        for ip_range in self.malicious_ip_ranges:
            try:
                if ipaddress.ip_address(device.ip) in ipaddress.ip_network(ip_range, strict=False):
                    threat = 'MALICIOUS_IP_RANGE'
                    msg = f"⚠️ IP in malicious range: {device.ip}"
                    device.add_threat(threat, msg)
                    trigger_alert(msg)
                    DatabaseManager.add_event(device.mac, threat)
            except ValueError:
                pass
    
    def _detect_suspicious_services(self, device):
        """Detect suspicious open ports"""
        if device.ip in self.gateway_ips:
            return
        
        try:
            results = NetworkScanner.scan_ports(device.ip, timeout=1)
            device.open_ports = results['open_ports']
            
            suspicious = NetworkScanner.get_suspicious_ports(device.open_ports)
            for service in suspicious:
                threat = f'SUSPICIOUS_PORT_{service["port"]}'
                msg = f"⚠️ {service['service']} on {device.ip} - {service['risk']}"
                device.add_threat(threat, msg)
                trigger_alert(msg)
                DatabaseManager.add_event(device.mac, threat)
            
            if len(device.open_ports) >= 5:
                threat = 'MANY_OPEN_PORTS'
                msg = f"⚠️ {device.ip} has {len(device.open_ports)} open ports"
                device.add_threat(threat, msg)
                trigger_alert(msg)
                DatabaseManager.add_event(device.mac, threat)
        except Exception as e:
            log_event('error', f"Port scan error for {device.ip}: {str(e)}")
    
    def detect_abnormal_activity(self, current_macs):
        if len(self.scan_history) < 2:
            return
        
        prev_macs = self.scan_history[-2]['macs']
        new_devices = current_macs - prev_macs
        disappeared_devices = prev_macs - current_macs
        
        # Rapid device churn
        if len(new_devices) >= 5:
            msg = f"⚠️ DEVICE CHURN: {len(new_devices)} new devices appeared"
            trigger_alert(msg)
            log_event('warning', msg)
        
        if len(disappeared_devices) >= 5:
            msg = f"⚠️ NETWORK ANOMALY: {len(disappeared_devices)} devices disconnected"
            log_event('warning', msg)
        
        # Possible network scan
        if len(new_devices) >= 10 and len(self.scan_history) <= 3:
            msg = f"⚠️ POSSIBLE NETWORK SCAN: {len(new_devices)} new devices"
            trigger_alert(msg)
            log_event('warning', msg)
        
        # Track device stability
        for mac in current_macs:
            if mac not in self.device_history:
                continue
            
            device = self.device_history[mac]
            if mac not in prev_macs:
                device.churn_count += 1
                
                if device.is_unstable():
                    threat = 'UNSTABLE_DEVICE'
                    msg = f"⚠️ UNSTABLE DEVICE: {mac} appeared/disappeared 5+ times"
                    device.add_threat(threat, msg)
                    log_event('warning', msg)
                    DatabaseManager.add_event(mac, threat)
    
    def detect_rogue_dhcp(self, current_devices):
        dhcp_patterns = ['router', 'gateway', 'dhcp', 'micronet', 'actiontec', 'tp-link']
        dhcp_candidates = []
        
        for dev_data in current_devices:
            vendor = dev_data.get('vendor', 'Unknown')
            if any(pattern in vendor.lower() for pattern in dhcp_patterns):
                dhcp_candidates.append({
                    'mac': dev_data['mac'],
                    'ip': dev_data['ip'],
                    'vendor': vendor
                })
        
        if len(dhcp_candidates) > 1:
            ips = [d['ip'] for d in dhcp_candidates]
            msg = f"⚠️ ROGUE DHCP: Multiple servers at {ips}"
            trigger_alert(msg)
            log_event('critical', msg)
            
            for candidate in dhcp_candidates[1:]:
                DatabaseManager.add_event(candidate['mac'], 'ROGUE_DHCP')
    
    def get_threat_summary(self):
        return {
            'total_devices': len(self.device_history),
            'critical_threats': sum(1 for d in self.device_history.values() if d.threat_level == 'critical'),
            'warning_threats': sum(1 for d in self.device_history.values() if d.threat_level == 'warning'),
            'unstable_devices': sum(1 for d in self.device_history.values() if d.is_unstable()),
            'new_devices_24h': sum(1 for d in self.device_history.values() if not d.is_old_device()),
        }
    
    def get_devices_by_threat_level(self, level='critical'):
        return [d for d in self.device_history.values() if d.threat_level == level]
