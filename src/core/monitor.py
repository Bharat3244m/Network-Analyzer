import ipaddress
from datetime import datetime
from src.core.device import Device
from src.utils.alerts import trigger_alert
from src.utils.logger import log_event

class ThreatDetector:    
    def __init__(self, scanner=None):
        self.scanner = scanner  # Inject scanner instance to fix the static method bug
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
        
        # Pre-compute IP to MAC mappings to eliminate O(N^2) lookups later
        ip_to_macs = {}
        for dev in current_devices:
            ip_to_macs.setdefault(dev['ip'], set()).add(dev['mac'])
        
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
                self.detect_threats(device, ip_to_macs)
        
        self.scan_history.append({
            'timestamp': datetime.now(),
            'macs': current_macs,
            'devices': current_devices
        })
        
        if len(self.scan_history) > 10:
            self.scan_history.pop(0)
        
        self.detect_abnormal_activity(current_macs)
        
        return list(self.device_history.values())
    
    def detect_threats(self, device, ip_to_macs):
        self._detect_arp_spoofing(device)
        self._detect_ip_conflict(device, ip_to_macs)
        self._detect_suspicious_mac(device)
        self._detect_known_threats(device)
        # Port scanning is slow; only run if a scanner is provided and needed
        if self.scanner:
            self._detect_suspicious_services(device)
    
    def _alert_new_device(self, device):
        msg = f"New Device Detected: {device.ip} ({device.mac})"
        trigger_alert(msg, alert_type="new_device")
        log_event('warning', msg)
    
    def _detect_suspicious_mac(self, device):
        if device.is_suspicious_mac():
            threat = 'SUSPICIOUS_MAC'
            msg = f"⚠️ SUSPICIOUS MAC: {device.mac} - Invalid or unusual MAC pattern"
            device.add_threat(threat, msg)
            trigger_alert(msg)
            log_event('warning', msg)
    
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
                break # Found the spoof, no need to keep checking older records for this device
    
    def _detect_ip_conflict(self, device, ip_to_macs):
        # O(1) lookup using the pre-computed hash map
        macs_sharing_ip = ip_to_macs.get(device.ip, set())
        if len(macs_sharing_ip) > 1:
            other_macs = macs_sharing_ip - {device.mac}
            threat = 'IP_CONFLICT'
            msg = f"⚠️ IP CONFLICT: {device.ip} assigned to both {device.mac} and {', '.join(other_macs)}"
            device.add_threat(threat, msg)
            trigger_alert(msg)
            log_event('critical', msg)
    
    def _detect_known_threats(self, device):
        if device.mac.lower() in self.known_threats:
            threat = 'KNOWN_THREAT'
            msg = f"⚠️ KNOWN THREAT: {device.mac} ({device.ip}) - {self.known_threats[device.mac.lower()]}"
            device.add_threat(threat, msg)
            trigger_alert(msg)
            log_event('critical', msg)
        
        for ip_range in self.malicious_ip_ranges:
            try:
                if ipaddress.ip_address(device.ip) in ipaddress.ip_network(ip_range, strict=False):
                    threat = 'MALICIOUS_IP_RANGE'
                    msg = f"⚠️ IP in malicious range: {device.ip}"
                    device.add_threat(threat, msg)
                    trigger_alert(msg)
            except ValueError:
                continue
    
    def _detect_suspicious_services(self, device):
        if device.ip in self.gateway_ips:
            return
        
        try:
            # Get the raw dictionary of ports {port_num: is_open_boolean}
            open_ports_dict = self.scanner.scan_ports(device.ip, timeout=1)
            
            # Extract just the open port numbers
            device.open_ports = [port for port, is_open in open_ports_dict.items() if is_open]
            
            suspicious = self.scanner.get_suspicious_ports(open_ports_dict)
            for service in suspicious:
                threat = f'SUSPICIOUS_PORT_{service[0]}'
                msg = f"⚠️ {service[1]} on {device.ip}"
                device.add_threat(threat, msg)
                trigger_alert(msg)
            
            if len(device.open_ports) >= 5:
                threat = 'MANY_OPEN_PORTS'
                msg = f"⚠️ {device.ip} has {len(device.open_ports)} open ports"
                device.add_threat(threat, msg)
                trigger_alert(msg)
        except Exception as e:
            log_event('error', f"Port scan error for {device.ip}: {str(e)}")

    def detect_abnormal_activity(self, current_macs):
        if len(self.scan_history) < 2:
            return
        
        prev_macs = self.scan_history[-2]['macs']
        new_devices = current_macs - prev_macs
        disappeared_devices = prev_macs - current_macs
        
        if len(new_devices) >= 5:
            msg = f"⚠️ DEVICE CHURN: {len(new_devices)} new devices appeared"
            trigger_alert(msg)
            log_event('warning', msg)
        
        if len(disappeared_devices) >= 5:
            msg = f"⚠️ NETWORK ANOMALY: {len(disappeared_devices)} devices disconnected"
            log_event('warning', msg)
        
        if len(new_devices) >= 10 and len(self.scan_history) <= 3:
            msg = f"⚠️ POSSIBLE NETWORK SCAN: {len(new_devices)} new devices"
            trigger_alert(msg)
            log_event('warning', msg)
        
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
        
        # Increased threshold: Only flag if there are 2-5 servers. 
        # If there are 40+, it's just standard campus infrastructure, not a rogue attack.
        if 1 < len(dhcp_candidates) < 10:
            ips = [d['ip'] for d in dhcp_candidates]
            msg = f"⚠️ ROGUE DHCP: Multiple servers at {ips}"
            trigger_alert(msg)
            log_event('critical', msg)
            
            for candidate in dhcp_candidates[1:]:
                if candidate['mac'] in self.device_history:
                    self.device_history[candidate['mac']].add_threat('ROGUE_DHCP', msg)
    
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