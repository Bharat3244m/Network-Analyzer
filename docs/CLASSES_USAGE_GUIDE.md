# Using OOP Classes for Database & Scanner

This guide shows how to use the new `DatabaseManager` and `NetworkScanner` classes alongside `Device` and `ThreatDetector`.

## Architecture Overview

```
Application Layer
    ↓
Monitor (analyze_changes)
    ↓
ThreatDetector ─────→ Device
    ↓                   ↓
NetworkScanner ← ─ ─ ─ ┘
DatabaseManager (persistence)
```

## 1. DatabaseManager Class

Encapsulates all database operations for devices, events, and threats.

### Basic Usage

```python
from src.models import DatabaseManager

# Initialize
db = DatabaseManager("data/devices.db")

# Add a device
db.add_device(mac="6c:5a:b0:c0:3f:de", ip="10.254.200.63", vendor="Huawei")

# Update device info
db.update_device(mac="6c:5a:b0:c0:3f:de", ip="10.254.200.100")

# Get device
device = db.get_device("6c:5a:b0:c0:3f:de")
print(device)
# ('6c:5a:b0:c0:3f:de', '10.254.200.100', 'Huawei', '2026-04-20T...', '2026-04-20T...', 'online')
```

### Event Logging

```python
# Log an event
db.add_event(
    mac="6c:5a:b0:c0:3f:de",
    event_type="DEVICE_DISCOVERED",
    description="New device found on network"
)

# Get events for device
events = db.get_events(mac="6c:5a:b0:c0:3f:de", limit=10)

# Get events by type
new_devices = db.get_events_by_type("DEVICE_DISCOVERED", limit=50)
```

### Threat Management

```python
# Record a threat
db.add_threat(
    mac="6c:5a:b0:c0:3f:de",
    threat_type="SUSPICIOUS_MAC",
    description="MAC shows low entropy pattern",
    threat_level="warning"
)

# Get threats
threats = db.get_threats(mac="6c:5a:b0:c0:3f:de")

# Get critical threats
critical = db.get_critical_threats()

# Count threats for device
threat_count = db.get_device_threat_count("6c:5a:b0:c0:3f:de")
```

### Statistics & Reporting

```python
# Get overall statistics
stats = db.get_statistics()
print(stats)
# {
#     'total_devices': 45,
#     'online_devices': 38,
#     'total_events': 234,
#     'total_threats': 12,
#     'critical_threats': 2
# }

# Export data
db.export_to_csv("report_devices.csv", table='devices')
db.export_to_csv("report_events.csv", table='events')
db.export_to_csv("report_threats.csv", table='threats')

# Clean old data (older than 30 days)
db.clear_old_data(days=30)
```

## 2. NetworkScanner Class

Encapsulates all scanning operations (ARP, TCP, port scanning).

### Basic Usage

```python
from src.models import NetworkScanner

# Initialize
scanner = NetworkScanner(timeout=2)

# Scan network
devices = scanner.scan_network("10.254.200.0/24")
print(devices)
# [
#     {
#         'ip': '10.254.200.1',
#         'mac': 'aa:bb:cc:dd:ee:ff',
#         'vendor': 'Huawei',
#         'hostname': '_gateway',
#         'raw_vendor': 'Huawei',
#         'scan_time': '2026-04-20T10:30:45.123456'
#     },
#     ...
# ]
```

### Port Scanning

```python
# Scan common ports on specific IP
open_ports = scanner.scan_ports("10.254.200.1")
print(open_ports)
# {22: False, 23: False, 80: True, 443: True, 3306: False, ...}

# Scan specific ports
ports_to_check = [22, 80, 443, 3389, 27017]
results = scanner.scan_ports("10.254.200.1", ports=ports_to_check)

# Scan port range
range_results = scanner.scan_port_range("10.254.200.1", start=1000, end=2000)

# Check single port
is_open = scanner.is_port_open("10.254.200.1", port=22)
```

### Port Analysis

```python
# Get suspicious ports from scan results
open_ports = scanner.scan_ports("10.254.200.1")
suspicious = scanner.get_suspicious_ports(open_ports)
print(suspicious)
# [(3389, 'RDP (potentially exposed)'), (27017, 'MongoDB (often unsecured)')]

# Analyze all open ports
analysis = scanner.analyze_open_ports(open_ports)
print(analysis)
# {
#     'open_count': 4,
#     'suspicious_count': 2,
#     'open_ports': [80, 443, 3389, 27017],
#     'suspicious_ports': [(3389, 'RDP...'), (27017, 'MongoDB...')],
#     'risk_level': 'high',
#     'services': {80: 'HTTP', 443: 'HTTPS', ...}
# }

# Get service name
service = scanner.get_service_name(3389)
print(service)  # 'RDP'
```

### Custom Configuration

```python
# Add custom service mapping
scanner.add_service_port(5555, 'CustomApp')

# Mark custom port as suspicious
scanner.add_suspicious_port(5555, 'Custom dangerous service')

# Set custom timeout
scanner.set_timeout(5)

# Get all suspicious ports
suspicious_list = scanner.get_all_suspicious_ports()
```

### Scanning History

```python
# Get scan history
history = scanner.get_scan_history(limit=10)

# Get device scan count
count = scanner.get_device_scan_count("10.254.200.1")

# Get scanning statistics
stats = scanner.get_scan_statistics()
print(stats)
# {
#     'total_scans': 50,
#     'unique_devices': 38,
#     'total_devices_scanned': 1900,
#     'avg_devices_per_scan': 38,
#     'last_scan_time': '2026-04-20T10:35:12...'
# }

# Get last scan time
last_scan = scanner.get_last_scan_time()
```

## 3. Integration with ThreatDetector

Using all classes together:

```python
from src.models import Device, ThreatDetector, DatabaseManager, NetworkScanner

# Initialize all
scanner = NetworkScanner(timeout=2)
detector = ThreatDetector()
db = DatabaseManager()

# Scan network
devices = scanner.scan_network("10.254.200.0/24")

# Process with threat detector
threat_devices = detector.process_scan(devices)

# Store in database
for device in threat_devices:
    db.add_device(device.mac, device.ip, device.vendor)
    
    # Log events for each threat
    for threat in device.threats:
        db.add_threat(
            mac=device.mac,
            threat_type=threat['type'],
            description=threat['description'],
            threat_level=device.threat_level
        )

# Get statistics
db_stats = db.get_statistics()
scan_stats = scanner.get_scan_statistics()
threat_summary = detector.get_threat_summary()

print(f"Devices: {db_stats['online_devices']} online")
print(f"Threats: {db_stats['critical_threats']} critical")
print(f"Scans: {scan_stats['total_scans']} total")
```

## 4. Complete Monitoring Loop

Full example integrating everything:

```python
from src.models import NetworkScanner, ThreatDetector, DatabaseManager

def monitor_network(subnet="10.254.200.0/24", interval=60):
    scanner = NetworkScanner(timeout=2)
    detector = ThreatDetector()
    db = DatabaseManager()
    
    while True:
        # Scan network
        devices = scanner.scan_network(subnet)
        print(f"[*] Found {len(devices)} devices")
        
        # Detect threats
        threat_devices = detector.process_scan(devices)
        
        # Update database
        for device in threat_devices:
            db.update_device(device.mac, device.ip, device.vendor)
            
            if device.threats:
                db.add_threat(
                    mac=device.mac,
                    threat_type=device.threat_level,
                    description=f"{len(device.threats)} threats detected",
                    threat_level=device.threat_level
                )
                print(f"[!] Alert: {device.vendor} at {device.ip} - {device.threat_level}")
        
        # Report
        stats = db.get_statistics()
        print(f"[+] Stats: {stats['online_devices']} devices, {stats['critical_threats']} critical threats\n")
        
        # Sleep before next scan
        import time
        time.sleep(interval)

# Run monitoring
if __name__ == "__main__":
    monitor_network()
```

## 5. Comparison: Procedural vs OOP

### Before (Procedural)
```python
from src.core.scanner import scan_network, scan_ports
from src.database.database import update_device

devices = scan_network("10.254.200.0/24")
for dev in devices:
    open_ports = scan_ports(dev['ip'])
    update_device(dev['mac'], dev['ip'], dev['vendor'])
```

### After (OOP)
```python
from src.models import NetworkScanner, DatabaseManager

scanner = NetworkScanner()
db = DatabaseManager()

devices = scanner.scan_network("10.254.200.0/24")
for dev in devices:
    open_ports = scanner.scan_ports(dev['ip'])
    db.update_device(dev['mac'], dev['ip'], dev['vendor'])
```

## Benefits of OOP Classes

| Feature | Procedural | OOP |
|---------|-----------|-----|
| State Management | Global variables | Instance variables |
| Testability | Harder to mock | Easy to mock/test |
| Extensibility | Modify source files | Subclass and override |
| Reusability | Copy/paste functions | Import and use |
| Configuration | Function parameters | Constructor or methods |
| History Tracking | Manual tracking | Built-in history |
| Type Safety | Runtime errors | IDE hints |

## Migration Path

### Option 1: Gradual Replacement
```python
# Keep old code but gradually replace calls
from src.models import NetworkScanner
# Instead of: from src.core.scanner import scan_network
scanner = NetworkScanner()
devices = scanner.scan_network("10.254.200.0/24")
```

### Option 2: Wrapper Functions
```python
# src/core/scanner.py - add wrapper
from src.models import NetworkScanner as _Scanner
_scanner = _Scanner()

def scan_network(subnet):
    return _scanner.scan_network(subnet)

def scan_ports(ip, ports=None):
    return _scanner.scan_ports(ip, ports)
```

### Option 3: Full Refactor
Replace all `src.core` imports with `src.models` throughout codebase.
