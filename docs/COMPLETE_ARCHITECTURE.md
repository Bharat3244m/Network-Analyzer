# Complete Architecture - All OOP Classes

## Class Overview

The network analyzer now has a complete OOP architecture with 4 main classes:

### 1. **Device** (`src/models/device.py`)
Entity class representing a single network device
- Properties: mac, ip, vendor, threat_level, threats[], churn_count, open_ports
- Methods: add_threat(), is_suspicious_mac(), is_unstable(), get_threat_summary()
- Responsibility: Device state & threat tracking

### 2. **ThreatDetector** (`src/models/threat_detector.py`)
Orchestrator for threat detection logic
- State: device_history, scan_history, known_threats, malicious_ip_ranges
- Methods: process_scan(), detect_threats(), detect_arp_spoofing(), detect_ip_conflict(), etc.
- Responsibility: All threat detection algorithms

### 3. **DatabaseManager** (`src/models/database_manager.py`)
Database operations and persistence
- State: db_path, connection pool
- Methods: add_device(), update_device(), add_event(), add_threat(), get_statistics(), export_to_csv()
- Responsibility: Data persistence & retrieval

### 4. **NetworkScanner** (`src/models/network_scanner.py`)
Network scanning operations (ARP, TCP, ports)
- State: scan_history, service_ports, suspicious_ports
- Methods: scan_network(), scan_ports(), analyze_open_ports(), get_suspicious_ports()
- Responsibility: All scanning operations

---

## Architecture Diagram

```
┌─────────────────────────────────────────────────────┐
│              Application Entry Point                │
│              (main.py or CLI)                       │
└────────────────────┬────────────────────────────────┘
                     │
        ┌────────────▼──────────────┐
        │   Monitor Interface       │
        │ (monitor_oop.py or new)   │
        │ analyze_changes()         │
        └────────────┬──────────────┘
                     │
        ╔════════════════════════════════════╗
        ║ Core Orchestration Layer           ║
        ║                                    ║
        ║  ┌──────────────────────────────┐  ║
        ║  │   ThreatDetector             │  ║
        ║  │  (threat_detector.py)        │  ║
        ║  │                              │  ║
        ║  │ - process_scan()             │  ║
        ║  │ - detect_threats()           │  ║
        ║  │ - detect_arp_spoofing()      │  ║
        ║  │ - detect_ip_conflict()       │  ║
        ║  │ - detect_rogue_dhcp()        │  ║
        ║  │ - detect_suspicious_services │ ║
        ║  │ - get_threat_summary()       │  ║
        ║  │                              │  ║
        ║  │ State: device_history, etc   │  ║
        ║  └──────────┬────────────────────┘  ║
        ║             │                        ║
        ╚═════════════╪════════════════════════╝
                      │
       ┌──────────────┼──────────────────────┐
       │              │                      │
       ▼              ▼                      ▼
 ┌──────────┐  ┌─────────────┐       ┌──────────────┐
 │ Device   │  │  Network    │       │  Database    │
 │ Class    │  │  Scanner    │       │  Manager     │
 │          │  │  Class      │       │  Class       │
 │ - mac    │  │             │       │              │
 │ - ip     │  │ - mac/ip    │       │ - add_device │
 │ - vendor │  │ - scan()    │       │ - add_event  │
 │ - threats│  │ - scan_ports│       │ - add_threat │
 │ - churn  │  │ - analysis  │       │ - export_csv │
 │ - level  │  │ - history   │       │ - stats      │
 │          │  │             │       │              │
 │ Get:     │  │ Get:        │       │ Get:         │
 │ - summary│  │ - suspicious│       │ - devices    │
 │ - threat │  │ - services  │       │ - events     │
 │ - status │  │ - risk      │       │ - threats    │
 └──────────┘  └─────────────┘       │ - statistics │
               └──────────────────────┘
               
       Integration: Device ◄─ ThreatDetector
                   Scanner ◄─ ThreatDetector
                   Database ◄─ Any class
```

---

## Data Flow Diagram

```
┌─ Network Scan ───────────┐
│ [10 devices found]       │
└────────────┬─────────────┘
             │
             ▼
    ┌─────────────────────┐
    │  NetworkScanner     │
    │ .scan_network()     │
    │                     │
    │ Returns: Device[]   │
    │ {ip, mac, vendor}   │
    └────────────┬────────┘
                 │
                 ▼
    ┌─────────────────────────────┐
    │  ThreatDetector             │
    │ .process_scan(devices)      │
    │                             │
    │ 1. Check each device        │
    │ 2. Run detections:          │
    │    - ARP spoofing?          │
    │    - IP conflict?           │
    │    - Suspicious MAC?        │
    │    - Known threat?          │
    │    - Device churn?          │
    │    - Rogue DHCP?            │
    │    - Port scan (optional)   │
    │ 3. Mark threat_level        │
    │ 4. Return Device[] objects  │
    └──────────┬──────────────────┘
               │
               ▼
    ┌──────────────────────────────┐
    │  Device Objects              │
    │  [Updated with threats]      │
    │                              │
    │  Device #1:                  │
    │  - mac: aa:bb:cc:dd:ee:ff    │
    │  - ip: 10.254.200.1          │
    │  - threat_level: CRITICAL    │
    │  - threats: [SPOOFING, ...]  │
    │                              │
    │  Device #2:                  │
    │  - mac: 11:22:33:44:55:66    │
    │  - ip: 10.254.200.63         │
    │  - threat_level: WARNING     │
    │  - threats: [SUSPICIOUS_MAC] │
    └──────────┬──────────────────┘
               │
       ┌───────┴──────────┬──────────┐
       │                  │          │
       ▼                  ▼          ▼
   ┌────────┐      ┌──────────┐  ┌──────┐
   │ Alert! │      │ Database │  │ Log  │
   │Trigger │      │ Update   │  │Event │
   │Alert() │      │ Store    │  │Track │
   └────────┘      └──────────┘  └──────┘
       │                  │          │
       └──────────────────┴──────────┘
               │
               ▼
        ┌─────────────────┐
        │  DatabaseManager│
        │ .add_device()   │
        │ .add_threat()   │
        │ .add_event()    │
        └─────────────────┘
               │
               ▼
        ┌─────────────────┐
        │  devices.db     │
        │  (SQLite3)      │
        │                 │
        │ Tables:         │
        │ - devices       │
        │ - events        │
        │ - threats       │
        └─────────────────┘
```

---

## Instance Relationships

```
┌──────────────────────────────────────────────────────────────┐
│  Monitor / Main Application                                  │
│                                                              │
│  scanner = NetworkScanner(timeout=2)                         │
│  detector = ThreatDetector()                                 │
│  db = DatabaseManager("data/devices.db")                     │
│                                                              │
│  while True:                                                 │
│    devices = scanner.scan_network("10.254.200.0/24")        │
│    threat_devices = detector.process_scan(devices)           │
│                                                              │
│    for device in threat_devices:                             │
│      db.add_device(device.mac, device.ip, device.vendor)     │
│      db.add_threat(...device.threat_level...)                │
│                                                              │
│    stats = db.get_statistics()                               │
│    print(stats)                                              │
└──────────────────────────────────────────────────────────────┘
                              │
         ┌────────────────────┼────────────────────┐
         │                    │                    │
         ▼                    ▼                    ▼
   ┌──────────────┐    ┌──────────────┐    ┌──────────────┐
   │NetworkScanner│    │ThreatDetector│    │DatabaseManager
   │ Instance #1  │    │ Instance #1  │    │ Instance #1
   │              │    │              │    │
   │scan_history[]│    │device_history│    │db_path
   │last_scan_time│    │scan_history[]│    │(connection pool)
   │             │    │known_threats{}│    │
   │Methods:     │    │suspicious_MAC │    │Tables:
   │- scan_net() │    │               │    │- devices
   │- scan_ports │    │Methods:       │    │- events
   │             │    │- process_scan │    │- threats
   └──────────────┘    │- detect_*()  │    │
                       └──────────────┘    │
                                           │Device objects
                                           │Threats
                                           │Events
                                           └──────────────┘
```

---

## State Management

### ThreatDetector State
```python
{
    "devices": {
        "aa:bb:cc:dd:ee:ff": Device(...),
        "11:22:33:44:55:66": Device(...)
    },
    "scan_history": [
        {"timestamp": "...", "devices": [...], "threats": [...]}
    ],
    "known_threats": {
        "aa:bb:cc:dd:ee:ff": ["Known botnet", "Previously flagged"]
    },
    "malicious_ip_ranges": ["10.0.0.0/8", "192.168.1.0/24"],
    "gateway_ips": ["10.254.200.1"]
}
```

### Device State
```python
Device {
    mac: "aa:bb:cc:dd:ee:ff",
    ip: "10.254.200.1",
    vendor: "Huawei",
    threat_level: "CRITICAL",  # normal, warning, critical
    threats: [
        {"type": "ARP_SPOOFING", "description": "..."},
        {"type": "ROGUE_DHCP", "description": "..."}
    ],
    churn_count: 3,  # IPs changed 3 times
    open_ports: {22: True, 80: True, 3389: True}
}
```

### DatabaseManager State
```python
DatabaseManager {
    db_path: "data/devices.db",
    connection: sqlite3.Connection (created on-demand)
}
# State persists in database tables
```

### NetworkScanner State
```python
NetworkScanner {
    scan_history: [
        {"timestamp": "...", "subnet": "10.254.200.0/24", "devices": [...]}
    ],
    last_scan_time: datetime.now(),
    last_scan_results: [...devices...],
    service_ports: {22: 'SSH', 80: 'HTTP', ...},
    suspicious_ports: {23: 'Telnet', 3389: 'RDP', ...}
}
```

---

## Method Call Chain Example

```
┌─ User calls ───────────────────────────────────────────┐
│  devices = scanner.scan_network("10.254.200.0/24")     │
└────────────────┬───────────────────────────────────────┘
                 │
                 ▼
        NetworkScanner.scan_network()
                 │
        ┌────────┴────────┐
        │                 │
        ▼                 ▼
    Scapy ARP      Import identifier
    Scanning       (get_vendor_name,
                    get_device_name)
        │                 │
        └────────┬────────┘
                 │
                 ▼
     Returns: List[Dict]
     [
       {"ip": "...", "mac": "...", "vendor": "..."},
       ...
     ]
                 │
                 ▼
┌─ User calls ───────────────────────────────────────┐
│ devices = detector.process_scan(devices)           │
└────────────────┬─────────────────────────────────────┘
                 │
        ThreatDetector.process_scan()
                 │
        ┌────────┴────────────┬──────────────┐
        │                     │              │
        ▼                     ▼              ▼
    Create Device        detect_threats()  Track in
    objects              (7 methods)       device_history
        │                     │              │
        └─────────┬───────────┴──────────────┘
                  │
                  ▼
    Returns: List[Device]
        │
        └─────────────────────────────────────────┐
                                                  │
┌────────────────────────────────────────────────┼─────────────┐
│                device.to_dict()                │             │
│                                                ▼             │
│          ┌────────────────────────┐           │              │
│          │                        │           │              │
│          │ Persists to Database   │◄──────────┴──────────────┘
│          │                        │
│          ▼                        ▼
│    DatabaseManager         DatabaseManager
│    .add_device()           .add_threat()
│    .add_event()
│          │                        │
│          ▼                        ▼
│    devices.db DEVICES      devices.db THREATS
│    table                   table

```

---

## Integration Points

### 1. Scanner → ThreatDetector
```python
# ThreatDetector imports NetworkScanner for port scanning
from src.models import NetworkScanner
scanner = NetworkScanner()

# When detecting suspicious services:
open_ports = scanner.scan_ports(device.ip)
```

### 2. ThreatDetector → Device
```python
# Creates and manages Device objects
device = Device(mac, ip, vendor)
device.add_threat(threat_type, description)
```

### 3. All → DatabaseManager
```python
# Any class can persist data
db = DatabaseManager()
db.add_device(mac, ip, vendor)
db.add_threat(mac, threat_type, description)
db.add_event(mac, event_type, description)
```

### 4. Monitor → All Classes
```python
# High-level orchestrator
scanner = NetworkScanner()
detector = ThreatDetector()
db = DatabaseManager()

# Brings them together
devices = scanner.scan_network(subnet)
threats = detector.process_scan(devices)
for device in threats:
    db.add_device(device.mac, device.ip, device.vendor)
```

---

## Configuration Points

### Scanner Configuration
```python
scanner = NetworkScanner(timeout=2, max_threads=10)
scanner.set_timeout(5)
scanner.add_service_port(5555, 'MyApp')
scanner.add_suspicious_port(5555, 'Dangerous')
```

### Detector Configuration
```python
detector = ThreatDetector()
detector.add_known_threat("aa:bb:cc:dd:ee:ff", "Botnet")
detector.add_malicious_ip_range("10.0.0.0/8")
```

### Database Configuration
```python
db = DatabaseManager("data/devices.db")
# Or custom path
db_custom = DatabaseManager("/var/lib/analyzer/custom.db")
```

---

## Testing & Mocking

### Unit Testing Example
```python
import unittest
from unittest.mock import Mock, patch
from src.models import Device, ThreatDetector

class TestThreatDetection(unittest.TestCase):
    def setUp(self):
        self.detector = ThreatDetector()
    
    def test_suspicious_mac_detection(self):
        device = Device("00:00:00:00:00:00", "10.254.200.1", "Test")
        self.detector.device_history = {"00:00:00:00:00:00": device}
        
        threats = self.detector._detect_suspicious_mac(device)
        self.assertGreater(len(threats), 0)
```

### Mocking Scanner
```python
from unittest.mock import patch

with patch('src.models.NetworkScanner.scan_network') as mock_scan:
    mock_scan.return_value = [
        {"ip": "10.0.0.1", "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Test"}
    ]
    
    devices = detector.process_scan(mock_scan.return_value)
```

---

## Migration Checklist

- [ ] Create DatabaseManager instance in main()
- [ ] Create NetworkScanner instance in main()
- [ ] Replace `from src.core.scanner import scan_network` with `scanner.scan_network()`
- [ ] Replace database calls with `db.add_device()`, `db.add_threat()`
- [ ] Update ThreatDetector to use scanner instance
- [ ] Test all threat detection with OOP classes
- [ ] Remove old procedural functions from src/core/
- [ ] Update imports throughout codebase
- [ ] Run full test suite
- [ ] Update CLI/main.py to use new classes

---

## Files & Locations

```
src/
├── models/
│   ├── __init__.py ..................... Exports all classes
│   ├── device.py ....................... Device entity class
│   ├── threat_detector.py .............. ThreatDetector orchestrator
│   ├── database_manager.py ............. DatabaseManager persistence
│   └── network_scanner.py .............. NetworkScanner operations
├── core/
│   ├── monitor_oop.py .................. OOP wrapper interface
│   └── [legacy files - can be deprecated]
└── database/
    └── database.py ..................... [Legacy - can migrate to DatabaseManager]

docs/
├── CLASSES_USAGE_GUIDE.md .............. How to use each class
├── ARCHITECTURE.md ..................... This file
└── OOP_REFACTORING.md .................. Migration guide
```
