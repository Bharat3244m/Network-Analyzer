# Function Usage Analysis - Network Analyzer

## Summary
Many powerful functions are available in modules but not utilized in the Streamlit UI. This document identifies unused capabilities.

---

## 📊 Available Functions NOT Currently Used in app.py

### 1. **scanner.py (NetworkScanner)** - Port Analysis Functions
| Function | Purpose | Current Status |
|----------|---------|-----------------|
| `scan_ports(ip, ports)` | Scan multiple ports concurrently | ❌ NOT USED |
| `is_port_open(ip, port)` | Check if specific port is open | ❌ NOT USED |
| `scan_port_range(ip, start, end)` | Scan port ranges | ❌ NOT USED |
| `get_service_name(port)` | Get service name for port | ❌ NOT USED |
| `is_suspicious_port(port)` | Check if port is suspicious | ❌ NOT USED |
| `analyze_open_ports(open_ports_dict)` | Comprehensive port analysis | ❌ NOT USED |

**Impact:** Can add per-device detailed port scanning tab with service info

---

### 2. **device.py (Device)** - Device Analysis Methods
| Method | Purpose | Current Status |
|--------|---------|-----------------|
| `is_old_device()` | Check if device seen for 24h+ | ❌ NOT USED |
| `get_threat_summary()` | Device-specific threat summary | ❌ NOT USED |
| `churn_count` | Track device disconnect/reconnect | ⚠️ STORED BUT NOT DISPLAYED |

**Impact:** Can add device lifetime tracking, show detailed threat summaries per device

---

### 3. **database/manager.py** - Query Functions
| Method | Purpose | Current Status |
|--------|---------|-----------------|
| `get_device(mac)` | Fetch single device data | ❌ NOT USED |
| `get_devices_by_status(status)` | Query by threat status | ❌ NOT USED |
| `get_statistics()` | Comprehensive device statistics | ❌ NOT USED |

**Impact:** Can add device filtering, status dashboards, advanced filtering

---

### 4. **monitor.py (ThreatDetector)** - Advanced Detection
| Method | Purpose | Current Status |
|--------|---------|-----------------|
| `get_devices_by_threat_level(level)` | Already used but can be expanded | ✓ PARTIALLY |
| Detection methods are available but buried | | ✓ INDIRECTLY |

**Impact:** Better organized threat display

---

## 🎯 Recommended Enhancements

### Tier 1 (Easy - 20 mins)
1. ✅ Add **"Detailed Statistics"** tab showing `db.get_statistics()`
2. ✅ Add **"Device Details"** expandable view showing `device.get_threat_summary()`
3. ✅ Display **device churn metrics** (reconnect counts) in Live Devices

### Tier 2 (Medium - 40 mins)  
4. ✅ Add **"Advanced Filtering"** sidebar with `get_devices_by_status()`
5. ✅ Add **"Port Analysis"** tab for selected devices using `scanner.analyze_open_ports()`
6. ✅ Add **"Device Lifecycle"** section showing `is_old_device()` status

### Tier 3 (Advanced - 60 mins)
7. ✅ Add **"Per-Device Port Scanning"** detailed view in expandable
8. ✅ Create **"Network Timeline"** showing device discovery times
9. ✅ Add **"Export with Full Analysis"** using `get_device()` with all details

---

## Implementation Plan

Each unused function will be integrated into new UI sections while maintaining clean architecture.
