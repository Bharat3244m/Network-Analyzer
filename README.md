# Network Analyzer

A professional Python tool for monitoring and detecting devices on a local network using ARP scanning. Perfect for network administrators, security enthusiasts, and IoT device tracking.

## Features

- 🔍 **Network Discovery**: Scan local network segments to find all active devices
- 🌐 **Web Dashboard**: Interactive Streamlit UI for viewing devices and threats
- 📊 **Device Tracking**: Maintain historical records of all discovered devices
- ⚠️ **Threat Detection**: Identifies ARP spoofing, IP conflicts, suspicious devices
- 💾 **SQLite Database**: Persistent storage of device information
- 📝 **Event Logging**: Comprehensive logging of all network events
- 🔴 **Real-time Alerts**: Visual threat indicators and critical notifications

## Requirements

- Python 3.8+
- Linux, macOS, or Windows (requires administrator/sudo privileges for network scanning)

## Installation

### From Source

```bash
# Clone the repository
git clone https://github.com/yourusername/network-analyzer.git
cd network-analyzer

# Create a virtual environment
python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

## Quick Start

### With Streamlit (Recommended)

```bash
# Activate virtual environment
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run the web application
python -m streamlit run app.py
```

The dashboard will open at `http://localhost:8501`

### For Network Scanning with Sudo

```bash
# Run with elevated privileges (required for ARP scanning)
python -m streamlit run app.py --logger.level=error
```

Then access at `http://localhost:8501` and click **"🔄 Start Network Scan"** button.

## Project Structure

```
network-analyzer/
├── app.py                          # Streamlit web application (UI only)
├── src/
│   ├── __init__.py
│   ├── config.py                   # Centralized configuration & settings
│   ├── core/                       # Core business logic
│   │   ├── __init__.py
│   │   ├── engine.py               # AnalysisEngine - orchestrates scanning & detection
│   │   ├── scanner.py              # NetworkScanner - ARP network scanning
│   │   ├── monitor.py              # ThreatDetector - threat analysis & detection
│   │   └── device.py               # Device - device entity & threat tracking
│   ├── database/                   # Data persistence layer
│   │   ├── __init__.py
│   │   └── manager.py              # DatabaseManager - SQLite operations
│   └── utils/                      # Utility modules
│       ├── __init__.py
│       ├── alerts.py               # Alert system
│       ├── identifier.py           # Vendor OUI lookup
│       └── logger.py               # Event logging
├── data/                           # Application data directory
│   └── mac-vendor.csv              # MAC vendor lookup table
├── logs/                           # Log files directory
├── docs/                           # Documentation
│   ├── CLASSES_USAGE_GUIDE.md      # Class documentation
│   └── COMPLETE_ARCHITECTURE.md    # Architecture details
├── requirements.txt                # Dependencies
├── pyproject.toml                  # Project configuration
└── README.md                       # Project documentation
```

## Usage

### Web Dashboard

1. Start the application:
   ```bash
   python -m streamlit run app.py
   ```

2. Open browser to `http://localhost:8501`

3. Click **"🔄 Start Network Scan"** button to discover devices

4. View results across 4 tabs:
   - **🔴 Live Devices**: All discovered devices in real-time
   - **⚠️ Threats**: Critical and warning-level threats detected
   - **📊 History**: All devices ever discovered (exportable as CSV)
   - **📋 Logs**: System event logs with filtering

### Dashboard Features

- **Real-time Metrics**: Device count, threat count, safe devices
- **Auto-refresh**: Optional 30-second continuous scanning
- **Device Details**: MAC address, IP, vendor, threat level
- **Threat Analysis**: View specific threats per device
- **Export Data**: Download device history as CSV
- **Log Filtering**: Filter logs by level (INFO, WARNING, ERROR, CRITICAL)

## Configuration

### Database

- Location: `data/devices.db`
- SQLite database with device and event tables
- Automatically created on first run

### Logs

- Location: `logs/events.log`
- Contains INFO (normal activity) and WARNING (new devices) messages
- Format: `TIMESTAMP - LEVEL - MESSAGE`

### Network Settings

- Scan Interval: 30 seconds (modifiable in main.py)
- Scan Timeout: 3 seconds per scan
- Default Subnet: Auto-detected from your local IP

## Troubleshooting

### Streamlit Not Found

```bash
# Ensure streamlit is installed
pip install streamlit

# Or reinstall dependencies
pip install -r requirements.txt
```

### "No devices found" or Scans Return Empty

- Ensure you're running with appropriate privileges (some systems may require sudo)
- Check that your network interface is active
- Verify network connectivity
- Try running: `python -c "from src.utils.utils import get_local_subnet; print(get_local_subnet())"`

### Permission Errors on Linux/macOS

```bash
# For ARP scanning, the app typically needs elevated privileges
# If you have permission issues, check your network interface permissions
# Some networks may have firewall restrictions
```

### Streamlit Port Already in Use

```bash
# Run on a different port
python -m streamlit run app.py --server.port 8502
```

### Database Lock Errors

```bash
# Remove the old database and restart
rm data/devices.db
python -m streamlit run app.py
```

## Architecture

### Component Design

The project uses a clean layered architecture:

- **app.py** (UI Layer): Streamlit interface - no business logic
- **src/core/engine.py** (Orchestration): `AnalysisEngine` coordinates all operations
- **src/core/** (Business Logic): `NetworkScanner`, `ThreatDetector`, `Device` classes
- **src/database/** (Data Layer): `DatabaseManager` handles all persistence
- **src/config.py** (Configuration): Centralized settings and constants
- **src/utils/** (Utilities): Logging, alerts, vendor identification

### Key Classes

- **AnalysisEngine**: Main entry point for scanning and analysis operations
  - `perform_scan(subnet)` - Execute complete network scan and threat analysis
  - `get_statistics()` - Get overall database statistics
  - `export_devices_csv(path)` - Export device inventory

- **DatabaseManager**: Database operations without singleton pattern
  - All methods use instance-based connections
  - Can create multiple instances for different databases
  - Context managers not required (safe auto-cleanup)

- **NetworkScanner**: Performs ARP network scanning
- **ThreatDetector**: Analyzes scan results for security threats
- **Device**: Individual device tracking with threat history

### Configuration

All settings are centralized in `src/config.py`:
- Database paths and timeouts
- Scanning parameters (timeout, threads, interval)
- Network configuration (gateways, subnet masks)
- Threat detection rules
- Data retention policies

See [COMPLETE_ARCHITECTURE.md](docs/COMPLETE_ARCHITECTURE.md) for detailed architecture documentation.

## Development Notes

For modifying the core logic:
- Core classes are in `src/core/`
- Utilities are in `src/utils/`
- See [CLASSES_USAGE_GUIDE.md](docs/CLASSES_USAGE_GUIDE.md) for class documentation

## Acknowledgments

- Built with [Scapy](https://scapy.readthedocs.io/) for network operations
- Web UI powered by [Streamlit](https://streamlit.io/)
- Table formatting by [Tabulate](https://github.com/astanin/python-tabulate)

## Security Notice

This tool performs ARP scanning which sends network traffic. Always use responsibly and obtain proper authorization before scanning networks you don't own or manage. Network scanning may be restricted on corporate/institutional networks.

## FAQ

**Q: How do I start the application?**
A: Run `python -m streamlit run app.py` and open http://localhost:8501 in your browser.

**Q: Why do some scans fail or return no devices?**
A: ARP scanning may be blocked by network policies or firewalls. Check your network connectivity and permissions.

**Q: Can I monitor a remote network?**
A: The tool scans your local network segment. To monitor a remote network, run it on a device connected to that network.

**Q: How do I export device data?**
A: Go to the **History** tab and click the **"📥 Download as CSV"** button.

**Q: What threats does it detect?**
A: ARP spoofing, IP conflicts, suspicious MAC addresses, device instability (churn), and devices matching known threat patterns.
