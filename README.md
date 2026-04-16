# Network Analyzer

A professional Python tool for monitoring and detecting devices on a local network using ARP scanning. Perfect for network administrators, security enthusiasts, and IoT device tracking.

## Features

- 🔍 **Network Discovery**: Scan local network segments to find all active devices
- 🔐 **Security Alerts**: Get notifications when new devices join the network
- 📊 **Device Tracking**: Maintain historical records of all discovered devices
- 💾 **SQLite Database**: Persistent storage of device information
- 📝 **Event Logging**: Comprehensive logging of all network events
- 🎨 **Clean UI**: Well-formatted device status display
- 🔔 **Desktop Notifications**: Real-time alerts for network changes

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

### Running the Application

```bash
# Direct execution (requires sudo)
sudo python main.py
```

### Using the Provided Script

```bash
chmod +x run.sh
sudo ./run.sh
```

### As an Installed Package (after installation)

```bash
network-analyzer
```

## Project Structure

```
network-analyzer/
├── src/                            # Source code package
│   ├── __init__.py
│   ├── alerts.py                   # Alert and notification system
│   ├── logging.py                  # Event logging configuration
│   ├── ui.py                       # User interface and display
│   ├── utils.py                    # Utility functions
│   ├── core/                       # Core scanning and monitoring
│   │   ├── __init__.py
│   │   ├── scanner.py              # ARP network scanning
│   │   ├── identifier.py           # Hostname resolution
│   │   └── monitor.py              # Change detection and analysis
│   └── database/                   # Data persistence layer
│       ├── __init__.py
│       └── database.py             # SQLite database operations
├── data/                           # Application data directory
├── logs/                           # Log files directory
├── docs/                           # Documentation folder
├── tests/                          # Unit and integration tests
├── main.py                         # Application entry point
├── requirements.txt                # Production dependencies
├── requirements-dev.txt            # Development dependencies
├── pyproject.toml                  # Modern Python package config
├── setup.py                        # Package setup script
├── run.sh                          # Launch script
├── README.md                       # Project documentation
├── LICENSE                         # MIT License
├── CONTRIBUTING.md                 # Contribution guidelines
├── .gitignore                      # Git ignore patterns
└── .python-version                 # Python version specification
```

## Usage

### Basic Monitoring

The tool automatically:
1. Detects your local network subnet
2. Scans for active devices every 30 seconds
3. Tracks new devices and logs network events
4. Sends alerts when new devices are detected

### Output Example

```
Starting monitor on 192.168.1.0/24

--- Active Devices ---
╒════════════════╤════════════════════╤═════════════════╕
│ IP Address     │ MAC Address        │ Hostname        │
╞════════════════╪════════════════════╪═════════════════╡
│ 192.168.1.1    │ 00:11:22:33:44:55  │ router.local    │
│ 192.168.1.100  │ AA:BB:CC:DD:EE:FF  │ laptop          │
├────────────────┼────────────────────┼─────────────────┤
Total: 2 device(s)
```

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

### "No devices found"

- Ensure you're running with appropriate privileges (sudo on Linux/macOS)
- Check that your network interface is active
- Verify subnet calculation: `python -c "from src.utils import get_local_subnet; print(get_local_subnet())"`

### Root Privileges Required

```bash
# Grant permissions without full sudo
sudo setcap cap_net_raw=ep /usr/bin/python3

# Then run without sudo
python main.py
```

### No Notifications Appearing

- Ensure plyer is properly installed: `pip install plyer`
- Check your system's notification settings
- Notifications display in console regardless of desktop notification status

## Development

### Running Tests

```bash
pip install -r requirements-dev.txt
pytest
```

### Code Quality

```bash
# Format code
black src/ main.py

# Lint
flake8 src/ main.py

# Type checking
mypy src/
```

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for details on our code of conduct and the process for submitting pull requests.

## License

This project is licensed under the MIT License - see [LICENSE](LICENSE) file for details.

## Authors

- Network Analyzer Team

## Acknowledgments

- Built with [Scapy](https://scapy.readthedocs.io/) for network operations
- UI powered by [Tabulate](https://github.com/astanin/python-tabulate)
- Notifications via [Plyer](https://github.com/kivy/plyer)

## Security Notice

This tool performs ARP scanning which sends network traffic. Always use responsibly and obtain proper authorization before scanning networks you don't own or manage.

## FAQ

**Q: Why does this need root/sudo privileges?**
A: ARP scanning requires raw socket access which is restricted at the OS level for security.

**Q: Can I monitor a remote network?**
A: The tool scans the local network segment. For remote networks, you would need to run it on a device connected to that network.

**Q: How often should I run scans?**
A: The default 30-second interval balances responsiveness with network load. Adjust in main.py as needed.

**Q: What about IPv6?**
A: Current version supports IPv4 only. IPv6 support is planned for future releases.
