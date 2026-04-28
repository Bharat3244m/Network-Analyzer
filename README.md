# Network Security Monitor 🛡️

A lightweight, high-performance Python application for real-time network device discovery, threat detection, and security monitoring. Built with Scapy for raw ARP packet injection and Streamlit for an interactive dashboard, this tool provides enterprise-grade network visibility completely locally, with zero cloud telemetry.

## 🚀 Key Features

- **Advanced Network Discovery:** Multithreaded ARP-based scanning to instantly map local network segments.
- **Intelligent Threat Detection:** $O(1)$ algorithmic detection of ARP spoofing, IP conflicts, MAC anomalies, and Rogue DHCP servers.
- **Interactive Dashboard:** Real-time Streamlit web interface featuring live topography, threat alerts, and historical registries.
- **Persistent Tracking:** Optimized SQLite database utilizing bulk transactions to track device behavior over time.
- **Privacy-First:** 100% local processing. What happens on your network stays on your network.

## ⚙️ Prerequisites & Installation

**Requirements:** Python 3.12+, Linux/macOS/Windows, and Administrator/sudo privileges (strictly required for raw socket ARP operations).

### 1. Clone and Setup Environment

```bash
git clone https://github.com/yourusername/network-analyzer.git
cd network-analyzer

# Create and activate a virtual environment
python3 -m venv .venv

# On Linux/macOS:
source .venv/bin/activate

# On Windows:
.venv\Scripts\activate
```

### 2. Install Dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## 🏁 Quick Start

To launch the interactive web dashboard, run the application with elevated privileges so Scapy can transmit ARP packets.

**Linux / macOS:**

```bash
sudo python3 -m streamlit run app.py
```

**Windows** (Run Command Prompt as Administrator):

```bash
python -m streamlit run app.py
```

The dashboard will automatically open in your default browser at <http://localhost:8501>.

## 📁 Core Architecture

The project strictly follows a decoupled architectural pattern:

```text
network-analyzer/
├── app.py                          # Presentation Layer (Streamlit UI)
├── src/
│   ├── config.py                   # Centralized settings (timeouts, threads)
│   ├── core/
│   │   ├── engine.py               # Orchestrator (bridges UI & Backend)
│   │   ├── scanner.py              # Multithreaded Scapy ARP/Port Scanner
│   │   ├── monitor.py              # Heuristic Threat Detection logic
│   │   └── device.py               # Device data models
│   ├── database/                   # SQLite persistence layer (Bulk Operations)
│   └── utils/                      # In-memory OUI caching & Logging
└── data/                           # Local SQLite DB & MAC vendor CSV
```

## 🛠 Configuration

All core engine parameters can be tuned by editing `src/config.py` without touching business logic:

- `SCAN_TIMEOUT`: Maximum seconds to wait per ARP target.
- `MAX_THREADS`: Concurrency limit for the thread pool executor (port scanning).
- `SCAN_INTERVAL`: Auto-refresh and scan frequency in seconds.

## 📚 Advanced Documentation

For detailed architectural flowcharts, API class structures, and troubleshooting (including OS-specific raw socket permissions), refer to the `docs/` folder included in this repository.
