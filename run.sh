#!/bin/bash

# Network Analyzer - Security Monitor (Streamlit Web UI)
# Requires root/sudo privileges to perform raw ARP network scanning

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "🚀 Starting Network Analyzer (Web Interface)..."

# Capture the absolute path to the Python executable in your active virtual environment
PYTHON_BIN=$(which python3)

# Force sudo to use the virtual environment's Python instead of the system Python
exec sudo "$PYTHON_BIN" -m streamlit run app.py --server.enableCORS false --server.enableXsrfProtection false

