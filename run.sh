#!/bin/bash

# Network Analyzer - Run Script
# This script runs the Network Analyzer with proper permissions and dependencies

set -e

# Check if running from correct directory
if [ ! -f "src/network_analyzer/main.py" ]; then
    echo "Error: Please run this script from the network-analyzer root directory"
    exit 1
fi

# Activate virtual environment if it exists
if [ -d ".venv" ]; then
    echo "Activating virtual environment..."
    source .venv/bin/activate
fi

# Check if required packages are installed
python3 -c "import scapy" 2>/dev/null || {
    echo "Error: Required dependencies not installed"
    echo "Please run: pip install -r requirements.txt"
    exit 1
}

# Run the application with appropriate privileges
echo "Starting Network Analyzer..."
echo "Note: This tool requires root/sudo privileges for network scanning"
echo ""

# Try to run with sudo if not already running as root
if [ "$EUID" -ne 0 ]; then
    sudo python3 -m network_analyzer.main
else
    python3 -m network_analyzer.main
fi