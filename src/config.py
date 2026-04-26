import os
from dataclasses import dataclass

@dataclass
class Config:
    # Paths
    BASE_DIR: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    DB_PATH: str = os.path.join(BASE_DIR, 'data', 'network_analyzer.db')
    LOG_PATH: str = os.path.join(BASE_DIR, 'logs', 'network_analyzer.log')
    MAC_VENDOR_CSV: str = os.path.join(BASE_DIR, 'data', 'mac-vendor.csv')

    # Scanning
    SCAN_TIMEOUT: int = 2
    MAX_THREADS: int = 20
    SCAN_INTERVAL: int = 15

    # Network
    GATEWAY_IPS: tuple = ('10.254.200.1', '192.168.1.1', '192.168.0.1')

config = Config()