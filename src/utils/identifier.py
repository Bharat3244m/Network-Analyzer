import csv
from src.config import config
from src.utils.logger import log_event

# In-memory cache to prevent repeated disk I/O
_VENDOR_CACHE = {}
_CACHE_LOADED = False

def _load_vendor_cache():
    """Loads the MAC vendor CSV into memory once."""
    global _CACHE_LOADED
    if _CACHE_LOADED:
        return
        
    try:
        with open(config.MAC_VENDOR_CSV, mode='r', encoding='utf-8') as file:
            reader = csv.reader(file)
            next(reader, None)  # Skip header safely
            for row in reader:
                if len(row) >= 3:
                    _VENDOR_CACHE[row[1]] = row[2]
        _CACHE_LOADED = True
    except Exception as e:
        log_event('error', f"Failed to load MAC vendor CSV: {e}")

def get_vendor_name(mac_address: str) -> str:
    """Gets vendor name from memory instantly."""
    _load_vendor_cache()
    oui = mac_address.replace(":", "")[:6].upper()
    return _VENDOR_CACHE.get(oui, "Unknown")