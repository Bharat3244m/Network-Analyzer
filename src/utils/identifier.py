import csv
from src.config import config
from src.utils.logger import log_event

_VENDOR_CACHE, _CACHE_LOADED = {}, False

def _load_vendor_cache():
    global _CACHE_LOADED, _VENDOR_CACHE
    if _CACHE_LOADED: return
    try:
        with open(config.MAC_VENDOR_CSV, 'r', encoding='utf-8') as f:
            r = csv.reader(f); next(r, None)
            _VENDOR_CACHE.update({row[1]: row[2] for row in r if len(row) >= 3})
        _CACHE_LOADED = True
    except Exception as e: 
        log_event('error', f"Failed to load MAC vendor CSV: {e}")

def get_vendor_name(mac_address: str) -> str:
    _load_vendor_cache()
    return _VENDOR_CACHE.get(mac_address.replace(":", "")[:6].upper(), "Unknown")