"""Database module for device persistence."""

from .database import init_db, update_device, get_all_devices

__all__ = ["init_db", "update_device", "get_all_devices"]
