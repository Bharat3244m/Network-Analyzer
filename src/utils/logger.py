import logging
import os
from logging.handlers import RotatingFileHandler
from src.config import config

# Ensure the log directory exists
os.makedirs(config.LOG_PATH, exist_ok=True)

LOG_FILE = os.path.join(config.LOG_PATH, "network_analyzer.log")
LOG_LEVEL = logging.DEBUG
MAX_LOG_SIZE = 5 * 1024 * 1024  
BACKUP_COUNT = 5 
LOG_FORMAT = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'


logger = logging.getLogger(__name__)
logger.setLevel(LOG_LEVEL)

file_handler = RotatingFileHandler(
    LOG_FILE, 
    maxBytes=MAX_LOG_SIZE, 
    backupCount=BACKUP_COUNT
)
file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
logger.addHandler(file_handler)

console_handler = logging.StreamHandler()
console_handler.setFormatter(logging.Formatter(LOG_FORMAT))
logger.addHandler(console_handler)

def log_event(level, message):
    level_map = {
        'debug': logging.DEBUG,
        'info': logging.INFO,
        'warning': logging.WARNING,
        'error': logging.ERROR,
        'critical': logging.CRITICAL
    }
    
    log_level = level_map.get(level.lower(), logging.INFO)
    logger.log(log_level, message)