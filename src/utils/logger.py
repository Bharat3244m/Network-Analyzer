import logging
import os
from logging.handlers import RotatingFileHandler
from src.config import config

os.makedirs(config.LOG_PATH, exist_ok=True)
logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)

fmt = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
file_path = os.path.join(config.LOG_PATH, 'network_analyzer.log')

for h in (RotatingFileHandler(file_path, maxBytes=5*1024*1024, backupCount=5), logging.StreamHandler()):
    h.setFormatter(fmt)
    logger.addHandler(h)

def log_event(level: str, message: str):
    logger.log(getattr(logging, level.upper(), logging.INFO), message)