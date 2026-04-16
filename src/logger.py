import logging
import os

os.makedirs("logs", exist_ok=True)

logging.basicConfig(
    filename=str('logs/events.log'),
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)


def log_event(level, message):
    level_lower = level.lower()
    
    if level_lower == 'info':
        logging.info(message)
    elif level_lower == 'warning':
        logging.warning(message)
    elif level_lower == 'error':
        logging.error(message)
    else:
        logging.info(message)
