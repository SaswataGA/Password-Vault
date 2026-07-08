"""
config.py
---------
Loads configuration from config/settings.json, merging with defaults
for any missing keys.
"""

import json
import os
import logging

logger = logging.getLogger("password_vault.config")

DEFAULT_CONFIG = {
    "database_path": "data/vault.db",
    "log_file": "logs/app.log",
    "min_master_password_score": 2
}

CONFIG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "config",
    "settings.json"
)


def load_config(path: str = CONFIG_PATH) -> dict:
    if not os.path.exists(path):
        logger.warning("Config file not found at %s. Using defaults.", path)
        return DEFAULT_CONFIG.copy()
    try:
        with open(path, "r", encoding="utf-8") as f:
            user_config = json.load(f)
        merged = DEFAULT_CONFIG.copy()
        merged.update(user_config)
        return merged
    except (json.JSONDecodeError, OSError) as e:
        logger.error("Failed to load config (%s). Using defaults.", e)
        return DEFAULT_CONFIG.copy()
