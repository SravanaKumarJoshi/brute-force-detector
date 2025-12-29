from __future__ import annotations
import json
import logging
from dataclasses import dataclass
from typing import Dict, Any

logger = logging.getLogger(__name__)


@dataclass
class Config:
    threshold1_count: int = 5
    threshold1_minutes: int = 10
    threshold2_count: int = 10
    threshold2_minutes: int = 30
    whitelist_file: str = "whitelist_ips.txt"
    output_file: str = "detected_attacks.json"
    follow: bool = False
    smtp: Dict[str, Any] = None


class ConfigManager:
    """Loads configuration from JSON and applies CLI overrides."""

    def __init__(self, path: str | None = None) -> None:
        self.config = Config()
        if path:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                self._apply(data)
            except FileNotFoundError:
                logger.warning("Config file not found: %s. Using defaults.", path)
            except Exception as exc:
                logger.error("Failed to load config %s: %s", path, exc)

    def _apply(self, data: Dict[str, Any]) -> None:
        for k, v in data.items():
            if hasattr(self.config, k):
                setattr(self.config, k, v)

    def get(self) -> Config:
        return self.config
