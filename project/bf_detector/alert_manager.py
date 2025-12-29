from __future__ import annotations
import json
import logging
from datetime import datetime
from typing import List

logger = logging.getLogger(__name__)


class AlertManager:
    """Manage alerts and reporting for detected attacks."""

    def __init__(self, output_file: str = "detected_attacks.json") -> None:
        self.output_file = output_file

    def alert(self, attack) -> None:
        # Simple console alert and logging
        print("Detected brute force attempt:")
        print(f"- IP: {attack.ip}")
        print(f"- Attempts: {attack.total_attempts}")
        print(f"- Users: {', '.join(sorted(attack.usernames))}")
        print(f"- Window: {attack.first_seen.isoformat()} to {attack.last_seen.isoformat()}")
        logger.warning("Brute force detected: %s (%s)", attack.ip, attack.reason)

    def save_report(self, source_file: str, detected: List, duration_seconds: float) -> None:
        payload = {
            "source": source_file,
            "detected_count": len(detected),
            "analysis_duration_seconds": duration_seconds,
            "detected_attacks": [
                {
                    "ip": d.ip,
                    "total_attempts": d.total_attempts,
                    "usernames": sorted(list(d.usernames)),
                    "first_seen": d.first_seen.isoformat(),
                    "last_seen": d.last_seen.isoformat(),
                    "reason": d.reason,
                }
                for d in detected
            ],
        }
        with open(self.output_file, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        logger.info("Report saved to %s", self.output_file)
