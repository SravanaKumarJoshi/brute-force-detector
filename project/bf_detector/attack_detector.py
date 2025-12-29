from __future__ import annotations
import logging
from collections import deque, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Deque, Dict, List, Set, Any

logger = logging.getLogger(__name__)


@dataclass
class DetectedAttack:
    ip: str
    total_attempts: int
    usernames: Set[str]
    first_seen: datetime
    last_seen: datetime
    reason: str
    raw_attempts: List[Dict[str, Any]] = field(default_factory=list)


class AttackDetector:
    """Detect brute force attempts using sliding windows per IP.

    Uses two thresholds:
    - threshold1: > threshold1_count failures from same IP within threshold1_minutes
    - threshold2: > threshold2_count failures (across users) from same IP within threshold2_minutes
    """

    def __init__(self, config) -> None:
        self.t1_count = config.threshold1_count
        self.t1_delta = timedelta(minutes=config.threshold1_minutes)
        self.t2_count = config.threshold2_count
        self.t2_delta = timedelta(minutes=config.threshold2_minutes)
        self.whitelist = set()
        self._ip_failures: Dict[str, Deque[Dict[str, Any]]] = defaultdict(deque)
        self.detected: List[DetectedAttack] = []

    def load_whitelist(self, ips: List[str]) -> None:
        self.whitelist = set(ips)

    def add_record(self, record) -> None:
        """Add a parsed LogRecord. Only 'failure' statuses are considered for detection."""
        if record.ip in self.whitelist:
            logger.debug("IP %s is whitelisted; skipping.", record.ip)
            return
        if record.status != "failure":
            return
        dq = self._ip_failures[record.ip]
        dq.append({"ts": record.timestamp, "user": record.username})
        # prune old entries beyond largest window
        cutoff = record.timestamp - max(self.t1_delta, self.t2_delta)
        while dq and dq[0]["ts"] < cutoff:
            dq.popleft()
        self._evaluate_ip(record.ip)

    def _evaluate_ip(self, ip: str) -> None:
        dq = self._ip_failures[ip]
        now = dq[-1]["ts"]
        # threshold1: failures within t1_delta
        t1_cutoff = now - self.t1_delta
        t1_count = sum(1 for e in dq if e["ts"] >= t1_cutoff)
        if t1_count > self.t1_count:
            self._register_attack(ip, reason=f">{self.t1_count} failures in {self.t1_delta}")
            return
        # threshold2: failures within t2_delta
        t2_cutoff = now - self.t2_delta
        t2_count = sum(1 for e in dq if e["ts"] >= t2_cutoff)
        if t2_count > self.t2_count:
            self._register_attack(ip, reason=f">{self.t2_count} failures in {self.t2_delta}")

    def _register_attack(self, ip: str, reason: str) -> None:
        dq = self._ip_failures[ip]
        total = len(dq)
        users = {e["user"] for e in dq}
        first = dq[0]["ts"]
        last = dq[-1]["ts"]
        attack = DetectedAttack(ip=ip, total_attempts=total, usernames=users, first_seen=first, last_seen=last, reason=reason, raw_attempts=list(dq))
        logger.info("Detected attack: %s (%s)", ip, reason)
        self.detected.append(attack)
        # Optionally: clear deque or keep sliding (we will keep it to allow overlapping windows)

    def get_detected(self) -> List[DetectedAttack]:
        return self.detected

    def reset(self) -> None:
        self._ip_failures.clear()
        self.detected.clear()
