from __future__ import annotations
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Iterator

try:
    from dateutil import parser as dateutil_parser  # type: ignore
except Exception:
    dateutil_parser = None


logger = logging.getLogger(__name__)


@dataclass
class LogRecord:
    timestamp: datetime
    username: str
    ip: str
    status: str


class LogParser:
    """Parses login log lines.

    Expected format per line:
        2025-12-29T10:10:30 | admin | 192.168.1.14 | failure

    The parser will skip malformed lines and log a warning.
    """

    def __init__(self, tz_aware: bool = False) -> None:
        self.tz_aware = tz_aware

    def parse_line(self, line: str) -> Optional[LogRecord]:
        parts = [p.strip() for p in line.split("|")]
        if len(parts) != 4:
            logger.warning("Malformed line skipped: %s", line.strip())
            return None
        ts_str, username, ip, status = parts
        try:
            timestamp = self._parse_timestamp(ts_str)
        except Exception as exc:
            logger.warning("Timestamp parse error for line '%s': %s", line.strip(), exc)
            return None
        return LogRecord(timestamp=timestamp, username=username, ip=ip, status=status.lower())

    def _parse_timestamp(self, ts: str) -> datetime:
        """Parse timestamp robustly; fallback to dateutil if available."""
        # Prefer fromisoformat if possible
        try:
            # Python's fromisoformat does not parse 'Z' suffix; compensate
            if ts.endswith("Z"):
                ts = ts[:-1] + "+00:00"
            return datetime.fromisoformat(ts)
        except Exception:
            if dateutil_parser:
                return dateutil_parser.parse(ts)
            raise

    def parse_file(self, fp) -> Iterator[LogRecord]:
        for line in fp:
            record = self.parse_line(line)
            if record:
                yield record

    def parse_file_path(self, path: str) -> Iterator[LogRecord]:
        with open(path, "r", encoding="utf-8") as f:
            yield from self.parse_file(f)
