import unittest
from bf_detector.log_parser import LogParser
from datetime import datetime, timezone


class TestLogParser(unittest.TestCase):
    def test_parse_valid_line(self):
        p = LogParser()
        line = "2025-12-29T10:10:30 | admin | 192.168.1.14 | failure"
        rec = p.parse_line(line)
        self.assertIsNotNone(rec)
        self.assertEqual(rec.username, "admin")
        self.assertEqual(rec.ip, "192.168.1.14")
        self.assertEqual(rec.status, "failure")
        self.assertIsInstance(rec.timestamp, datetime)

    def test_parse_malformed_line(self):
        p = LogParser()
        line = "broken line without separators"
        rec = p.parse_line(line)
        self.assertIsNone(rec)

    def test_parse_z_timestamp(self):
        p = LogParser()
        line = "2025-12-29T10:10:30Z | admin | 192.168.1.14 | failure"
        rec = p.parse_line(line)
        self.assertIsNotNone(rec)
        # timezone-aware when using Z
        self.assertEqual(rec.timestamp.tzinfo is not None, True)


if __name__ == '__main__':
    unittest.main()
