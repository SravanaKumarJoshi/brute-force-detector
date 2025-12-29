import unittest
from datetime import datetime, timedelta
from bf_detector.attack_detector import AttackDetector, DetectedAttack
from bf_detector.config_manager import Config


class DummyRecord:
    def __init__(self, ts, user, ip, status='failure'):
        self.timestamp = ts
        self.username = user
        self.ip = ip
        self.status = status


class TestAttackDetector(unittest.TestCase):
    def test_threshold1_detection(self):
        cfg = Config(threshold1_count=2, threshold1_minutes=10, threshold2_count=100, threshold2_minutes=30)
        d = AttackDetector(cfg)
        base = datetime.utcnow()
        d.add_record(DummyRecord(base - timedelta(minutes=1), 'u1', '1.2.3.4'))
        d.add_record(DummyRecord(base - timedelta(minutes=0.5), 'u2', '1.2.3.4'))
        d.add_record(DummyRecord(base, 'u3', '1.2.3.4'))
        detected = d.get_detected()
        self.assertTrue(len(detected) >= 1)
        self.assertEqual(detected[0].ip, '1.2.3.4')

    def test_whitelist(self):
        cfg = Config()
        d = AttackDetector(cfg)
        d.load_whitelist(['9.9.9.9'])
        base = datetime.utcnow()
        d.add_record(DummyRecord(base, 'u', '9.9.9.9'))
        self.assertEqual(len(d.get_detected()), 0)


if __name__ == '__main__':
    unittest.main()
