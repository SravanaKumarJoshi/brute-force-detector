"""CLI entrypoint for the brute force detector."""
from __future__ import annotations
import argparse
import logging
import time
from typing import Optional

from bf_detector.log_parser import LogParser
from bf_detector.config_manager import ConfigManager
from bf_detector.attack_detector import AttackDetector
from bf_detector.alert_manager import AlertManager

logger = logging.getLogger(__name__)


def monitor_file(path: str, parser: LogParser, detector: AttackDetector, alert_mgr: AlertManager):
    with open(path, "r", encoding="utf-8") as f:
        # seek to end and read new lines (like tail -f)
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            record = parser.parse_line(line)
            if record:
                detector.add_record(record)
                for attack in detector.get_detected():
                    alert_mgr.alert(attack)


def analyze_file(path: str, parser: LogParser, detector: AttackDetector, alert_mgr: AlertManager) -> None:
    start_time = time.time()
    for record in parser.parse_file_path(path):
        detector.add_record(record)
    duration = time.time() - start_time
    for attack in detector.get_detected():
        alert_mgr.alert(attack)
    alert_mgr.save_report(path, detector.get_detected(), duration)


def main(argv: Optional[list] = None) -> None:
    p = argparse.ArgumentParser(description="Brute force login attempt detector")
    p.add_argument("--logfile", required=True, help="Path to logfile to analyze")
    p.add_argument("--config", help="Path to JSON config file")
    p.add_argument("--follow", action="store_true", help="Follow file for real-time detection")
    p.add_argument("--whitelist", help="Path to whitelist file (overrides config)")
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    cfg_mgr = ConfigManager(args.config)
    cfg = cfg_mgr.get()
    if args.follow:
        cfg.follow = True

    parser = LogParser()
    detector = AttackDetector(cfg)
    alert_mgr = AlertManager(output_file=cfg.output_file)

    # load whitelist
    wl_path = args.whitelist or cfg.whitelist_file
    try:
        with open(wl_path, "r", encoding="utf-8") as f:
            ips = [line.strip() for line in f if line.strip()]
            detector.load_whitelist(ips)
    except FileNotFoundError:
        logger.info("No whitelist found at %s; continuing", wl_path)

    if cfg.follow:
        monitor_file(args.logfile, parser, detector, alert_mgr)
    else:
        analyze_file(args.logfile, parser, detector, alert_mgr)


if __name__ == "__main__":
    main()
