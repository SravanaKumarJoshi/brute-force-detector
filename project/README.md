# Brute Force Detector

Simple Python tool to detect brute force login attempts from logs.

Usage:

```
python brute_force_detector.py --logfile login_attempts.log --config config.json
```

Features:
- Threshold-based detection with sliding windows
- Whitelist support
- Real-time follow mode (`--follow`)
- JSON report output

Files:
- `bf_detector/` package contains core modules
- `brute_force_detector.py` main CLI
- `config.json`, `whitelist_ips.txt`, sample `login_attempts.log`

Requirements: Python 3.8+, optional `python-dateutil` for flexible timestamp parsing.
