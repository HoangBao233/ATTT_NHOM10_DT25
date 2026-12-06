"""
Author: Nhóm 10 (Tấn) - ĐT25
Kiểm thử ban đầu cho bộ đọc log Suricata (src/main.py).
"""

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from main import summarize_eve_alerts  # noqa: E402


def test_summarize_eve_alerts_counts_signatures(tmp_path: Path) -> None:
    eve_file = tmp_path / "eve.json"
    lines = [
        json.dumps({"event_type": "alert", "alert": {"signature": "DT25 Port Scan"}}),
        json.dumps({"event_type": "flow", "flow": {"bytes_toserver": 100}}),
        json.dumps({"event_type": "alert", "alert": {"signature": "DT25 Port Scan"}}),
        json.dumps({"event_type": "alert", "alert": {"signature": "DT25 SSH Brute Force"}}),
    ]
    eve_file.write_text("\n".join(lines), encoding="utf-8")

    result = summarize_eve_alerts(eve_file)
    assert result["DT25 Port Scan"] == 2
    assert result["DT25 SSH Brute Force"] == 1
    assert len(result) == 2


def test_summarize_eve_alerts_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "not_found.json"
    try:
        summarize_eve_alerts(missing)
    except FileNotFoundError:
        return
    raise AssertionError("Phải ném FileNotFoundError khi không có tệp log.")
