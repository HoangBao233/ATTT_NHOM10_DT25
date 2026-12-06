"""
Author: Nhóm 10 (Tấn) - ĐT25
Bộ kiểm thử cho bộ đọc log Suricata (src/main.py) gồm các ca chuẩn, biên và lỗi.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from main import main, summarize_eve_alerts  # noqa: E402


def test_summarize_eve_alerts_counts_signatures(tmp_path: Path) -> None:
    """TC-01 (Chuẩn): Thống kê đúng số cảnh báo theo signature, bỏ qua non-alert."""
    eve_file = tmp_path / "eve.json"
    lines = [
        json.dumps({"event_type": "alert", "alert": {"signature": "DT25 Port Scan"}}),
        json.dumps({"event_type": "flow", "flow": {"bytes_toserver": 100}}),
        json.dumps({"event_type": "dns", "dns": {"rrname": "portal.lab.local"}}),
        json.dumps({"event_type": "alert", "alert": {"signature": "DT25 Port Scan"}}),
        json.dumps({"event_type": "alert", "alert": {"signature": "DT25 SSH Brute Force"}}),
    ]
    eve_file.write_text("\n".join(lines), encoding="utf-8")

    result = summarize_eve_alerts(eve_file)
    assert result["DT25 Port Scan"] == 2
    assert result["DT25 SSH Brute Force"] == 1
    assert len(result) == 2


def test_summarize_eve_alerts_missing_file(tmp_path: Path) -> None:
    """TC-02 (Lỗi): Ném FileNotFoundError khi tệp eve.json không tồn tại."""
    missing = tmp_path / "not_found.json"
    with pytest.raises(FileNotFoundError):
        summarize_eve_alerts(missing)


def test_summarize_eve_alerts_empty_and_blank_lines(tmp_path: Path) -> None:
    """TC-03 (Biên): Tệp eve.json rỗng hoặc chỉ chứa dòng trống trả về Counter rỗng."""
    eve_file = tmp_path / "empty_eve.json"
    eve_file.write_text("\n   \n\t\n", encoding="utf-8")

    result = summarize_eve_alerts(eve_file)
    assert len(result) == 0


def test_summarize_eve_alerts_skips_malformed_json_lines(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """TC-04 (Lỗi): Dòng JSON hỏng bị bỏ qua an toàn, không làm dừng chương trình."""
    eve_file = tmp_path / "corrupt_eve.json"
    lines = [
        "{not-valid-json",
        json.dumps({"event_type": "alert", "alert": {"signature": "DT25 DNS Anomaly"}}),
        '{"event_type": "alert", "alert": ',
    ]
    eve_file.write_text("\n".join(lines), encoding="utf-8")

    result = summarize_eve_alerts(eve_file)
    captured = capsys.readouterr()
    assert result["DT25 DNS Anomaly"] == 1
    assert len(result) == 1
    assert "lỗi JSON" in captured.out


def test_summarize_eve_alerts_missing_signature_defaults_unknown(tmp_path: Path) -> None:
    """TC-05 (Biên): Sự kiện alert thiếu khóa signature quay về 'unknown'."""
    eve_file = tmp_path / "missing_sig.json"
    lines = [
        json.dumps({"event_type": "alert", "alert": {}}),
        json.dumps({"event_type": "alert"}),
    ]
    eve_file.write_text("\n".join(lines), encoding="utf-8")

    result = summarize_eve_alerts(eve_file)
    assert result["unknown"] == 2


def test_cli_main_success_empty_and_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """TC-06 (Chuẩn & Lỗi CLI): Kiểm tra mã thoát và đầu ra CLI của main()."""
    valid_eve = tmp_path / "valid.json"
    valid_eve.write_text(
        "\n".join(
            [
                json.dumps({"event_type": "alert", "alert": {"signature": "Rule A"}}),
                json.dumps({"event_type": "alert", "alert": {"signature": "Rule B"}}),
                json.dumps({"event_type": "alert", "alert": {"signature": "Rule B"}}),
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "argv", ["main.py", "--eve", str(valid_eve)])
    assert main() == 0
    out_valid = capsys.readouterr().out
    assert "Rule B: 2" in out_valid
    assert "Rule A: 1" in out_valid

    empty_eve = tmp_path / "empty.json"
    empty_eve.write_text("", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["main.py", "--eve", str(empty_eve)])
    assert main() == 0
    assert "Chưa ghi nhận cảnh báo nào" in capsys.readouterr().out

    missing_eve = tmp_path / "missing.json"
    monkeypatch.setattr(sys, "argv", ["main.py", "--eve", str(missing_eve)])
    assert main() == 1
    assert "Không tìm thấy tệp log" in capsys.readouterr().out


def test_summarize_eve_alerts_five_rule_types_and_benign_events(tmp_path: Path) -> None:
    """TC-12 (Tích hợp mô phỏng): Tổng hợp đúng 5 loại cảnh báo ĐT25 và bỏ qua lưu lượng sạch."""
    eve_file = tmp_path / "combined_eve.json"
    events = [
        {"event_type": "dns", "dns": {"type": "query", "rrname": "portal.lab.local"}},
        {"event_type": "http", "http": {"hostname": "172.28.0.10", "url": "/"}},
        {"event_type": "flow", "proto": "TCP", "dest_port": 22},
        {"event_type": "alert", "alert": {"signature_id": 1000001, "signature": "DT25 SYN Scan"}},
        {"event_type": "alert", "alert": {"signature_id": 1000002, "signature": "DT25 SSH Brute Force"}},
        {"event_type": "alert", "alert": {"signature_id": 1000003, "signature": "DT25 [Tan] DNS Anomaly"}},
        {"event_type": "alert", "alert": {"signature_id": 1000003, "signature": "DT25 [Tan] DNS Anomaly"}},
        {"event_type": "alert", "alert": {"signature_id": 1000004, "signature": "DT25 HTTP Scan"}},
        {"event_type": "alert", "alert": {"signature_id": 1000005, "signature": "DT25 ICMP Flood"}},
    ]
    eve_file.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")

    result = summarize_eve_alerts(eve_file)
    assert sum(result.values()) == 6
    assert result["DT25 [Tan] DNS Anomaly"] == 2
    assert len(result) == 5
