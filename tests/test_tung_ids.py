"""
Author: Nhóm 10 (Tùng) - ĐT25
Unit test cho các chức năng của Tùng:
- Tính TP, FP, TN, FN, Detection Rate, FPR, Precision, F1-score, Accuracy
- Phát hiện bất thường (ICMP rate, ICMP sweep, ICMP payload, DNS burst, Z-score)
- Kiểm tra phòng thủ Luật 5 (SID: 1000005) và dữ liệu .pcap an toàn trong lab
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import sys

import pytest
from scapy.layers.inet import ICMP, IP
from scapy.packet import Packet
from scapy.utils import rdpcap

REPO_ROOT = Path(__file__).resolve().parents[1]
LOCAL_RULES_PATH = REPO_ROOT / "config" / "local.rules"
BENIGN_PCAP_PATH = REPO_ROOT / "data" / "benign.pcap"
FLOOD_PCAP_PATH = REPO_ROOT / "data" / "rule5_icmp_flood.pcap"
EVASION_PCAP_PATH = REPO_ROOT / "data" / "rule5_icmp_evasion.pcap"
LAB_NETWORK = ipaddress.ip_network("172.28.0.0/24")

sys.path.insert(0, str(REPO_ROOT / "src"))

from main import (  # noqa: E402
    calculate_detection_rate,
    calculate_false_positive_rate,
    compute_confusion_matrix,
    detect_eve_anomalies,
    detect_traffic_anomalies,
    detect_zscore_anomalies,
    evaluate_eve_files,
    evaluate_ids_metrics,
    main,
    parse_eve_timestamp,
)


def _simulate_rule5_icmp_threshold(
    packets: list[Packet],
    *,
    threshold_count: int = 20,
    window_seconds: float = 5.0,
) -> list[float]:
    """Mô phỏng Luật 5 (SID: 1000005): alert icmp any any -> $HOME_NET any (itype:8; threshold:count 20, seconds 5)."""
    by_src: dict[str, list[float]] = {}
    for pkt in packets:
        if not pkt.haslayer(IP) or not pkt.haslayer(ICMP):
            continue
        ip_layer = pkt[IP]
        icmp_layer = pkt[ICMP]
        if icmp_layer.type != 8:
            continue
        if ipaddress.ip_address(ip_layer.dst) not in LAB_NETWORK:
            continue
        by_src.setdefault(ip_layer.src, []).append(float(pkt.time))

    alert_timestamps: list[float] = []
    for timestamps in by_src.values():
        ordered = sorted(timestamps)
        left = 0
        last_alert_window_end = -1.0
        for right, ts_r in enumerate(ordered):
            while ts_r - ordered[left] > window_seconds:
                left += 1
            count = right - left + 1
            if count >= threshold_count and ts_r > last_alert_window_end:
                alert_timestamps.append(ts_r)
                last_alert_window_end = ts_r + window_seconds
    return alert_timestamps


def _packets_to_eve_events(packets: list[Packet]) -> list[dict[str, object]]:
    """Chuyển danh sách gói tin Scapy sang cấu trúc sự kiện giống Suricata eve.json để kiểm thử."""
    events: list[dict[str, object]] = []
    for pkt in packets:
        if not pkt.haslayer(IP) or not pkt.haslayer(ICMP):
            continue
        events.append(
            {
                "timestamp": float(pkt.time),
                "event_type": "icmp",
                "proto": "ICMP",
                "src_ip": pkt[IP].src,
                "dest_ip": pkt[IP].dst,
                "icmp_type": int(pkt[ICMP].type),
                "payload_len": len(bytes(pkt[ICMP].payload)),
            }
        )
    return events


def test_confusion_matrix_and_rates_standard() -> None:
    """Kiểm tra tính đúng TP, FP, TN, FN, Detection Rate, FPR, Precision, Accuracy."""
    y_true = [1, 1, 1, 1, 1, 1, 0, 0, 0, 0]
    y_pred = [1, 1, 1, 1, 0, 0, 1, 0, 0, 0]

    tp, fp, tn, fn = compute_confusion_matrix(y_true, y_pred)
    assert (tp, fp, tn, fn) == (4, 1, 3, 2)
    assert calculate_detection_rate(tp, fn) == pytest.approx(4 / 6)
    assert calculate_false_positive_rate(fp, tn) == pytest.approx(1 / 4)

    metrics = evaluate_ids_metrics(y_true, y_pred)
    assert metrics.tp == 4
    assert metrics.fp == 1
    assert metrics.tn == 3
    assert metrics.fn == 2
    assert metrics.detection_rate == pytest.approx(4 / 6)
    assert metrics.false_positive_rate == pytest.approx(1 / 4)
    assert metrics.precision == pytest.approx(4 / 5)
    assert metrics.accuracy == pytest.approx(7 / 10)
    assert metrics.f1_score == pytest.approx(2 * (4 / 5) * (4 / 6) / ((4 / 5) + (4 / 6)))
    assert metrics.to_dict()["tp"] == 4


def test_metrics_edge_cases_and_validation() -> None:
    """Kiểm tra biên chia cho 0 và kiểm tra đầu vào sai định dạng."""
    assert calculate_detection_rate(0, 0) == 0.0
    assert calculate_false_positive_rate(0, 0) == 0.0

    only_negatives = evaluate_ids_metrics([False, False], [False, False])
    assert only_negatives.detection_rate == 0.0
    assert only_negatives.false_positive_rate == 0.0
    assert only_negatives.tn == 2

    with pytest.raises(ValueError):
        compute_confusion_matrix([1, 0], [1])
    with pytest.raises(ValueError):
        compute_confusion_matrix([], [])
    with pytest.raises(ValueError):
        compute_confusion_matrix([1, 2], [1, 0])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        calculate_detection_rate(-1, 2)
    with pytest.raises(ValueError):
        calculate_false_positive_rate(0, -3)


def test_evaluate_eve_files_and_cli_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Kiểm tra đánh giá trực tiếp trên các tệp eve.json có nhãn và CLI --eval-manifest."""
    attack_hit = tmp_path / "attack_hit.json"
    attack_hit.write_text(
        json.dumps({"event_type": "alert", "alert": {"signature_id": 1000005, "signature": "ICMP Flood"}}),
        encoding="utf-8",
    )
    attack_miss = tmp_path / "attack_miss.json"
    attack_miss.write_text(
        json.dumps({"event_type": "flow", "proto": "ICMP"}),
        encoding="utf-8",
    )
    benign_clean = tmp_path / "benign_clean.json"
    benign_clean.write_text(
        json.dumps({"event_type": "icmp", "proto": "ICMP"}),
        encoding="utf-8",
    )
    benign_fp = tmp_path / "benign_fp.json"
    benign_fp.write_text(
        json.dumps({"event_type": "alert", "alert": {"signature_id": 1000005, "signature": "FP"}}),
        encoding="utf-8",
    )

    metrics = evaluate_eve_files(
        [
            (attack_hit, True),
            (attack_miss, True),
            (benign_clean, False),
            (benign_fp, False),
        ],
        sid_filter=1000005,
    )
    assert (metrics.tp, metrics.fp, metrics.tn, metrics.fn) == (1, 1, 1, 1)
    assert metrics.detection_rate == pytest.approx(0.5)
    assert metrics.false_positive_rate == pytest.approx(0.5)

    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            [
                {"eve": str(attack_hit), "is_attack": True},
                {"eve": str(benign_clean), "is_attack": False},
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "argv", ["main.py", "--eval-manifest", str(manifest), "--sid", "1000005"])
    assert main() == 0
    out = capsys.readouterr().out
    assert "TP: 1, FP: 0, TN: 1, FN: 0" in out
    assert "Detection Rate (TPR): 1.0000 (100.00%)" in out
    assert "False Positive Rate (FPR): 0.0000 (0.00%)" in out


def test_parse_eve_timestamp_and_zscore() -> None:
    """Kiểm tra phân tích dấu thời gian Suricata và phát hiện Z-score."""
    ts_iso = parse_eve_timestamp("2026-12-06T12:00:00.500000+0000")
    ts_z = parse_eve_timestamp("2026-12-06T12:00:00.500000Z")
    assert ts_iso == pytest.approx(ts_z)
    assert parse_eve_timestamp(1765000000) == pytest.approx(1765000000.0)

    with pytest.raises(ValueError):
        parse_eve_timestamp("")

    # Baseline mean=2.0, std=1.0; giá trị 8.0 có z=6.0 >= 3.0 -> bất thường
    anomalies = detect_zscore_anomalies([1, 2, 3, 8, 2], baseline_mean=2.0, baseline_std=1.0, z_threshold=3.0)
    assert len(anomalies) == 1
    assert anomalies[0][0] == 3
    assert anomalies[0][2] == pytest.approx(6.0)


def test_anomaly_detection_zero_fp_on_benign_and_catches_evasion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Kiểm tra 0 báo động sai trên benign.pcap và bắt được cả ICMP evasion lẫn DNS chunking evasion."""
    benign_packets = rdpcap(str(BENIGN_PCAP_PATH))
    benign_events = _packets_to_eve_events(benign_packets)
    assert detect_traffic_anomalies(benign_events) == []

    # Tạo sự kiện hỗn hợp: slow ICMP evasion + ICMP sweep + DNS tunneling chunked + ICMP payload lớn
    base = 1765000500.0
    events: list[dict[str, object]] = []
    # 1) Slow ICMP evasion (12 gói trong 4.4s -> né threshold 20 của Luật 5)
    for i in range(12):
        events.append(
            {
                "timestamp": base + i * 0.4,
                "event_type": "icmp",
                "proto": "ICMP",
                "src_ip": "172.28.0.20",
                "dest_ip": "172.28.0.10",
                "icmp_type": 8,
                "payload_len": 32,
            }
        )
    # 2) ICMP host sweep tới 6 đích trong 1s
    for idx in range(6):
        events.append(
            {
                "timestamp": base + 20.0 + idx * 0.1,
                "event_type": "icmp",
                "proto": "ICMP",
                "src_ip": "172.28.0.21",
                "dest_ip": f"172.28.0.{10 + idx}",
                "icmp_type": 8,
                "payload_len": 32,
            }
        )
    # 3) ICMP payload lớn (512 bytes)
    events.append(
        {
            "timestamp": base + 40.0,
            "event_type": "icmp",
            "proto": "ICMP",
            "src_ip": "172.28.0.22",
            "dest_ip": "172.28.0.10",
            "icmp_type": 8,
            "payload_len": 512,
        }
    )
    # 4) DNS chunked tunneling (15 truy vấn trong 0.7s như TC-09, hỗ trợ cả type='request' của Suricata 8)
    for idx in range(15):
        events.append(
            {
                "timestamp": base + 60.0 + idx * 0.05,
                "event_type": "dns",
                "src_ip": "172.28.0.20",
                "dest_ip": "172.28.0.10",
                "dns": {"type": "request", "queries": [{"rrname": f"c{idx:02d}.exfil.lab.local"}]},
            }
        )

    findings = detect_traffic_anomalies(events)
    categories = {f.category for f in findings}
    assert categories == {
        "icmp_rate_anomaly",
        "icmp_sweep_anomaly",
        "icmp_payload_anomaly",
        "dns_burst_anomaly",
    }

    eve_file = tmp_path / "anomaly_eve.json"
    eve_file.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
    assert len(detect_eve_anomalies(eve_file)) == 4

    monkeypatch.setattr(sys, "argv", ["main.py", "--eve", str(eve_file), "--anomaly"])
    assert main() == 0
    out = capsys.readouterr().out
    assert "Phát hiện bất thường bổ sung" in out
    assert "icmp_rate_anomaly" in out
    assert "dns_burst_anomaly" in out


def test_rule5_syntax_and_defensive_pcap_validation() -> None:
    """Kiểm tra Luật 5 (SID: 1000005) đúng cú pháp phòng thủ, 0 FP trên benign.pcap và bắt được ICMP flood."""
    text = LOCAL_RULES_PATH.read_text(encoding="utf-8")
    active_rules = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    rule5_lines = [line for line in active_rules if "sid:1000005;" in line]
    assert len(rule5_lines) == 1
    rule5 = rule5_lines[0]
    assert rule5.startswith("alert icmp any any -> $HOME_NET any")
    assert "itype:8;" in rule5
    assert "threshold:type both, track by_src, count 20, seconds 5;" in rule5
    assert "classtype:attempted-dos;" in rule5
    assert "rev:1;" in rule5

    # Xác nhận không làm mất khối của Bảo (1-2), Tấn (3), Quang (4)
    assert "sid:1000003;" in text
    for sid in ("1000001", "1000002", "1000004"):
        assert f"SID: {sid}" in text

    # 1. Tập sạch trên repo: 0 cảnh báo (FPR = 0)
    assert BENIGN_PCAP_PATH.exists()
    benign_pkts = rdpcap(str(BENIGN_PCAP_PATH))
    assert _simulate_rule5_icmp_threshold(benign_pkts) == []

    # 2. Nếu có dữ liệu .pcap cục bộ của Luật 5 & né tránh (tạm giữ local), kiểm chứng thêm
    if FLOOD_PCAP_PATH.exists() and EVASION_PCAP_PATH.exists():
        flood_pkts = rdpcap(str(FLOOD_PCAP_PATH))
        evasion_pkts = rdpcap(str(EVASION_PCAP_PATH))

        for pkt in flood_pkts + evasion_pkts:
            assert pkt.haslayer(IP) and pkt.haslayer(ICMP)
            assert ipaddress.ip_address(pkt[IP].src) in LAB_NETWORK
            assert ipaddress.ip_address(pkt[IP].dst) in LAB_NETWORK

        assert len(_simulate_rule5_icmp_threshold(flood_pkts)) == 1
        assert _simulate_rule5_icmp_threshold(evasion_pkts) == []
        evasion_findings = detect_traffic_anomalies(_packets_to_eve_events(evasion_pkts))
        assert any(f.category == "icmp_rate_anomaly" for f in evasion_findings)


def test_rule5_threshold_boundary_and_echo_reply_ignored() -> None:
    """Kiểm tra biên ngưỡng count 20 / 5s của Luật 5 và bỏ qua chiều ICMP Echo Reply (type=0)."""
    from scapy.layers.l2 import Ether

    base = 1765000900.0
    echo_19 = [
        (
            Ether()
            / IP(src="172.28.0.20", dst="172.28.0.10")
            / ICMP(type=8, code=0, id=1, seq=i + 1)
        )
        for i in range(19)
    ]
    for i, pkt in enumerate(echo_19):
        pkt.time = base + i * 0.2
    assert _simulate_rule5_icmp_threshold(echo_19) == []

    pkt_20 = (
        Ether()
        / IP(src="172.28.0.20", dst="172.28.0.10")
        / ICMP(type=8, code=0, id=1, seq=20)
    )
    pkt_20.time = base + 19 * 0.2
    assert len(_simulate_rule5_icmp_threshold(echo_19 + [pkt_20])) == 1

    replies_25 = [
        (
            Ether()
            / IP(src="172.28.0.10", dst="172.28.0.20")
            / ICMP(type=0, code=0, id=1, seq=i + 1)
        )
        for i in range(25)
    ]
    for i, pkt in enumerate(replies_25):
        pkt.time = base + i * 0.05
    assert _simulate_rule5_icmp_threshold(replies_25) == []


def test_suricata8_benign_icmp_flow_no_false_positive() -> None:
    """Kiểm chứng tương thích eve.json Suricata 8.0.8 trên flow ICMP lành tính (không báo động sai)."""
    # 1) Cấu trúc bản ghi thực tế của Suricata 8.0.8 khi đọc benign.pcap + ping dài 15 gói (870B > 256B tổng flow)
    benign_suricata8_events: list[dict[str, object]] = [
        {
            "timestamp": "2025-12-06T05:46:40.000000+0000",
            "event_type": "flow",
            "src_ip": "172.28.0.20",
            "dest_ip": "172.28.0.10",
            "proto": "ICMP",
            "icmp_type": 8,
            "icmp_code": 0,
            "response_icmp_type": 0,
            "response_icmp_code": 0,
            "flow": {
                "pkts_toserver": 4,
                "pkts_toclient": 4,
                "bytes_toserver": 232,
                "bytes_toclient": 232,
                "start": "2025-12-06T05:46:52.000000+0000",
                "end": "2025-12-06T05:46:55.008000+0000",
            },
        },
        {
            "timestamp": "2025-12-06T05:47:00.000000+0000",
            "event_type": "flow",
            "src_ip": "172.28.0.20",
            "dest_ip": "172.28.0.10",
            "proto": "ICMP",
            "icmp_type": 8,
            "icmp_code": 0,
            "flow": {
                "pkts_toserver": 15,
                "pkts_toclient": 15,
                "bytes_toserver": 870,
                "bytes_toclient": 870,
                "start": "2025-12-06T05:47:00.000000+0000",
                "end": "2025-12-06T05:47:14.000000+0000",
            },
        },
        {
            "timestamp": "2025-12-06T05:48:00.000000+0000",
            "event_type": "flow",
            "src_ip": "172.28.0.20",
            "dest_ip": "172.28.0.10",
            "proto": "ICMP",
            "icmp_type": 8,
            "flow": {"bytes_toserver": 400},
        },
        {
            "timestamp": "2025-12-06T05:46:40.000000+0000",
            "event_type": "dns",
            "src_ip": "172.28.0.20",
            "dest_ip": "172.28.0.10",
            "dns": {"type": "request", "queries": [{"rrname": "portal.lab.local"}]},
        },
    ]

    assert detect_traffic_anomalies(benign_suricata8_events) == []
