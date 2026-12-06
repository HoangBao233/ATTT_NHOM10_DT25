"""
Author: Nhóm 10 (Tấn) - ĐT25
Kiểm thử mở rộng cho phân tích log Suricata, phát hiện bất thường và tính chỉ số.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from anomaly_detector import detect_anomalies, shannon_entropy  # noqa: E402
from main import (  # noqa: E402
    compute_metrics,
    evaluate_scenario,
    export_reports,
    parse_eve_json,
    summarize_eve_alerts,
)


def test_parse_empty_eve_file(tmp_path: Path) -> None:
    eve = tmp_path / "empty.json"
    eve.write_text("", encoding="utf-8")
    events, malformed = parse_eve_json(eve)
    assert events == []
    assert malformed == 0
    assert len(summarize_eve_alerts(eve)) == 0


def test_parse_malformed_lines_skipped(tmp_path: Path) -> None:
    eve = tmp_path / "corrupt.json"
    valid = json.dumps({"event_type": "flow", "proto": "TCP", "src_ip": "172.28.0.20", "dest_port": 80})
    eve.write_text(f"{valid}\n{{bad-json\n[1, 2, 3]\n", encoding="utf-8")
    events, malformed = parse_eve_json(eve)
    assert len(events) == 1
    assert malformed == 2


def test_slow_port_scan_anomaly_threshold() -> None:
    benign = [
        {"event_type": "flow", "proto": "TCP", "src_ip": "172.28.0.20", "dest_port": p}
        for p in (22, 80, 443)
    ]
    scan = [
        {"event_type": "flow", "proto": "TCP", "src_ip": "172.28.0.20", "dest_port": p}
        for p in range(20, 30)
    ]
    assert detect_anomalies(benign) == []
    findings = detect_anomalies(scan)
    assert len(findings) == 1
    assert findings[0].detector == "anomaly_port_scan"


def test_slow_ssh_bruteforce_boundary() -> None:
    four_logins = [
        {"event_type": "flow", "proto": "TCP", "src_ip": "172.28.0.20", "dest_port": 22}
        for _ in range(4)
    ]
    five_logins = [
        {"event_type": "flow", "proto": "TCP", "src_ip": "172.28.0.20", "dest_port": 22}
        for _ in range(5)
    ]
    assert detect_anomalies(four_logins) == []
    findings = detect_anomalies(five_logins)
    assert len(findings) == 1
    assert findings[0].detector == "anomaly_ssh_bruteforce"


def test_dns_entropy_boundary() -> None:
    benign = [
        {"event_type": "dns", "src_ip": "172.28.0.20", "dns": {"type": "query", "rrname": "uet.vnu.edu.vn"}}
    ]
    tunnel = [
        {
            "event_type": "dns",
            "src_ip": "172.28.0.20",
            "dns": {"type": "query", "rrname": "k9x4m2p8q7r1w5z3v6n8b2c4d9f1.exfil.lab"},
        }
    ]
    tunnel_v3 = [
        {
            "event_type": "dns",
            "src_ip": "172.28.0.20",
            "dns": {
                "version": 3,
                "type": "request",
                "queries": [{"rrname": "k9x4m2p8q7r1w5z3v6n8b2c4d9f1.exfil.lab", "rrtype": "A"}],
            },
        }
    ]
    assert shannon_entropy("k9x4m2p8q7r1w5z3v6n8b2c4d9f1") >= 3.3
    assert detect_anomalies(benign) == []
    findings = detect_anomalies(tunnel)
    assert len(findings) == 1
    assert findings[0].detector == "anomaly_dns_tunneling"
    findings_v3 = detect_anomalies(tunnel_v3)
    assert len(findings_v3) == 1
    assert findings_v3[0].detector == "anomaly_dns_tunneling"


def test_http_evasion_obfuscation_and_double_encoding() -> None:
    benign = [
        {"event_type": "http", "src_ip": "172.28.0.20", "http": {"url": "/search?q=suricata+ids"}}
    ]
    evasion_comment = [
        {"event_type": "http", "src_ip": "172.28.0.20", "http": {"url": "/search?q=1/**/UnIoN/**/SeLeCt/**/1,2"}}
    ]
    evasion_encoded = [
        {
            "event_type": "http",
            "src_ip": "172.28.0.20",
            "http": {"url": "/search?q=%2555%254e%2549%254f%254e%2520%2553%2545%254c%2545%2543%2554"},
        }
    ]
    assert detect_anomalies(benign) == []
    assert detect_anomalies(evasion_comment)[0].detector == "anomaly_http_evasion"
    assert detect_anomalies(evasion_encoded)[0].detector == "anomaly_http_evasion"


def test_icmp_flood_boundary() -> None:
    normal_ping = [
        {"event_type": "flow", "proto": "ICMP", "src_ip": "172.28.0.20", "flow": {"pkts_toserver": 4}}
    ]
    flood_ping = [
        {"event_type": "flow", "proto": "ICMP", "src_ip": "172.28.0.20", "flow": {"pkts_toserver": 15}}
    ]
    assert detect_anomalies(normal_ping) == []
    assert detect_anomalies(flood_ping)[0].detector == "anomaly_icmp_flood"


def test_evaluate_and_export_reports(tmp_path: Path) -> None:
    benign_eve = tmp_path / "benign.json"
    benign_eve.write_text(
        json.dumps({"event_type": "http", "src_ip": "172.28.0.20", "http": {"url": "/"}}) + "\n",
        encoding="utf-8",
    )
    evasion_eve = tmp_path / "evasion.json"
    evasion_eve.write_text(
        json.dumps({"event_type": "http", "src_ip": "172.28.0.20", "http": {"url": "/search?q=1/**/UnIoN/**/SeLeCt"}}) + "\n",
        encoding="utf-8",
    )

    r1 = evaluate_scenario("S1", "Benign", "benign", "baseline", benign_eve)
    r2 = evaluate_scenario("S2", "SQLi Evasion", "attack", "evasion", evasion_eve)

    sig_m = compute_metrics([r1, r2], "signature")
    hyb_m = compute_metrics([r1, r2], "hybrid")
    assert sig_m.detection_rate_tpr == 0.0
    assert hyb_m.detection_rate_tpr == 1.0
    assert hyb_m.false_positive_rate_fpr == 0.0

    out_dir = tmp_path / "evidence"
    export_reports([r1, r2], out_dir)
    assert (out_dir / "detection_metrics.csv").exists()
    assert (out_dir / "detection_metrics.json").exists()
    assert (out_dir / "detection_metrics.md").exists()
