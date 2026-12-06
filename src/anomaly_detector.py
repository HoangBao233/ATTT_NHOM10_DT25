"""
Author: Nhóm 10 (Tùng) - ĐT25
Bộ phát hiện bất thường dựa trên hành vi & thống kê (bổ sung cho Suricata signature-based).
"""

from __future__ import annotations

import math
import re
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AnomalyFinding:
    """Biểu diễn một phát hiện bất thường từ dữ liệu log Suricata EVE."""

    detector: str
    src_ip: str
    reason: str
    score: float


def shannon_entropy(text: str) -> float:
    """Tính entropy Shannon (bit/ký tự) cho một chuỗi."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _detect_slow_port_scan(
    events: list[dict[str, Any]],
    port_threshold: int = 8,
) -> list[AnomalyFinding]:
    """Phát hiện quét cổng chậm bằng cách đếm số cổng đích TCP khác nhau theo nguồn."""
    ports_by_src: dict[str, set[int]] = defaultdict(set)
    for event in events:
        if event.get("event_type") != "flow" or event.get("proto") != "TCP":
            continue
        src_ip = event.get("src_ip")
        dest_port = event.get("dest_port")
        if isinstance(src_ip, str) and isinstance(dest_port, int):
            ports_by_src[src_ip].add(dest_port)

    findings: list[AnomalyFinding] = []
    for src_ip, ports in sorted(ports_by_src.items()):
        if len(ports) >= port_threshold:
            findings.append(
                AnomalyFinding(
                    detector="anomaly_port_scan",
                    src_ip=src_ip,
                    reason=f"So cong dich TCP khac nhau={len(ports)} >= {port_threshold} trong phien",
                    score=float(len(ports)),
                )
            )
    return findings


def _detect_slow_ssh_bruteforce(
    events: list[dict[str, Any]],
    flow_threshold: int = 5,
) -> list[AnomalyFinding]:
    """Phát hiện dò mật khẩu SSH tốc độ chậm vượt ra ngoài cửa sổ thời gian của rule."""
    ssh_flows_by_src: dict[str, int] = defaultdict(int)
    for event in events:
        if event.get("event_type") == "flow" and event.get("dest_port") == 22:
            src_ip = event.get("src_ip")
            if isinstance(src_ip, str):
                ssh_flows_by_src[src_ip] += 1

    findings: list[AnomalyFinding] = []
    for src_ip, count in sorted(ssh_flows_by_src.items()):
        if count >= flow_threshold:
            findings.append(
                AnomalyFinding(
                    detector="anomaly_ssh_bruteforce",
                    src_ip=src_ip,
                    reason=f"Tong luong SSH trong phien={count} >= {flow_threshold}",
                    score=float(count),
                )
            )
    return findings


def _extract_dns_query_names(dns_obj: dict[str, Any]) -> list[str]:
    """Trích xuất tên miền truy vấn từ log DNS Suricata (hỗ trợ cả EVE v2 và v3)."""
    dns_type = dns_obj.get("type")
    if dns_type not in {"query", "request"}:
        return []
    names: list[str] = []
    if isinstance(dns_obj.get("rrname"), str):
        names.append(dns_obj["rrname"])
    queries = dns_obj.get("queries")
    if isinstance(queries, list):
        for item in queries:
            if isinstance(item, dict) and isinstance(item.get("rrname"), str):
                names.append(item["rrname"])
    return [name.strip(".") for name in names if name.strip(".")]


def _detect_dns_anomaly(
    events: list[dict[str, Any]],
    entropy_threshold: float = 3.3,
    label_len_threshold: int = 24,
    total_len_threshold: int = 50,
) -> list[AnomalyFinding]:
    """Phát hiện truy vấn DNS có entropy cao hoặc độ dài bất thường (DNS tunneling)."""
    findings: list[AnomalyFinding] = []
    seen: set[tuple[str, str]] = set()
    for event in events:
        if event.get("event_type") != "dns":
            continue
        dns_obj = event.get("dns", {})
        if not isinstance(dns_obj, dict):
            continue
        src_ip = str(event.get("src_ip", "unknown"))
        for rrname in _extract_dns_query_names(dns_obj):
            if (src_ip, rrname) in seen:
                continue

            left_label = rrname.split(".")[0]
            entropy = shannon_entropy(left_label)
            is_high_entropy = len(left_label) >= label_len_threshold and entropy >= entropy_threshold
            is_oversized = len(rrname) >= total_len_threshold
            if is_high_entropy or is_oversized:
                seen.add((src_ip, rrname))
                findings.append(
                    AnomalyFinding(
                        detector="anomaly_dns_tunneling",
                        src_ip=src_ip,
                        reason=(
                            f"DNS='{rrname[:45]}' len={len(rrname)} "
                            f"label_len={len(left_label)} entropy={entropy:.2f}"
                        ),
                        score=round(entropy, 3),
                    )
                )
    return findings


_SQLI_KEYWORDS = ("union", "select", "sleep", "benchmark", "information_schema", "waitfor")


def _score_http_uri_obfuscation(uri: str) -> tuple[int, list[str]]:
    """Chấm điểm bất thường của URI HTTP (phát hiện chèn comment SQL, mã hóa kép)."""
    reasons: list[str] = []
    score = 0

    if "%25" in uri.lower():
        score += 2
        reasons.append("double-url-encoding(%25)")

    decoded_once = urllib.parse.unquote(uri)
    decoded_twice = urllib.parse.unquote(decoded_once)
    normalized = re.sub(r"/\*.*?\*/", " ", decoded_twice).lower()

    if "/*" in decoded_twice or "*/" in decoded_twice:
        score += 2
        reasons.append("inline-sql-comment")

    matched_kw = [kw for kw in _SQLI_KEYWORDS if re.search(rf"\b{kw}\b", normalized)]
    if len(matched_kw) >= 2:
        score += 2
        reasons.append(f"sql-keywords({','.join(matched_kw)})")

    special_chars = sum(normalized.count(ch) for ch in ("'", '"', ";", "--"))
    if special_chars >= 2:
        score += 1
        reasons.append(f"special-chars={special_chars}")

    return score, reasons


def _detect_http_evasion(
    events: list[dict[str, Any]],
    score_threshold: int = 2,
) -> list[AnomalyFinding]:
    """Phát hiện payload HTTP SQLi đã làm rối nhằm né luật chữ ký."""
    findings: list[AnomalyFinding] = []
    seen: set[tuple[str, str]] = set()
    for event in events:
        if event.get("event_type") != "http":
            continue
        http_obj = event.get("http", {})
        uri = str(http_obj.get("url", ""))
        src_ip = str(event.get("src_ip", "unknown"))
        if not uri or (src_ip, uri) in seen:
            continue

        score, reasons = _score_http_uri_obfuscation(uri)
        if score >= score_threshold:
            seen.add((src_ip, uri))
            findings.append(
                AnomalyFinding(
                    detector="anomaly_http_evasion",
                    src_ip=src_ip,
                    reason=f"URI='{uri[:60]}' score={score} ({', '.join(reasons)})",
                    score=float(score),
                )
            )
    return findings


def _detect_icmp_volume(
    events: list[dict[str, Any]],
    icmp_threshold: int = 8,
) -> list[AnomalyFinding]:
    """Phát hiện lưu lượng ICMP vượt ngưỡng cơ sở theo nguồn."""
    icmp_pkts_by_src: dict[str, int] = defaultdict(int)
    for event in events:
        if event.get("event_type") != "flow" or event.get("proto") != "ICMP":
            continue
        src_ip = event.get("src_ip")
        flow_obj = event.get("flow", {})
        pkts = int(flow_obj.get("pkts_toserver", 1) or 1)
        if isinstance(src_ip, str):
            icmp_pkts_by_src[src_ip] += pkts

    findings: list[AnomalyFinding] = []
    for src_ip, count in sorted(icmp_pkts_by_src.items()):
        if count >= icmp_threshold:
            findings.append(
                AnomalyFinding(
                    detector="anomaly_icmp_flood",
                    src_ip=src_ip,
                    reason=f"ICMP pkts_toserver={count} >= {icmp_threshold}",
                    score=float(count),
                )
            )
    return findings


def detect_anomalies(events: list[dict[str, Any]]) -> list[AnomalyFinding]:
    """Chạy toàn bộ các bộ phát hiện bất thường trên danh sách sự kiện EVE."""
    findings: list[AnomalyFinding] = []
    findings.extend(_detect_slow_port_scan(events))
    findings.extend(_detect_slow_ssh_bruteforce(events))
    findings.extend(_detect_dns_anomaly(events))
    findings.extend(_detect_http_evasion(events))
    findings.extend(_detect_icmp_volume(events))
    return findings
