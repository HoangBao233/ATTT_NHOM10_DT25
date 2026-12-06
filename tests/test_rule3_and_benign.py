"""
Author: Nhóm 10 (Tấn) - ĐT25
Kiểm thử cho Luật 3 (SID 1000003 - DNS bất thường), kịch bản né tránh,
và tập dữ liệu traffic sạch data/benign.pcap.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet
from scapy.utils import rdpcap

REPO_ROOT = Path(__file__).resolve().parents[1]
LOCAL_RULES_PATH = REPO_ROOT / "config" / "local.rules"
BENIGN_PCAP_PATH = REPO_ROOT / "data" / "benign.pcap"
DNS_MAX_NORMAL_LEN = 50


def _extract_active_rules(rules_path: Path) -> list[str]:
    lines = rules_path.read_text(encoding="utf-8").splitlines()
    return [
        line.strip()
        for line in lines
        if line.strip() and not line.strip().startswith("#")
    ]


def _simulate_rule3_match(pkt: Packet, threshold: int = DNS_MAX_NORMAL_LEN) -> bool:
    """Mô phỏng điều kiện khớp của Luật 3: flow to_server (port 53), dns.query bsize > threshold."""
    if not pkt.haslayer(DNS) or not pkt.haslayer(UDP):
        return False
    udp = pkt[UDP]
    dns = pkt[DNS]
    if udp.dport != 53 or dns.qr != 0 or not dns.qd:
        return False
    qname = dns.qd[0].qname.decode("ascii", errors="ignore").rstrip(".")
    return len(qname.encode("ascii")) > threshold


def test_rule3_present_and_well_formed_without_altering_peers() -> None:
    """TC-07 (Chuẩn): Luật 3 (SID 1000003) hợp lệ và không ảnh hưởng phần giữ chỗ của các bạn khác."""
    text = LOCAL_RULES_PATH.read_text(encoding="utf-8")
    active_rules = _extract_active_rules(LOCAL_RULES_PATH)

    rule3_lines = [line for line in active_rules if "sid:1000003;" in line]
    assert len(rule3_lines) == 1
    rule3 = rule3_lines[0]
    assert rule3.startswith("alert dns any any -> any 53")
    assert "flow:to_server;" in rule3
    assert "dns.query;" in rule3
    assert "bsize:>50;" in rule3
    assert "msg:" in rule3
    assert "rev:1;" in rule3

    # Xác nhận giữ nguyên các khối phân công của Bảo (1-2), Quang (4), Tùng (5).
    for expected_sid in ("1000001", "1000002", "1000004", "1000005"):
        assert f"SID: {expected_sid}" in text


def test_rule3_dns_length_boundary_and_direction() -> None:
    """TC-08 (Biên): Kiểm tra biên bsize:>50 (50 byte không cảnh báo, 51 byte cảnh báo) và hướng to_server."""
    suffix = ".lab.local"
    qname_50 = ("a" * (50 - len(suffix))) + suffix
    qname_51 = ("a" * (51 - len(suffix))) + suffix
    assert len(qname_50) == 50
    assert len(qname_51) == 51

    pkt_50 = (
        Ether()
        / IP(src="172.28.0.20", dst="172.28.0.10")
        / UDP(sport=54000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=qname_50))
    )
    pkt_51 = (
        Ether()
        / IP(src="172.28.0.20", dst="172.28.0.10")
        / UDP(sport=54001, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=qname_51))
    )
    pkt_response = (
        Ether()
        / IP(src="172.28.0.10", dst="172.28.0.20")
        / UDP(sport=53, dport=54001)
        / DNS(
            qr=1,
            qd=DNSQR(qname=qname_51),
            an=DNSRR(rrname=qname_51, type="A", rdata="172.28.0.10"),
        )
    )

    assert _simulate_rule3_match(pkt_50) is False
    assert _simulate_rule3_match(pkt_51) is True
    assert _simulate_rule3_match(pkt_response) is False


def test_rule3_evasion_short_chunked_dns_and_anomaly_signal() -> None:
    """TC-09 (Né tránh): Chia nhỏ dữ liệu DNS <= 50 byte qua mặt chữ ký, nhưng bị bắt bởi bất thường tần suất."""
    chunks = [f"c{i:02d}-4f8a9b1c.exfil.lab.local" for i in range(15)]
    pkts = []
    for idx, qname in enumerate(chunks):
        assert len(qname) <= DNS_MAX_NORMAL_LEN
        pkt = (
            Ether()
            / IP(src="172.28.0.20", dst="172.28.0.10")
            / UDP(sport=55000 + idx, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = 1765000100.0 + idx * 0.05  # 15 truy vấn trong 0.7 giây
        pkts.append(pkt)

    # Luật chữ ký bsize:>50 bỏ sót toàn bộ 15 gói (False Negative = 15)
    signature_hits = sum(1 for pkt in pkts if _simulate_rule3_match(pkt))
    assert signature_hits == 0

    # Chỉ báo phát hiện bất thường theo cửa sổ thời gian (ví dụ > 10 truy vấn DNS trong 2 giây)
    duration = float(pkts[-1].time) - float(pkts[0].time)
    assert duration < 2.0
    assert len(pkts) > 10


def test_benign_pcap_structure_and_lab_protocols() -> None:
    """TC-10 (Chuẩn): Tệp data/benign.pcap tồn tại, đúng subnet lab và đủ 4 giao thức sạch."""
    assert BENIGN_PCAP_PATH.exists(), "Chưa có tệp data/benign.pcap."
    assert BENIGN_PCAP_PATH.stat().st_size > 0

    packets = rdpcap(str(BENIGN_PCAP_PATH))
    assert len(packets) >= 30

    lab_net = ipaddress.ip_network("172.28.0.0/24")
    has_dns = False
    has_http = False
    has_ssh = False
    has_icmp = False

    for pkt in packets:
        assert pkt.haslayer(IP)
        assert ipaddress.ip_address(pkt[IP].src) in lab_net
        assert ipaddress.ip_address(pkt[IP].dst) in lab_net

        if pkt.haslayer(UDP) and (pkt[UDP].dport == 53 or pkt[UDP].sport == 53):
            has_dns = True
        if pkt.haslayer(TCP) and (pkt[TCP].dport == 80 or pkt[TCP].sport == 80):
            has_http = True
        if pkt.haslayer(TCP) and (pkt[TCP].dport == 22 or pkt[TCP].sport == 22):
            has_ssh = True
        if pkt.haslayer(ICMP):
            has_icmp = True

    assert has_dns and has_http and has_ssh and has_icmp


def test_benign_pcap_zero_false_positives_for_rule3_and_safe_rates() -> None:
    """TC-11 (Chuẩn - Sạch): Tập benign.pcap không có truy vấn DNS > 50 byte hay burst tấn công."""
    packets = rdpcap(str(BENIGN_PCAP_PATH))

    dns_queries = [
        pkt for pkt in packets if pkt.haslayer(DNS) and pkt[DNS].qr == 0
    ]
    assert len(dns_queries) >= 5
    assert all(not _simulate_rule3_match(pkt) for pkt in dns_queries)

    # Kiểm tra các truy vấn tên miền đều theo định dạng tên miền sạch thông thường
    for pkt in dns_queries:
        qname = pkt[DNS].qd[0].qname.decode("ascii").rstrip(".")
        assert re.fullmatch(r"[a-z0-9.-]+", qname) is not None
        assert len(qname) <= DNS_MAX_NORMAL_LEN

    # Kiểm tra SSH SYN chỉ có 1 phiên và ICMP echo request chỉ là ping định kỳ
    ssh_syns = [
        pkt
        for pkt in packets
        if pkt.haslayer(TCP) and pkt[TCP].dport == 22 and pkt[TCP].flags == "S"
    ]
    icmp_requests = [
        pkt for pkt in packets if pkt.haslayer(ICMP) and pkt[ICMP].type == 8
    ]
    assert len(ssh_syns) == 1
    assert len(icmp_requests) == 4
