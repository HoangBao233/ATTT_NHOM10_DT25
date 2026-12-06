"""
Author: Nhóm 10 (Bảo) - ĐT25
Kiểm thử cho Luật 1 (SID 1000001 - Quét cổng TCP SYN),
Luật 2 (SID 1000002 - Dò mật khẩu SSH) và hai tệp .pcap tấn công tương ứng.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.utils import rdpcap

REPO_ROOT = Path(__file__).resolve().parents[1]
LOCAL_RULES_PATH = REPO_ROOT / "config" / "local.rules"
PORTSCAN_PCAP_PATH = REPO_ROOT / "data" / "attack_portscan.pcap"
SSH_BRUTE_PCAP_PATH = REPO_ROOT / "data" / "attack_ssh_bruteforce.pcap"
BENIGN_PCAP_PATH = REPO_ROOT / "data" / "benign.pcap"


def _extract_active_rules(rules_path: Path) -> list[str]:
    lines = rules_path.read_text(encoding="utf-8").splitlines()
    return [
        line.strip()
        for line in lines
        if line.strip() and not line.strip().startswith("#")
    ]


def _max_syn_in_window(pcap_path: Path, window_sec: float, dport: int | None = None) -> int:
    """Đếm số gói TCP SYN (chỉ bật cờ S) tối đa trong cửa sổ trượt window_sec từ 172.28.0.20."""
    packets = rdpcap(str(pcap_path))
    times: list[float] = []
    for pkt in packets:
        if not pkt.haslayer(IP) or not pkt.haslayer(TCP):
            continue
        if pkt[IP].src != "172.28.0.20" or pkt[IP].dst != "172.28.0.10":
            continue
        tcp = pkt[TCP]
        if int(tcp.flags) & 0x3F != 0x02:  # Chỉ cờ SYN, không phải SYN-ACK
            continue
        if dport is not None and tcp.dport != dport:
            continue
        times.append(float(pkt.time))

    times.sort()
    best = 0
    left = 0
    for right, t_r in enumerate(times):
        while t_r - times[left] > window_sec:
            left += 1
        best = max(best, right - left + 1)
    return best


def test_rules_1_and_2_present_and_well_formed() -> None:
    """Xác nhận Luật 1 (SID 1000001) và Luật 2 (SID 1000002) hợp lệ trong config/local.rules."""
    active_rules = _extract_active_rules(LOCAL_RULES_PATH)

    rule1 = [line for line in active_rules if "sid:1000001;" in line]
    rule2 = [line for line in active_rules if "sid:1000002;" in line]

    assert len(rule1) == 1
    assert "alert tcp any any -> $HOME_NET any" in rule1[0]
    assert "flags:S,12;" in rule1[0]
    assert "threshold:type both, track by_src, count 15, seconds 5;" in rule1[0]

    assert len(rule2) == 1
    assert "alert tcp any any -> $HOME_NET 22" in rule2[0]
    assert "flow:to_server;" in rule2[0]
    assert "flags:S,12;" in rule2[0]
    assert "threshold:type both, track by_src, count 5, seconds 10;" in rule2[0]


def test_portscan_pcap_valid_and_triggers_rule1_threshold() -> None:
    """Xác nhận data/attack_portscan.pcap hợp lệ và vượt ngưỡng 15 SYN / 5s của Luật 1."""
    assert PORTSCAN_PCAP_PATH.exists(), "Chưa có tệp data/attack_portscan.pcap."
    packets = rdpcap(str(PORTSCAN_PCAP_PATH))
    assert len(packets) >= 100

    lab_net = ipaddress.ip_network("172.28.0.0/24")
    ip_packets = [pkt for pkt in packets if pkt.haslayer(IP)]
    assert len(ip_packets) >= 100
    for pkt in ip_packets:
        assert ipaddress.ip_address(pkt[IP].src) in lab_net
        assert ipaddress.ip_address(pkt[IP].dst) in lab_net

    assert _max_syn_in_window(PORTSCAN_PCAP_PATH, window_sec=5.0) >= 15


def test_ssh_bruteforce_pcap_valid_and_triggers_rule2_threshold() -> None:
    """Xác nhận data/attack_ssh_bruteforce.pcap hợp lệ và vượt ngưỡng 5 SYN cổng 22 / 10s của Luật 2."""
    assert SSH_BRUTE_PCAP_PATH.exists(), "Chưa có tệp data/attack_ssh_bruteforce.pcap."
    packets = rdpcap(str(SSH_BRUTE_PCAP_PATH))
    assert len(packets) >= 20

    assert _max_syn_in_window(SSH_BRUTE_PCAP_PATH, window_sec=10.0, dport=22) >= 5


def test_benign_pcap_does_not_trigger_rules_1_and_2() -> None:
    """Xác nhận data/benign.pcap không vượt ngưỡng Luật 1 và Luật 2 (0 báo động sai)."""
    assert _max_syn_in_window(BENIGN_PCAP_PATH, window_sec=5.0) < 15
    assert _max_syn_in_window(BENIGN_PCAP_PATH, window_sec=10.0, dport=22) < 5
