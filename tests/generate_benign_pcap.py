"""
Author: Nhóm 10 (Tấn) - ĐT25
Script tạo tập dữ liệu traffic sạch (benign) định dạng .pcap cho mạng lab 172.28.0.0/24.
Bao gồm 4 loại lưu lượng bình thường: DNS, HTTP, SSH (1 phiên hợp lệ) và ICMP ping.
Chỉ sử dụng IP và tên miền thử nghiệm trong lab, không chứa dữ liệu nhạy cảm thật.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Iterable

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

CLIENT_IP = "172.28.0.20"
SERVER_IP = "172.28.0.10"
CLIENT_MAC = "02:42:ac:1c:00:14"
SERVER_MAC = "02:42:ac:1c:00:0a"
BASE_TIMESTAMP = 1765000000.0


def _stamp(pkt: Packet, offset: float) -> Packet:
    pkt.time = BASE_TIMESTAMP + offset
    return pkt


def build_benign_dns_packets(start_time: float = 0.0) -> list[Packet]:
    """Tạo các cặp truy vấn và phản hồi DNS hợp lệ (tên miền ngắn, tần suất thấp)."""
    domains = (
        "portal.lab.local",
        "api.lab.local",
        "docs.lab.local",
        "static.lab.local",
        "mail.lab.local",
    )
    packets: list[Packet] = []
    t = start_time
    for idx, domain in enumerate(domains):
        sport = 51000 + idx
        txid = 0x1000 + idx
        q_pkt = (
            Ether(src=CLIENT_MAC, dst=SERVER_MAC)
            / IP(src=CLIENT_IP, dst=SERVER_IP)
            / UDP(sport=sport, dport=53)
            / DNS(id=txid, rd=1, qd=DNSQR(qname=domain, qtype="A"))
        )
        r_pkt = (
            Ether(src=SERVER_MAC, dst=CLIENT_MAC)
            / IP(src=SERVER_IP, dst=CLIENT_IP)
            / UDP(sport=53, dport=sport)
            / DNS(
                id=txid,
                qr=1,
                aa=1,
                rd=1,
                ra=1,
                qd=DNSQR(qname=domain, qtype="A"),
                an=DNSRR(rrname=domain, type="A", ttl=300, rdata=SERVER_IP),
            )
        )
        packets.append(_stamp(q_pkt, t))
        packets.append(_stamp(r_pkt, t + 0.015))
        t += 1.0
    return packets


def _build_tcp_session(
    sport: int,
    dport: int,
    client_payload: bytes,
    server_payload: bytes,
    start_time: float,
    client_seq: int = 1000,
    server_seq: int = 5000,
) -> list[Packet]:
    """Tạo một phiên TCP hoàn chỉnh: 3-way handshake, trao đổi dữ liệu và đóng kết nối."""
    packets: list[Packet] = []
    t = start_time

    syn = (
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=CLIENT_IP, dst=SERVER_IP)
        / TCP(sport=sport, dport=dport, flags="S", seq=client_seq)
    )
    syn_ack = (
        Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        / IP(src=SERVER_IP, dst=CLIENT_IP)
        / TCP(sport=dport, dport=sport, flags="SA", seq=server_seq, ack=client_seq + 1)
    )
    ack = (
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=CLIENT_IP, dst=SERVER_IP)
        / TCP(sport=sport, dport=dport, flags="A", seq=client_seq + 1, ack=server_seq + 1)
    )
    packets.extend([_stamp(syn, t), _stamp(syn_ack, t + 0.005), _stamp(ack, t + 0.010)])

    c_seq = client_seq + 1
    s_seq = server_seq + 1
    c_push = (
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=CLIENT_IP, dst=SERVER_IP)
        / TCP(sport=sport, dport=dport, flags="PA", seq=c_seq, ack=s_seq)
        / Raw(load=client_payload)
    )
    c_seq += len(client_payload)

    s_push = (
        Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        / IP(src=SERVER_IP, dst=CLIENT_IP)
        / TCP(sport=dport, dport=sport, flags="PA", seq=s_seq, ack=c_seq)
        / Raw(load=server_payload)
    )
    s_seq += len(server_payload)

    c_ack = (
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=CLIENT_IP, dst=SERVER_IP)
        / TCP(sport=sport, dport=dport, flags="A", seq=c_seq, ack=s_seq)
    )
    fin_c = (
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=CLIENT_IP, dst=SERVER_IP)
        / TCP(sport=sport, dport=dport, flags="FA", seq=c_seq, ack=s_seq)
    )
    fin_s = (
        Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        / IP(src=SERVER_IP, dst=CLIENT_IP)
        / TCP(sport=dport, dport=sport, flags="FA", seq=s_seq, ack=c_seq + 1)
    )
    last_ack = (
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=CLIENT_IP, dst=SERVER_IP)
        / TCP(sport=sport, dport=dport, flags="A", seq=c_seq + 1, ack=s_seq + 1)
    )

    packets.extend(
        [
            _stamp(c_push, t + 0.020),
            _stamp(s_push, t + 0.035),
            _stamp(c_ack, t + 0.040),
            _stamp(fin_c, t + 0.050),
            _stamp(fin_s, t + 0.055),
            _stamp(last_ack, t + 0.060),
        ]
    )
    return packets


def build_benign_http_packets(start_time: float = 6.0) -> list[Packet]:
    """Tạo 2 phiên truy cập HTTP hợp lệ vào nginx trong lab."""
    paths = ("/", "/index.html")
    packets: list[Packet] = []
    for idx, path in enumerate(paths):
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {SERVER_IP}\r\n"
            "User-Agent: curl/8.5.0\r\n"
            "Accept: text/html\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        resp = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html\r\n"
            "Content-Length: 31\r\n\r\n"
            "<html><body>DT25</body></html>\n"
        ).encode("ascii")
        packets.extend(
            _build_tcp_session(
                sport=52000 + idx,
                dport=80,
                client_payload=req,
                server_payload=resp,
                start_time=start_time + idx * 1.5,
                client_seq=2000 + idx * 100,
                server_seq=6000 + idx * 100,
            )
        )
    return packets


def build_benign_ssh_packets(start_time: float = 10.0) -> list[Packet]:
    """Tạo 1 phiên bắt tay SSH đơn lẻ (không brute-force)."""
    return _build_tcp_session(
        sport=53000,
        dport=22,
        client_payload=b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n",
        server_payload=b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n",
        start_time=start_time,
        client_seq=3000,
        server_seq=7000,
    )


def build_benign_icmp_packets(start_time: float = 12.0, count: int = 4) -> list[Packet]:
    """Tạo chuỗi ping ICMP bình thường (4 gói cách nhau 1 giây)."""
    packets: list[Packet] = []
    for seq in range(1, count + 1):
        t = start_time + (seq - 1) * 1.0
        req = (
            Ether(src=CLIENT_MAC, dst=SERVER_MAC)
            / IP(src=CLIENT_IP, dst=SERVER_IP)
            / ICMP(type=8, code=0, id=0x2510, seq=seq)
            / Raw(load=b"dt25-benign-ping")
        )
        rep = (
            Ether(src=SERVER_MAC, dst=CLIENT_MAC)
            / IP(src=SERVER_IP, dst=CLIENT_IP)
            / ICMP(type=0, code=0, id=0x2510, seq=seq)
            / Raw(load=b"dt25-benign-ping")
        )
        packets.append(_stamp(req, t))
        packets.append(_stamp(rep, t + 0.008))
    return packets


def build_all_benign_packets() -> list[Packet]:
    """Tổng hợp toàn bộ lưu lượng sạch theo thứ tự thời gian."""
    packets: list[Packet] = []
    packets.extend(build_benign_dns_packets(start_time=0.0))
    packets.extend(build_benign_http_packets(start_time=6.0))
    packets.extend(build_benign_ssh_packets(start_time=10.0))
    packets.extend(build_benign_icmp_packets(start_time=12.0, count=4))
    packets.sort(key=lambda pkt: float(pkt.time))
    return packets


def write_benign_pcap(output_path: Path, packets: Iterable[Packet] | None = None) -> Path:
    """Ghi danh sách gói tin sạch ra tệp .pcap chuẩn."""
    pkt_list = list(packets) if packets is not None else build_all_benign_packets()
    if not pkt_list:
        raise ValueError("Danh sách gói tin sạch không được rỗng.")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output_path), pkt_list)
    return output_path


def main() -> int:
    """Điểm vào CLI tạo tệp data/benign.pcap."""
    parser = argparse.ArgumentParser(
        description="Tạo tập traffic sạch (benign.pcap) cho mạng lab ĐT25."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/benign.pcap"),
        help="Đường dẫn tệp .pcap đầu ra (mặc định: data/benign.pcap).",
    )
    args = parser.parse_args()

    try:
        packets = build_all_benign_packets()
        saved = write_benign_pcap(args.output, packets)
    except OSError as exc:
        print(f"Lỗi ghi tệp pcap: {exc}")
        return 1
    except ValueError as exc:
        print(f"Lỗi dữ liệu gói tin: {exc}")
        return 1

    print(f"Đã tạo {saved} với {len(packets)} gói tin sạch (DNS, HTTP, SSH, ICMP).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
