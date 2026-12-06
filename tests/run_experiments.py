"""
Author: Nhóm 10 (Tấn, Quang, Tùng) - ĐT25
Chạy toàn bộ 12 kịch bản thực nghiệm trong mạng Docker lab cô lập (lab_net):
  - 3 kịch bản lưu lượng sạch (baseline)
  - 5 kịch bản tấn công chuẩn (kiểm chứng 5 luật Suricata SID 1000001-1000005)
  - 1 kịch bản biên (3 phiên SSH hợp lệ dưới ngưỡng brute-force)
  - 3 kịch bản né tránh (evasion) để so sánh Signature-only vs Signature + Anomaly
Xuất PCAP vào data/pcaps/, log offline vào evidence/offline_logs/,
và bảng kết quả/biểu đồ vào evidence/.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "src"))

from main import ScenarioResult, evaluate_scenario, export_reports  # noqa: E402

VICTIM_IP = "172.28.0.10"
ATTACKER_IP = "172.28.0.20"


def load_demo_credentials(cred_path: Path) -> dict[str, str]:
    """Nạp tài khoản demo lab từ tệp cấu hình ngoài (không hard-code)."""
    creds: dict[str, str] = {}
    if not cred_path.exists():
        raise FileNotFoundError(f"Không tìm thấy tệp thông tin demo: {cred_path}")
    for line in cred_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        creds[key.strip()] = value.strip()
    return creds


def run_cmd(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    """Thực thi lệnh hệ thống và trả về kết quả."""
    return subprocess.run(cmd, text=True, capture_output=True, check=check)


def wait_for_lab_ready(timeout_sec: int = 30) -> None:
    """Chờ dịch vụ HTTP/SSH/DNS trên dt25_victim sẵn sàng."""
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        res = run_cmd(
            ["docker", "exec", "dt25_attacker", "curl", "-sf", f"http://{VICTIM_IP}/"],
            check=False,
        )
        if res.returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError("Dịch vụ trên dt25_victim chưa sẵn sàng đúng hạn.")


def run_scenario_with_pcap(
    scenario_id: str,
    name: str,
    expected_label: str,
    category: str,
    attacker_shell_cmd: str,
    root_dir: Path,
) -> ScenarioResult:
    """Bắt gói tin PCAP cho từng kịch bản, phát lại bằng Suricata -r và đánh giá."""
    pcaps_dir = root_dir / "data" / "pcaps"
    offline_dir = root_dir / "evidence" / "offline_logs" / scenario_id
    pcaps_dir.mkdir(parents=True, exist_ok=True)
    offline_dir.mkdir(parents=True, exist_ok=True)

    pcap_container_path = f"/data/pcaps/{scenario_id}.pcap"
    offline_container_dir = f"/var/log/suricata/offline_logs/{scenario_id}"

    tcpdump_proc = subprocess.Popen(
        [
            "docker",
            "exec",
            "dt25_victim",
            "tcpdump",
            "-i",
            "eth0",
            "-n",
            "-U",
            "-w",
            pcap_container_path,
            f"host {ATTACKER_IP}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.0)

    try:
        run_cmd(["docker", "exec", "dt25_attacker", "bash", "-c", attacker_shell_cmd], check=False)
        time.sleep(1.2)
    finally:
        run_cmd(["docker", "exec", "dt25_victim", "pkill", "-INT", "tcpdump"], check=False)
        tcpdump_proc.wait(timeout=10)

    for old_file in offline_dir.glob("*"):
        if old_file.is_file():
            old_file.unlink()

    run_cmd(
        [
            "docker",
            "exec",
            "dt25_suricata",
            "suricata",
            "-k",
            "none",
            "-S",
            "/opt/dt25_config/local.rules",
            "-r",
            pcap_container_path,
            "-l",
            offline_container_dir,
        ],
        check=True,
    )

    eve_path = offline_dir / "eve.json"
    return evaluate_scenario(scenario_id, name, expected_label, category, eve_path)


def build_scenarios(creds: dict[str, str]) -> list[tuple[str, str, str, str, str]]:
    """Định nghĩa 12 kịch bản kiểm thử trong mạng lab cô lập."""
    ssh_user = creds["LAB_SSH_USER"]
    ssh_pass = creds["LAB_SSH_PASS"]

    return [
        (
            "SC01",
            "Normal HTTP browsing",
            "benign",
            "baseline",
            (
                f"curl -sf http://{VICTIM_IP}/ >/dev/null && "
                f"curl -sf 'http://{VICTIM_IP}/?q=network+security' >/dev/null && "
                f"curl -sf 'http://{VICTIM_IP}/?q=suricata+ids' >/dev/null"
            ),
        ),
        (
            "SC02",
            "Normal DNS queries",
            "benign",
            "baseline",
            (
                f"dig @{VICTIM_IP} +tries=1 +time=1 www.example.com >/dev/null; "
                f"dig @{VICTIM_IP} +tries=1 +time=1 uet.vnu.edu.vn >/dev/null; "
                f"dig @{VICTIM_IP} +tries=1 +time=1 mail.lab.local >/dev/null"
            ),
        ),
        (
            "SC03",
            "Normal single SSH login",
            "benign",
            "baseline",
            (
                f"sshpass -p '{ssh_pass}' ssh -o StrictHostKeyChecking=no "
                f"-o UserKnownHostsFile=/dev/null {ssh_user}@{VICTIM_IP} 'hostname' >/dev/null"
            ),
        ),
        (
            "SC04",
            "Fast TCP SYN port scan (nmap -sS) [Luat 1 - Bao]",
            "attack",
            "standard_attack",
            f"nmap -sS -Pn -n -p 20-45 {VICTIM_IP} >/dev/null",
        ),
        (
            "SC05",
            "SSH brute-force attack (hydra) [Luat 2 - Bao]",
            "attack",
            "standard_attack",
            f"hydra -l {ssh_user} -P /data/passwords_demo.txt -t 4 -f -w 3 ssh://{VICTIM_IP} >/dev/null 2>&1 || true",
        ),
        (
            "SC06",
            "Oversized DNS tunneling query [Luat 3 - Tan]",
            "attack",
            "standard_attack",
            (
                f"dig @{VICTIM_IP} +tries=1 +time=1 "
                "aGVsbG93b3JsZHRoaXNpc2FzZWNyZXRkYXRhZXhmaWx0cmF0aW9u.tunnel.lab.local >/dev/null"
            ),
        ),
        (
            "SC07",
            "Standard HTTP SQL injection (UNION SELECT) [Luat 4 - Quang]",
            "attack",
            "standard_attack",
            f"curl -sf 'http://{VICTIM_IP}/?q=1%20UNION%20SELECT%20username,password' >/dev/null",
        ),
        (
            "SC08",
            "ICMP echo flood (hping3) [Luat 5 - Tung]",
            "attack",
            "standard_attack",
            f"hping3 -1 -c 15 -i u40000 {VICTIM_IP} >/dev/null 2>&1 || true",
        ),
        (
            "SC09",
            "Boundary: 3 normal SSH logins (duoi nguong 5)",
            "benign",
            "boundary",
            (
                f"for i in 1 2 3; do "
                f"sshpass -p '{ssh_pass}' ssh -o StrictHostKeyChecking=no "
                f"-o UserKnownHostsFile=/dev/null {ssh_user}@{VICTIM_IP} 'id' >/dev/null; "
                f"done"
            ),
        ),
        (
            "SC10",
            "Evasion 1: Slow low-rate TCP SYN scan (ne cua so 5s)",
            "attack",
            "evasion",
            (
                "python3 -c \""
                "from scapy.all import IP, TCP, send; import time; "
                f"ports = list(range(20, 32)); "
                "[ (send(IP(dst='" + VICTIM_IP + "')/TCP(dport=p, flags='S'), verbose=0), time.sleep(0.55)) for p in ports ]"
                "\""
            ),
        ),
        (
            "SC11",
            "Evasion 2: Obfuscated & double-encoded HTTP SQLi",
            "attack",
            "evasion",
            (
                f"curl -sf 'http://{VICTIM_IP}/?q=1/**/UnIoN/**/SeLeCt/**/1,2' >/dev/null && "
                f"curl -sf 'http://{VICTIM_IP}/?q=%2555%254e%2549%254f%254e%2520%2553%2545%254c%2545%2543%2554' >/dev/null"
            ),
        ),
        (
            "SC12",
            "Evasion 3: Short high-entropy DNS tunneling (<55B)",
            "attack",
            "evasion",
            f"dig @{VICTIM_IP} +tries=1 +time=1 k9x4m2p8q7r1w5z3v6n8b2c4d9f1.exfil.lab >/dev/null",
        ),
    ]


def consolidate_fast_log(results: list[ScenarioResult], root_dir: Path) -> None:
    """Gộp fast.log từ các kịch bản offline và copy các file PCAP vào evidence/pcaps/ nếu cần xem nhanh."""
    evidence_pcaps = root_dir / "evidence" / "pcaps"
    evidence_pcaps.mkdir(parents=True, exist_ok=True)
    combined_fast: list[str] = []
    for res in results:
        src_pcap = root_dir / "data" / "pcaps" / f"{res.scenario_id}.pcap"
        if src_pcap.exists():
            shutil.copy2(src_pcap, evidence_pcaps / f"{res.scenario_id}.pcap")
        fast_file = root_dir / "evidence" / "offline_logs" / res.scenario_id / "fast.log"
        if fast_file.exists():
            for line in fast_file.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.strip():
                    combined_fast.append(f"[{res.scenario_id}] {line}")

    (root_dir / "evidence" / "summary_fast.log").write_text(
        "\n".join(combined_fast) + ("\n" if combined_fast else ""),
        encoding="utf-8",
    )


def main() -> int:
    """Chạy toàn bộ thực nghiệm lab DT25 và xuất báo cáo chỉ số."""
    parser = argparse.ArgumentParser(description="Run DT25 live Docker lab experiments.")
    parser.add_argument("--root", type=Path, default=ROOT_DIR, help="Thư mục gốc repo.")
    args = parser.parse_args()
    root_dir = args.root.resolve()

    print("[1/3] Chờ các dịch vụ Victim sẵn sàng...")
    wait_for_lab_ready()
    creds = load_demo_credentials(root_dir / "data" / "demo_keys" / "demo_credentials.env")

    scenarios = build_scenarios(creds)
    results: list[ScenarioResult] = []
    print(f"[2/3] Thực thi {len(scenarios)} kịch bản trong lab_net và phát lại PCAP qua Suricata...")
    for sc_id, name, label, category, cmd in scenarios:
        print(f"  -> {sc_id}: {name} ...", flush=True)
        res = run_scenario_with_pcap(sc_id, name, label, category, cmd, root_dir)
        results.append(res)
        print(
            f"     Sig={res.signature_detected} (alerts={res.signature_alerts}, sids={res.signature_sids}) | "
            f"Hybrid={res.hybrid_detected} (anomalies={res.anomaly_detectors})"
        )

    print("[3/3] Xuất báo cáo và minh chứng vào evidence/...")
    sig_m, hyb_m = export_reports(results, root_dir / "evidence")
    consolidate_fast_log(results, root_dir)

    print("\n=== TONG KET KET QUA (evidence/detection_metrics.md) ===")
    print(
        f"Signature-only      : TPR={sig_m.detection_rate_tpr * 100:.1f}%, "
        f"FPR={sig_m.false_positive_rate_fpr * 100:.1f}%, F1={sig_m.f1_score * 100:.1f}%"
    )
    print(
        f"Signature + Anomaly : TPR={hyb_m.detection_rate_tpr * 100:.1f}%, "
        f"FPR={hyb_m.false_positive_rate_fpr * 100:.1f}%, F1={hyb_m.f1_score * 100:.1f}%"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
