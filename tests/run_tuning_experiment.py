"""
Author: Nhóm 10 (Quang) - ĐT25
Thí nghiệm kiểm thử tinh chỉnh tham số trước/sau cho Luật 4 (HTTP Web / SQLi - SID 1000004).
So sánh 3 mức cấu hình trên 4 tệp PCAP HTTP (2 benign, 1 SQLi chuẩn, 1 SQLi né tránh):
  - Trước tinh chỉnh (Rule rộng: content:"select"; nocase;) -> dễ báo động giả (FP)
  - Tinh chỉnh chặt (Rule chính thức: pcre:"/union\\s+select/i";) -> hết FP nhưng bị né tránh
  - Sau tinh chỉnh kết hợp Anomaly Detector -> TPR=100%, FPR=0%
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "src"))

from main import ScenarioResult, compute_metrics, evaluate_scenario  # noqa: E402

VICTIM_IP = "172.28.0.10"
ATTACKER_IP = "172.28.0.20"


def run_cmd(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    """Thực thi lệnh subprocess."""
    return subprocess.run(cmd, text=True, capture_output=True, check=check)


def ensure_benign_select_pcap(root_dir: Path) -> Path:
    """Bắt PCAP truy vấn HTTP hợp lệ có chứa từ khóa 'select' để kiểm tra False Positive."""
    pcap_path = root_dir / "data" / "pcaps" / "HTTP_BENIGN_SELECT.pcap"
    container_pcap = "/data/pcaps/HTTP_BENIGN_SELECT.pcap"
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
            container_pcap,
            f"host {ATTACKER_IP}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.0)
    try:
        run_cmd(
            [
                "docker",
                "exec",
                "dt25_attacker",
                "curl",
                "-sf",
                f"http://{VICTIM_IP}/?q=select+course+for+student",
            ],
            check=False,
        )
        time.sleep(1.0)
    finally:
        run_cmd(["docker", "exec", "dt25_victim", "pkill", "-INT", "tcpdump"], check=False)
        tcpdump_proc.wait(timeout=10)
    return pcap_path


def replay_with_custom_rule(rule_line: str, pcap_container_path: str, log_dir: Path, container_log_dir: str) -> Path:
    """Chạy Suricata offline với một rule tùy chỉnh để đo trước/sau tinh chỉnh."""
    log_dir.mkdir(parents=True, exist_ok=True)
    for old in log_dir.glob("*"):
        if old.is_file():
            old.unlink()

    rule_tmp_container = "/var/log/suricata/tuning_tmp.rules"
    (ROOT_DIR / "evidence" / "tuning_tmp.rules").write_text(rule_line + "\n", encoding="utf-8")
    run_cmd(
        [
            "docker",
            "exec",
            "dt25_suricata",
            "suricata",
            "-k",
            "none",
            "-S",
            rule_tmp_container,
            "-r",
            pcap_container_path,
            "-l",
            container_log_dir,
        ],
        check=True,
    )
    return log_dir / "eve.json"


def main() -> int:
    """Chạy thí nghiệm tinh chỉnh tham số Luật 4 và xuất báo cáo vào evidence/."""
    ensure_benign_select_pcap(ROOT_DIR)

    pcaps = [
        ("H1", "HTTP Benign (normal search)", "benign", "baseline", "/data/pcaps/SC01.pcap"),
        ("H2", "HTTP Benign (tu khoa 'select course')", "benign", "boundary", "/data/pcaps/HTTP_BENIGN_SELECT.pcap"),
        ("H3", "HTTP SQLi chuan (UNION SELECT)", "attack", "standard_attack", "/data/pcaps/SC07.pcap"),
        ("H4", "HTTP SQLi ne tranh (/**/ + %25)", "attack", "evasion", "/data/pcaps/SC11.pcap"),
    ]

    rule_naive = (
        'alert http any any -> $HOME_NET any '
        '(msg:"DT25 [Quang] Naive SQLi Keyword select"; flow:established,to_server; '
        'http.uri; content:"select"; nocase; sid:1000104; rev:1;)'
    )
    rule_tuned = (
        'alert http any any -> $HOME_NET any '
        '(msg:"DT25 [Quang] HTTP SQL Injection Attempt"; flow:established,to_server; '
        'http.uri; pcre:"/union\\s+select/i"; sid:1000004; rev:1;)'
    )

    tuning_root = ROOT_DIR / "evidence" / "tuning_logs"
    naive_results: list[ScenarioResult] = []
    tuned_results: list[ScenarioResult] = []

    for sc_id, name, label, cat, c_pcap in pcaps:
        eve_a = replay_with_custom_rule(
            rule_naive,
            c_pcap,
            tuning_root / "naive" / sc_id,
            f"/var/log/suricata/tuning_logs/naive/{sc_id}",
        )
        naive_results.append(evaluate_scenario(sc_id, name, label, cat, eve_a))

        eve_b = replay_with_custom_rule(
            rule_tuned,
            c_pcap,
            tuning_root / "tuned" / sc_id,
            f"/var/log/suricata/tuning_logs/tuned/{sc_id}",
        )
        tuned_results.append(evaluate_scenario(sc_id, name, label, cat, eve_b))

    tmp_rule_file = ROOT_DIR / "evidence" / "tuning_tmp.rules"
    if tmp_rule_file.exists():
        tmp_rule_file.unlink()

    m_naive = compute_metrics(naive_results, "signature")
    m_tuned_sig = compute_metrics(tuned_results, "signature")
    m_tuned_hyb = compute_metrics(tuned_results, "hybrid")

    md_lines = [
        "# Kết quả kiểm thử tinh chỉnh tham số trước/sau — Luật 4 (Quang)",
        "",
        "## 1. So sánh chỉ số giữa các lần tinh chỉnh",
        "",
        "| Cấu hình Luật 4 | TP | FN | FP | TN | TPR | FPR | Precision | F1-Score |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        (
            f"| Trước tinh chỉnh (Rule rộng `content:\"select\"`) | {m_naive.tp} | {m_naive.fn} | {m_naive.fp} | {m_naive.tn} "
            f"| {m_naive.detection_rate_tpr*100:.1f}% | {m_naive.false_positive_rate_fpr*100:.1f}% "
            f"| {m_naive.precision*100:.1f}% | {m_naive.f1_score*100:.1f}% |"
        ),
        (
            f"| Sau tinh chỉnh chữ ký (`pcre:\"/union\\\\s+select/i\"`) | {m_tuned_sig.tp} | {m_tuned_sig.fn} | {m_tuned_sig.fp} | {m_tuned_sig.tn} "
            f"| {m_tuned_sig.detection_rate_tpr*100:.1f}% | {m_tuned_sig.false_positive_rate_fpr*100:.1f}% "
            f"| {m_tuned_sig.precision*100:.1f}% | {m_tuned_sig.f1_score*100:.1f}% |"
        ),
        (
            f"| Sau tinh chỉnh + Anomaly Detector (`SID 1000004` + `anomaly_http_evasion`) | {m_tuned_hyb.tp} | {m_tuned_hyb.fn} | {m_tuned_hyb.fp} | {m_tuned_hyb.tn} "
            f"| {m_tuned_hyb.detection_rate_tpr*100:.1f}% | {m_tuned_hyb.false_positive_rate_fpr*100:.1f}% "
            f"| {m_tuned_hyb.precision*100:.1f}% | {m_tuned_hyb.f1_score*100:.1f}% |"
        ),
        "",
        "## 2. Chi tiết trên từng mẫu HTTP",
        "",
        "| Mã | Kịch bản HTTP | Nhãn | Trước (Rule rộng) | Sau (Rule chặt) | Sau + Anomaly |",
        "| :--- | :--- | :---: | :---: | :---: | :---: |",
    ]
    for r_n, r_t in zip(naive_results, tuned_results):
        md_lines.append(
            f"| {r_n.scenario_id} | {r_n.name} | {r_n.expected_label} "
            f"| {'ALERT' if r_n.signature_detected else 'MISS'} "
            f"| {'ALERT' if r_t.signature_detected else 'MISS'} "
            f"| {'ALERT' if r_t.hybrid_detected else 'MISS'} |"
        )

    out_md = ROOT_DIR / "evidence" / "tuning_before_after.md"
    out_md.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    out_json = ROOT_DIR / "evidence" / "tuning_before_after.json"
    out_json.write_text(
        json.dumps(
            {
                "naive_rule": m_naive.__dict__,
                "tuned_signature_only": m_tuned_sig.__dict__,
                "tuned_plus_anomaly": m_tuned_hyb.__dict__,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    print(out_md.read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
