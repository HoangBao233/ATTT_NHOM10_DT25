"""
Author: Nhóm 10 (Tùng) - ĐT25
Chương trình đọc log Suricata (eve.json), chạy bổ sung phát hiện bất thường
và tính các chỉ số đánh giá IDS (TP, FP, TN, FN, TPR, FPR, Precision, F1).
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from anomaly_detector import AnomalyFinding, detect_anomalies


@dataclass
class ScenarioResult:
    """Kết quả đánh giá cho một kịch bản lưu lượng mạng."""

    scenario_id: str
    name: str
    expected_label: str  # "attack" hoặc "benign"
    category: str        # "baseline", "standard_attack", "evasion", "boundary"
    signature_alerts: int
    signature_sids: list[int]
    anomaly_findings: int
    anomaly_detectors: list[str]
    signature_detected: bool
    hybrid_detected: bool


@dataclass
class SummaryMetrics:
    """Các chỉ số đánh giá tổng hợp cho mô hình phát hiện xâm nhập."""

    mode: str
    tp: int
    fn: int
    fp: int
    tn: int
    detection_rate_tpr: float
    false_positive_rate_fpr: float
    precision: float
    f1_score: float


def parse_eve_json(eve_path: Path) -> tuple[list[dict[str, Any]], int]:
    """Đọc tệp eve.json an toàn, bỏ qua các dòng JSON lỗi và trả về (events, malformed_count)."""
    if not eve_path.exists():
        raise FileNotFoundError(f"Không tìm thấy tệp log: {eve_path}")

    events: list[dict[str, Any]] = []
    malformed = 0
    with eve_path.open("r", encoding="utf-8", errors="replace") as f:
        for line_no, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                print(f"[Cảnh báo] Bỏ qua dòng {line_no} lỗi JSON: {exc}")
                malformed += 1
                continue
            if isinstance(event, dict):
                events.append(event)
            else:
                malformed += 1
    return events, malformed


def summarize_eve_alerts(eve_path: Path) -> Counter[str]:
    """Đọc tệp eve.json của Suricata và thống kê số lượng cảnh báo theo signature."""
    events, _ = parse_eve_json(eve_path)
    counts: Counter[str] = Counter()
    for event in events:
        if event.get("event_type") == "alert":
            sig = event.get("alert", {}).get("signature", "unknown")
            counts[sig] += 1
    return counts


def evaluate_scenario(
    scenario_id: str,
    name: str,
    expected_label: str,
    category: str,
    eve_path: Path,
) -> ScenarioResult:
    """Đánh giá một kịch bản từ eve.json theo cả Signature-only và Hybrid."""
    events, _ = parse_eve_json(eve_path)
    alerts = [ev for ev in events if ev.get("event_type") == "alert"]
    sids = sorted(
        {
            int(a["alert"]["signature_id"])
            for a in alerts
            if isinstance(a.get("alert"), dict) and "signature_id" in a["alert"]
        }
    )
    anomalies: list[AnomalyFinding] = detect_anomalies(events)
    detectors = sorted({f.detector for f in anomalies})

    sig_detected = len(alerts) > 0
    hybrid_detected = sig_detected or len(anomalies) > 0

    return ScenarioResult(
        scenario_id=scenario_id,
        name=name,
        expected_label=expected_label,
        category=category,
        signature_alerts=len(alerts),
        signature_sids=sids,
        anomaly_findings=len(anomalies),
        anomaly_detectors=detectors,
        signature_detected=sig_detected,
        hybrid_detected=hybrid_detected,
    )


def compute_metrics(results: list[ScenarioResult], mode: str) -> SummaryMetrics:
    """Tính TP, FN, FP, TN, TPR, FPR, Precision và F1 cho chế độ 'signature' hoặc 'hybrid'."""
    if mode not in {"signature", "hybrid"}:
        raise ValueError(f"Chế độ không hợp lệ: {mode}")

    tp = fn = fp = tn = 0
    for item in results:
        if item.expected_label not in {"attack", "benign"}:
            continue
        predicted_attack = item.signature_detected if mode == "signature" else item.hybrid_detected
        if item.expected_label == "attack":
            if predicted_attack:
                tp += 1
            else:
                fn += 1
        else:
            if predicted_attack:
                fp += 1
            else:
                tn += 1

    tpr = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    f1 = (2 * precision * tpr / (precision + tpr)) if (precision + tpr) > 0 else 0.0

    return SummaryMetrics(
        mode=mode,
        tp=tp,
        fn=fn,
        fp=fp,
        tn=tn,
        detection_rate_tpr=round(tpr, 4),
        false_positive_rate_fpr=round(fpr, 4),
        precision=round(precision, 4),
        f1_score=round(f1, 4),
    )


def _export_chart(
    sig_metrics: SummaryMetrics,
    hyb_metrics: SummaryMetrics,
    output_dir: Path,
) -> Path | None:
    """Vẽ biểu đồ so sánh Signature-only và Hybrid nếu có matplotlib."""
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return None

    labels = ["TPR (Detection)", "FPR (False Positive)", "Precision", "F1-Score"]
    sig_vals = [
        sig_metrics.detection_rate_tpr * 100,
        sig_metrics.false_positive_rate_fpr * 100,
        sig_metrics.precision * 100,
        sig_metrics.f1_score * 100,
    ]
    hyb_vals = [
        hyb_metrics.detection_rate_tpr * 100,
        hyb_metrics.false_positive_rate_fpr * 100,
        hyb_metrics.precision * 100,
        hyb_metrics.f1_score * 100,
    ]

    x = list(range(len(labels)))
    width = 0.35
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar([i - width / 2 for i in x], sig_vals, width, label="Suricata Signature-only", color="#d97706")
    ax.bar([i + width / 2 for i in x], hyb_vals, width, label="Suricata + Anomaly Detector", color="#2563eb")
    ax.set_ylabel("Ty le (%)")
    ax.set_title("DT25: Signature-only vs Signature + Anomaly Detector")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 115)
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)

    for idx, val in enumerate(sig_vals):
        ax.text(idx - width / 2, val + 2, f"{val:.1f}%", ha="center", fontsize=8)
    for idx, val in enumerate(hyb_vals):
        ax.text(idx + width / 2, val + 2, f"{val:.1f}%", ha="center", fontsize=8)

    chart_path = output_dir / "detection_comparison.png"
    fig.tight_layout()
    fig.savefig(chart_path, dpi=150)
    plt.close(fig)
    return chart_path


def export_reports(results: list[ScenarioResult], output_dir: Path) -> tuple[SummaryMetrics, SummaryMetrics]:
    """Xuất báo cáo CSV, JSON, Markdown và biểu đồ vào thư mục evidence/."""
    output_dir.mkdir(parents=True, exist_ok=True)
    sig_metrics = compute_metrics(results, "signature")
    hyb_metrics = compute_metrics(results, "hybrid")

    csv_path = output_dir / "detection_metrics.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow([
            "scenario_id",
            "name",
            "expected_label",
            "category",
            "signature_alerts",
            "signature_sids",
            "anomaly_findings",
            "anomaly_detectors",
            "signature_detected",
            "hybrid_detected",
        ])
        for row in results:
            writer.writerow([
                row.scenario_id,
                row.name,
                row.expected_label,
                row.category,
                row.signature_alerts,
                ";".join(str(s) for s in row.signature_sids),
                row.anomaly_findings,
                ";".join(row.anomaly_detectors),
                row.signature_detected,
                row.hybrid_detected,
            ])

    json_path = output_dir / "detection_metrics.json"
    payload = {
        "summary": {
            "signature_only": asdict(sig_metrics),
            "signature_plus_anomaly": asdict(hyb_metrics),
        },
        "scenarios": [asdict(r) for r in results],
    }
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    md_lines = [
        "# Bảng kết quả phát hiện xâm nhập & báo động sai (ĐT25 - Nhóm 10)",
        "",
        "## 1. So sánh tổng hợp: Signature-only vs Signature + Anomaly",
        "",
        "| Chế độ phát hiện | TP | FN | FP | TN | Tỷ lệ phát hiện (TPR) | Báo động sai (FPR) | Precision | F1-Score |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        (
            f"| Suricata Signature-only | {sig_metrics.tp} | {sig_metrics.fn} | {sig_metrics.fp} | {sig_metrics.tn} "
            f"| {sig_metrics.detection_rate_tpr * 100:.1f}% | {sig_metrics.false_positive_rate_fpr * 100:.1f}% "
            f"| {sig_metrics.precision * 100:.1f}% | {sig_metrics.f1_score * 100:.1f}% |"
        ),
        (
            f"| Suricata + Anomaly Detector | {hyb_metrics.tp} | {hyb_metrics.fn} | {hyb_metrics.fp} | {hyb_metrics.tn} "
            f"| {hyb_metrics.detection_rate_tpr * 100:.1f}% | {hyb_metrics.false_positive_rate_fpr * 100:.1f}% "
            f"| {hyb_metrics.precision * 100:.1f}% | {hyb_metrics.f1_score * 100:.1f}% |"
        ),
        "",
        "## 2. Chi tiết từng kịch bản kiểm thử",
        "",
        "| Mã | Kịch bản | Loại | Nhãn | Signature Alerts (SIDs) | Anomaly Findings | Sig Phát hiện | Hybrid Phát hiện |",
        "| :--- | :--- | :--- | :---: | :--- | :--- | :---: | :---: |",
    ]
    for row in results:
        sids_str = ", ".join(str(s) for s in row.signature_sids) or "-"
        anom_str = ", ".join(row.anomaly_detectors) or "-"
        md_lines.append(
            f"| {row.scenario_id} | {row.name} | {row.category} | {row.expected_label} "
            f"| {row.signature_alerts} ({sids_str}) | {row.anomaly_findings} ({anom_str}) "
            f"| {'YES' if row.signature_detected else 'NO'} | {'YES' if row.hybrid_detected else 'NO'} |"
        )

    (output_dir / "detection_metrics.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    _export_chart(sig_metrics, hyb_metrics, output_dir)
    return sig_metrics, hyb_metrics


def main() -> int:
    """Điểm vào CLI để kiểm tra nhanh log cảnh báo từ thư mục evidence/."""
    parser = argparse.ArgumentParser(
        description="Phân tích log cảnh báo Suricata và phát hiện bất thường (ĐT25 - Nhóm 10)."
    )
    parser.add_argument(
        "--eve",
        type=Path,
        default=Path("evidence/eve.json"),
        help="Đường dẫn tới tệp eve.json (mặc định: evidence/eve.json).",
    )
    args = parser.parse_args()

    try:
        events, malformed = parse_eve_json(args.eve)
    except FileNotFoundError as exc:
        print(f"Thông báo: {exc}")
        print("Hãy chạy lab Docker và tái hiện traffic trước khi thống kê.")
        return 1
    except OSError as exc:
        print(f"Lỗi đọc tệp: {exc}")
        return 1

    counts: Counter[str] = Counter()
    for event in events:
        if event.get("event_type") == "alert":
            sig = event.get("alert", {}).get("signature", "unknown")
            counts[sig] += 1

    anomalies = detect_anomalies(events)
    print(f"Tổng sự kiện hợp lệ: {len(events)} (dòng JSON lỗi bỏ qua: {malformed})")

    if not counts:
        print("Chưa ghi nhận cảnh báo nào (signature) trong tệp log.")
    else:
        print("=== Thống kê cảnh báo Suricata (Signature) ===")
        for sig, total in counts.most_common():
            print(f"- {sig}: {total}")

    if not anomalies:
        print("Chưa ghi nhận bất thường bổ sung nào.")
    else:
        print("=== Phát hiện bất thường bổ sung (Anomaly) ===")
        for finding in anomalies:
            print(f"- [{finding.detector}] src={finding.src_ip} | {finding.reason}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
