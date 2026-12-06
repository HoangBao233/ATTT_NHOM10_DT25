"""
Author: Nhóm 10 (Tùng) - ĐT25
Chương trình đọc log Suricata (eve.json), tính các chỉ số đánh giá IDS
(TP, FP, TN, FN, Detection Rate, FPR, Precision, F1-score, Accuracy)
và phát hiện bất thường theo cửa sổ thời gian trượt / ngưỡng thống kê.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
import json
from pathlib import Path
from typing import Any, Sequence


@dataclass(frozen=True)
class IDSMetrics:
    """Lưu trữ ma trận nhầm lẫn và các chỉ số đánh giá hiệu năng IDS."""

    tp: int
    fp: int
    tn: int
    fn: int
    detection_rate: float
    false_positive_rate: float
    precision: float
    f1_score: float
    accuracy: float

    def to_dict(self) -> dict[str, int | float]:
        """Chuyển đổi các chỉ số đánh giá sang từ điển chuẩn."""
        return asdict(self)


@dataclass(frozen=True)
class AnomalyFinding:
    """Mô tả một dấu hiệu bất thường được phát hiện ngoài luật chữ ký."""

    category: str
    src_ip: str
    window_start: float
    window_end: float
    observed_count: int
    threshold: float
    detail: str


def _to_binary_label(value: Any, index: int, field_name: str) -> int:
    """Chuẩn hóa nhãn nhị phân (bool hoặc 0/1) và kiểm tra tính hợp lệ."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int) and value in (0, 1):
        return value
    raise ValueError(
        f"Giá trị nhãn không hợp lệ tại {field_name}[{index}]: {value!r} (chỉ chấp nhận bool hoặc 0/1)."
    )


def compute_confusion_matrix(
    y_true: Sequence[bool | int],
    y_pred: Sequence[bool | int],
) -> tuple[int, int, int, int]:
    """Tính bộ tứ (TP, FP, TN, FN) từ chuỗi nhãn thực tế và nhãn dự đoán."""
    if len(y_true) != len(y_pred):
        raise ValueError(
            f"Độ dài y_true ({len(y_true)}) và y_pred ({len(y_pred)}) phải bằng nhau."
        )
    if not y_true:
        raise ValueError("Danh sách nhãn y_true và y_pred không được rỗng.")

    tp = fp = tn = fn = 0
    for idx, (raw_true, raw_pred) in enumerate(zip(y_true, y_pred)):
        truth = _to_binary_label(raw_true, idx, "y_true")
        pred = _to_binary_label(raw_pred, idx, "y_pred")
        if truth == 1 and pred == 1:
            tp += 1
        elif truth == 0 and pred == 1:
            fp += 1
        elif truth == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    return tp, fp, tn, fn


def calculate_detection_rate(tp: int, fn: int) -> float:
    """Tính tỷ lệ phát hiện Detection Rate (TPR = TP / (TP + FN))."""
    if tp < 0 or fn < 0:
        raise ValueError("TP và FN không được âm.")
    total_positives = tp + fn
    if total_positives == 0:
        return 0.0
    return tp / total_positives


def calculate_false_positive_rate(fp: int, tn: int) -> float:
    """Tính tỷ lệ báo động sai False Positive Rate (FPR = FP / (FP + TN))."""
    if fp < 0 or tn < 0:
        raise ValueError("FP và TN không được âm.")
    total_negatives = fp + tn
    if total_negatives == 0:
        return 0.0
    return fp / total_negatives


def evaluate_ids_metrics(
    y_true: Sequence[bool | int],
    y_pred: Sequence[bool | int],
) -> IDSMetrics:
    """Tính đầy đủ TP, FP, TN, FN, Detection Rate, FPR, Precision, F1 và Accuracy."""
    tp, fp, tn, fn = compute_confusion_matrix(y_true, y_pred)
    dr = calculate_detection_rate(tp, fn)
    fpr = calculate_false_positive_rate(fp, tn)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    f1 = (2 * precision * dr / (precision + dr)) if (precision + dr) > 0 else 0.0
    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total > 0 else 0.0
    return IDSMetrics(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        detection_rate=dr,
        false_positive_rate=fpr,
        precision=precision,
        f1_score=f1,
        accuracy=accuracy,
    )


def load_eve_events(eve_path: Path) -> list[dict[str, Any]]:
    """Đọc tệp eve.json (JSON Lines) của Suricata, bỏ qua an toàn dòng trống/hỏng."""
    if not eve_path.exists():
        raise FileNotFoundError(f"Không tìm thấy tệp log: {eve_path}")

    events: list[dict[str, Any]] = []
    with eve_path.open("r", encoding="utf-8") as f:
        for line_no, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError as exc:
                print(f"[Cảnh báo] Bỏ qua dòng {line_no} lỗi JSON: {exc}")
                continue
            if not isinstance(parsed, dict):
                print(f"[Cảnh báo] Bỏ qua dòng {line_no} không phải JSON object.")
                continue
            events.append(parsed)
    return events


def _count_alerts_from_events(events: Sequence[dict[str, Any]]) -> Counter[str]:
    """Đếm số lượng cảnh báo theo signature từ danh sách sự kiện eve đã nạp."""
    counts: Counter[str] = Counter()
    for event in events:
        if event.get("event_type") == "alert":
            alert_obj = event.get("alert")
            sig = (
                alert_obj.get("signature", "unknown")
                if isinstance(alert_obj, dict)
                else "unknown"
            )
            counts[sig] += 1
    return counts


def summarize_eve_alerts(eve_path: Path) -> Counter[str]:
    """Đọc tệp eve.json của Suricata và thống kê số lượng cảnh báo theo signature."""
    return _count_alerts_from_events(load_eve_events(eve_path))


def evaluate_eve_files(
    labeled_logs: Sequence[tuple[Path, bool]],
    sid_filter: int | None = None,
) -> IDSMetrics:
    """Đánh giá chỉ số IDS từ danh sách cặp (đường dẫn eve.json, nhãn tấn công thật)."""
    if not labeled_logs:
        raise ValueError("Danh sách labeled_logs không được rỗng.")

    y_true: list[bool] = []
    y_pred: list[bool] = []
    for eve_path, is_attack in labeled_logs:
        events = load_eve_events(eve_path)
        has_alert = False
        for event in events:
            if event.get("event_type") != "alert":
                continue
            if sid_filter is None:
                has_alert = True
                break
            alert_obj = event.get("alert")
            if isinstance(alert_obj, dict) and alert_obj.get("signature_id") == sid_filter:
                has_alert = True
                break
        y_true.append(bool(is_attack))
        y_pred.append(has_alert)
    return evaluate_ids_metrics(y_true, y_pred)


def parse_eve_timestamp(ts_value: str | float | int) -> float:
    """Chuyển đổi dấu thời gian Suricata (ISO-8601 hoặc epoch) sang số giây float."""
    if isinstance(ts_value, (int, float)) and not isinstance(ts_value, bool):
        return float(ts_value)
    if not isinstance(ts_value, str) or not ts_value.strip():
        raise ValueError(f"Dấu thời gian không hợp lệ: {ts_value!r}")

    text = ts_value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        pass

    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            continue
    raise ValueError(f"Không thể phân tích dấu thời gian: {ts_value!r}")


def _sliding_window_peak(
    timestamps: Sequence[float],
    window_seconds: float,
) -> tuple[int, float, float]:
    """Tìm số lượng sự kiện cực đại trong bất kỳ cửa sổ trượt có độ dài window_seconds."""
    if not timestamps:
        return 0, 0.0, 0.0
    ordered = sorted(timestamps)
    best_count = 0
    best_start = ordered[0]
    best_end = ordered[0]
    left = 0
    for right, ts_right in enumerate(ordered):
        while ts_right - ordered[left] > window_seconds:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count = count
            best_start = ordered[left]
            best_end = ts_right
    return best_count, best_start, best_end


def detect_zscore_anomalies(
    window_counts: Sequence[int | float],
    baseline_mean: float,
    baseline_std: float,
    z_threshold: float = 3.0,
) -> list[tuple[int, float, float]]:
    """Phát hiện các cửa sổ có lưu lượng lệch chuẩn bất thường dựa trên Z-score."""
    if baseline_std < 0:
        raise ValueError("baseline_std không được âm.")
    if z_threshold <= 0:
        raise ValueError("z_threshold phải lớn hơn 0.")

    anomalies: list[tuple[int, float, float]] = []
    for idx, raw_val in enumerate(window_counts):
        val = float(raw_val)
        if baseline_std == 0:
            if val > baseline_mean:
                anomalies.append((idx, val, float("inf")))
            continue
        z_score = (val - baseline_mean) / baseline_std
        if z_score >= z_threshold:
            anomalies.append((idx, val, z_score))
    return anomalies


def _is_icmp_event(event: dict[str, Any]) -> bool:
    proto = str(event.get("proto", "")).upper()
    return (
        event.get("event_type") == "icmp"
        or proto == "ICMP"
        or "icmp_type" in event
        or "icmp" in event
    )


def _is_dns_query_event(event: dict[str, Any]) -> bool:
    if "dns_qname" in event:
        return True
    dns_obj = event.get("dns")
    if event.get("event_type") == "dns" and isinstance(dns_obj, dict):
        return dns_obj.get("type", "query") in ("query", "request")
    return False


def _extract_payload_length(event: dict[str, Any]) -> int:
    """Lấy kích thước trung bình một gói tin (tránh nhầm tổng byte của cả flow)."""
    for key in ("payload_len", "bytes", "packet_len"):
        val = event.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return val
    flow_obj = event.get("flow")
    if isinstance(flow_obj, dict):
        bytes_ts = flow_obj.get("bytes_toserver")
        pkts_ts = flow_obj.get("pkts_toserver")
        if (
            isinstance(bytes_ts, int)
            and not isinstance(bytes_ts, bool)
            and bytes_ts >= 0
        ):
            if (
                isinstance(pkts_ts, int)
                and not isinstance(pkts_ts, bool)
                and pkts_ts > 0
            ):
                return round(bytes_ts / pkts_ts)
            if event.get("event_type") != "flow":
                return bytes_ts
    return 0


def _extract_icmp_records(
    event: dict[str, Any],
    default_ts: float,
    dest_ip: str,
) -> list[tuple[float, str, int]]:
    """Trích xuất các bản ghi ICMP (timestamp, dest_ip, pkt_len) từ sự kiện gói hoặc Suricata flow."""
    pkt_len = _extract_payload_length(event)
    if event.get("event_type") != "flow":
        return [(default_ts, dest_ip, pkt_len)]

    flow_obj = event.get("flow")
    if not isinstance(flow_obj, dict):
        return [(default_ts, dest_ip, pkt_len)]

    pkts_ts = flow_obj.get("pkts_toserver")
    if not isinstance(pkts_ts, int) or isinstance(pkts_ts, bool) or pkts_ts <= 1:
        ts_single = default_ts
        if "start" in flow_obj:
            try:
                ts_single = parse_eve_timestamp(flow_obj["start"])
            except ValueError:
                pass
        return [(ts_single, dest_ip, pkt_len)]

    t_start = default_ts
    t_end = default_ts
    if "start" in flow_obj and "end" in flow_obj:
        try:
            t_start = parse_eve_timestamp(flow_obj["start"])
            t_end = max(t_start, parse_eve_timestamp(flow_obj["end"]))
        except ValueError:
            t_start = t_end = default_ts

    sample_count = min(pkts_ts, 500)
    if sample_count == 1 or t_end <= t_start:
        return [(t_start, dest_ip, pkt_len)] * sample_count

    step = (t_end - t_start) / (sample_count - 1)
    return [(t_start + i * step, dest_ip, pkt_len) for i in range(sample_count)]


def detect_traffic_anomalies(
    events: Sequence[dict[str, Any]],
    *,
    window_seconds: float = 5.0,
    icmp_rate_threshold: int = 10,
    dns_rate_threshold: int = 10,
    unique_dst_threshold: int = 5,
    icmp_payload_threshold: int = 256,
) -> list[AnomalyFinding]:
    """
    Phát hiện bất thường bổ sung cho IDS chữ ký trên chuỗi sự kiện eve.json:
    - Tần suất ICMP cao / slow-flood né ngưỡng chữ ký (icmp_rate_threshold / window_seconds)
    - Quét nhiều IP đích bằng ICMP (icmp_sweep_anomaly)
    - Gói ICMP mang tải dữ liệu quá lớn nghi kênh ngầm (icmp_payload_anomaly)
    - Tần suất truy vấn DNS cao nghi DNS tunneling chia nhỏ payload (dns_burst_anomaly)
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds phải lớn hơn 0.")

    icmp_by_src: dict[str, list[tuple[float, str, int]]] = defaultdict(list)
    dns_by_src: dict[str, list[float]] = defaultdict(list)

    for event in events:
        if "timestamp" not in event:
            continue
        try:
            ts = parse_eve_timestamp(event["timestamp"])
        except ValueError:
            continue

        src_ip = str(event.get("src_ip") or "unknown")
        dest_ip = str(event.get("dest_ip") or "")

        if _is_icmp_event(event):
            icmp_type = event.get("icmp_type")
            # Chỉ tính gói yêu cầu hoặc không gắn nhãn reply (type=0) để giảm nhiễu chiều về
            if icmp_type != 0:
                icmp_by_src[src_ip].extend(_extract_icmp_records(event, ts, dest_ip))

        if _is_dns_query_event(event):
            dns_by_src[src_ip].append(ts)

    findings: list[AnomalyFinding] = []

    for src_ip, records in sorted(icmp_by_src.items()):
        timestamps = [r[0] for r in records]
        peak_count, w_start, w_end = _sliding_window_peak(timestamps, window_seconds)
        if peak_count >= icmp_rate_threshold:
            findings.append(
                AnomalyFinding(
                    category="icmp_rate_anomaly",
                    src_ip=src_ip,
                    window_start=w_start,
                    window_end=w_end,
                    observed_count=peak_count,
                    threshold=float(icmp_rate_threshold),
                    detail=(
                        f"{src_ip} gửi {peak_count} gói ICMP trong {window_seconds:.1f}s "
                        f"(vượt ngưỡng bất thường {icmp_rate_threshold})."
                    ),
                )
            )

        # Kiểm tra quét nhiều đích ICMP trong cửa sổ thời gian
        ordered = sorted(records, key=lambda r: r[0])
        left = 0
        best_dsts: set[str] = set()
        best_span = (0.0, 0.0)
        for right, (ts_r, _, _) in enumerate(ordered):
            while ts_r - ordered[left][0] > window_seconds:
                left += 1
            dsts = {item[1] for item in ordered[left : right + 1] if item[1]}
            if len(dsts) > len(best_dsts):
                best_dsts = dsts
                best_span = (ordered[left][0], ts_r)
        if len(best_dsts) >= unique_dst_threshold:
            findings.append(
                AnomalyFinding(
                    category="icmp_sweep_anomaly",
                    src_ip=src_ip,
                    window_start=best_span[0],
                    window_end=best_span[1],
                    observed_count=len(best_dsts),
                    threshold=float(unique_dst_threshold),
                    detail=(
                        f"{src_ip} quét ICMP tới {len(best_dsts)} IP đích trong {window_seconds:.1f}s."
                    ),
                )
            )

        oversized = [r for r in records if r[2] > icmp_payload_threshold]
        if oversized:
            max_len = max(r[2] for r in oversized)
            findings.append(
                AnomalyFinding(
                    category="icmp_payload_anomaly",
                    src_ip=src_ip,
                    window_start=oversized[0][0],
                    window_end=oversized[-1][0],
                    observed_count=len(oversized),
                    threshold=float(icmp_payload_threshold),
                    detail=(
                        f"{src_ip} có {len(oversized)} gói ICMP kích thước lớn (tối đa {max_len} bytes)."
                    ),
                )
            )

    for src_ip, timestamps in sorted(dns_by_src.items()):
        peak_count, w_start, w_end = _sliding_window_peak(timestamps, window_seconds)
        if peak_count >= dns_rate_threshold:
            findings.append(
                AnomalyFinding(
                    category="dns_burst_anomaly",
                    src_ip=src_ip,
                    window_start=w_start,
                    window_end=w_end,
                    observed_count=peak_count,
                    threshold=float(dns_rate_threshold),
                    detail=(
                        f"{src_ip} gửi {peak_count} truy vấn DNS trong {window_seconds:.1f}s "
                        "(nghi vấn DNS tunneling chia nhỏ payload)."
                    ),
                )
            )

    return findings


def detect_eve_anomalies(eve_path: Path, **kwargs: Any) -> list[AnomalyFinding]:
    """Đọc eve.json và chạy bộ phát hiện bất thường theo cửa sổ trượt."""
    return detect_traffic_anomalies(load_eve_events(eve_path), **kwargs)


def _print_metrics_report(metrics: IDSMetrics) -> None:
    print("=== Chỉ số đánh giá IDS ===")
    print(f"- TP: {metrics.tp}, FP: {metrics.fp}, TN: {metrics.tn}, FN: {metrics.fn}")
    print(f"- Detection Rate (TPR): {metrics.detection_rate:.4f} ({metrics.detection_rate * 100:.2f}%)")
    print(
        f"- False Positive Rate (FPR): {metrics.false_positive_rate:.4f} "
        f"({metrics.false_positive_rate * 100:.2f}%)"
    )
    print(f"- Precision: {metrics.precision:.4f}, F1-score: {metrics.f1_score:.4f}, Accuracy: {metrics.accuracy:.4f}")


def main() -> int:
    """Điểm vào CLI để phân tích log cảnh báo, tính chỉ số IDS và phát hiện bất thường."""
    parser = argparse.ArgumentParser(
        description="Phân tích log cảnh báo Suricata (ĐT25 - Nhóm 10)."
    )
    parser.add_argument(
        "--eve",
        type=Path,
        default=Path("evidence/eve.json"),
        help="Đường dẫn tới tệp eve.json (mặc định: evidence/eve.json).",
    )
    parser.add_argument(
        "--anomaly",
        action="store_true",
        help="Chạy thêm bộ phát hiện bất thường theo cửa sổ thời gian trên tệp eve.json.",
    )
    parser.add_argument(
        "--eval-manifest",
        type=Path,
        default=None,
        help="Tệp JSON chứa danh sách {'eve': đường_dẫn, 'is_attack': bool} để tính TP/FP/TN/FN.",
    )
    parser.add_argument(
        "--sid",
        type=int,
        default=None,
        help="Lọc theo signature_id cụ thể khi dùng --eval-manifest.",
    )
    args = parser.parse_args()

    if args.eval_manifest is not None:
        try:
            raw_manifest = json.loads(args.eval_manifest.read_text(encoding="utf-8"))
            labeled = [
                (Path(item["eve"]), bool(item["is_attack"]))
                for item in raw_manifest
            ]
            metrics = evaluate_eve_files(labeled, sid_filter=args.sid)
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            print(f"Lỗi đánh giá manifest: {exc}")
            return 1
        _print_metrics_report(metrics)
        return 0

    try:
        events = load_eve_events(args.eve)
    except FileNotFoundError as exc:
        print(f"Thông báo: {exc}")
        print("Hãy chạy lab Docker và tái hiện traffic trước khi thống kê.")
        return 1
    except OSError as exc:
        print(f"Lỗi đọc tệp: {exc}")
        return 1

    counts = _count_alerts_from_events(events)

    if not counts:
        print("Chưa ghi nhận cảnh báo nào trong tệp log.")
    else:
        print("=== Thống kê cảnh báo Suricata ===")
        for sig, total in counts.most_common():
            print(f"- {sig}: {total}")

    if args.anomaly:
        findings = detect_traffic_anomalies(events)
        if not findings:
            print("Không phát hiện bất thường hành vi bổ sung.")
        else:
            print("=== Phát hiện bất thường bổ sung ===")
            for item in findings:
                print(f"- [{item.category}] {item.detail}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
