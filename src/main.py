"""
Author: Nhóm 10 (Tùng) - ĐT25
Khung chương trình đọc log Suricata (eve.json) và tính các chỉ số đánh giá IDS.
Sẽ được hoàn thiện ở Tuần 2 để tính TP, FP, TN, FN, Detection Rate và FPR.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path


def summarize_eve_alerts(eve_path: Path) -> Counter[str]:
    """Đọc tệp eve.json của Suricata và thống kê số lượng cảnh báo theo signature."""
    if not eve_path.exists():
        raise FileNotFoundError(f"Không tìm thấy tệp log: {eve_path}")

    counts: Counter[str] = Counter()
    with eve_path.open("r", encoding="utf-8") as f:
        for line_no, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                print(f"[Cảnh báo] Bỏ qua dòng {line_no} lỗi JSON: {exc}")
                continue
            if event.get("event_type") == "alert":
                sig = event.get("alert", {}).get("signature", "unknown")
                counts[sig] += 1
    return counts


def main() -> int:
    """Điểm vào CLI để kiểm tra nhanh log cảnh báo từ thư mục evidence/."""
    parser = argparse.ArgumentParser(
        description="Phân tích log cảnh báo Suricata (ĐT25 - Nhóm 10)."
    )
    parser.add_argument(
        "--eve",
        type=Path,
        default=Path("evidence/eve.json"),
        help="Đường dẫn tới tệp eve.json (mặc định: evidence/eve.json).",
    )
    args = parser.parse_args()

    try:
        counts = summarize_eve_alerts(args.eve)
    except FileNotFoundError as exc:
        print(f"Thông báo: {exc}")
        print("Hãy chạy lab Docker và tái hiện traffic trước khi thống kê.")
        return 1
    except OSError as exc:
        print(f"Lỗi đọc tệp: {exc}")
        return 1

    if not counts:
        print("Chưa ghi nhận cảnh báo nào trong tệp log.")
        return 0

    print("=== Thống kê cảnh báo Suricata ===")
    for sig, total in counts.most_common():
        print(f"- {sig}: {total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
