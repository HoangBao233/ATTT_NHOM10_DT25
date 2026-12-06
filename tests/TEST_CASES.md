# Danh sách ca kiểm thử – Phần phụ trách của Tấn (Nhóm 10 - ĐT25)

**Tác giả:** Tấn  
**Phạm vi:** Luật 3 (`SID: 1000003`), tập traffic sạch `data/benign.pcap`, bộ kiểm thử `tests/` cho `src/main.py` và kiểm chứng logic biên/né tránh.

## 1. Các ca kiểm thử tự động đã hoàn thiện (`pytest`)

| Mã ca | Loại | Tệp / Hàm kiểm thử | Mô tả & Kết quả mong đợi | Trạng thái |
| :--- | :--- | :--- | :--- | :--- |
| **TC-01** | Chuẩn | `tests/test_main.py::test_summarize_eve_alerts_counts_signatures` | Đếm đúng cảnh báo `alert` trong `eve.json`, bỏ qua `flow`/`dns`. | Hoàn thiện |
| **TC-02** | Lỗi | `tests/test_main.py::test_summarize_eve_alerts_missing_file` | Ném `FileNotFoundError` khi tệp log không tồn tại. | Hoàn thiện |
| **TC-03** | Biên | `tests/test_main.py::test_summarize_eve_alerts_empty_and_blank_lines` | Tệp `eve.json` rỗng / toàn khoảng trắng trả về `Counter` rỗng. | Hoàn thiện |
| **TC-04** | Lỗi | `tests/test_main.py::test_summarize_eve_alerts_skips_malformed_json_lines` | Dòng JSON hỏng bị bỏ qua an toàn (`try/except`), không dừng chương trình. | Hoàn thiện |
| **TC-05** | Biên | `tests/test_main.py::test_summarize_eve_alerts_missing_signature_defaults_unknown` | Sự kiện `alert` thiếu `signature` quay về nhãn `"unknown"`. | Hoàn thiện |
| **TC-06** | Chuẩn & Lỗi | `tests/test_main.py::test_cli_main_success_empty_and_missing` | Kiểm tra CLI `main()` với `--eve` hợp lệ (exit 0), rỗng (exit 0), thiếu (exit 1). | Hoàn thiện |
| **TC-07** | Chuẩn | `tests/test_rule3_and_benign.py::test_rule3_present_and_well_formed_without_altering_peers` | Xác nhận Luật 3 (`SID: 1000003`) đúng cú pháp Suricata `dns.query; bsize:>50;` và giữ nguyên phần các bạn khác. | Hoàn thiện |
| **TC-08** | Biên | `tests/test_rule3_and_benign.py::test_rule3_dns_length_boundary_and_direction` | Biên độ dài tên miền DNS: 50 byte không cảnh báo, 51 byte cảnh báo, phản hồi `qr=1` không cảnh báo. | Hoàn thiện |
| **TC-09** | Né tránh | `tests/test_rule3_and_benign.py::test_rule3_evasion_short_chunked_dns_and_anomaly_signal` | Chia nhỏ payload DNS tunneling $\le 50$ byte qua mặt chữ ký (FN), nhưng bất thường tần suất (>10 truy vấn / <2s) phát hiện được. | Hoàn thiện |
| **TC-10** | Chuẩn | `tests/test_rule3_and_benign.py::test_benign_pcap_structure_and_lab_protocols` | Xác nhận `data/benign.pcap` hợp lệ, dùng đúng dải IP `172.28.0.0/24` và đủ 4 giao thức sạch (DNS, HTTP, SSH, ICMP). | Hoàn thiện |
| **TC-11** | Chuẩn (Sạch) | `tests/test_rule3_and_benign.py::test_benign_pcap_zero_false_positives_for_rule3_and_safe_rates` | Xác nhận `data/benign.pcap` có 0 truy vấn DNS > 50 byte (FPR = 0 với Luật 3) và không chứa burst tấn công. | Hoàn thiện |
| **TC-12** | Tích hợp mô phỏng | `tests/test_main.py::test_summarize_eve_alerts_five_rule_types_and_benign_events` | Mô phỏng `eve.json` có đủ 5 SID và các event sạch, kiểm tra tổng hợp đếm chính xác. | Hoàn thiện |

## 2. Các ca kiểm thử tích hợp đang chờ dữ liệu từ thành viên khác & Docker Desktop

| Mã ca | Hạng mục phụ thuộc | Lý do chưa thể hoàn thiện |
| :--- | :--- | :--- |
| **TC-13** | Kiểm thử Suricata thật (`suricata -T` và `suricata -r /data/benign.pcap`) | Chờ bật **Docker Desktop** lần đầu trên máy để chạy container `jasonish/suricata:latest`. |
| **TC-14** | Kiểm thử `.pcap` tấn công của **Luật 1–2 (Bảo)**, **Luật 4 (Quang)**, **Luật 5 (Tùng)** | Chờ Bảo, Quang, Tùng bổ sung nội dung Luật 1, 2, 4, 5 trong `config/local.rules` và `.pcap` tấn công ở Tuần 2. |
| **TC-15** | Kiểm thử hàm tính `TP, FP, TN, FN, Detection Rate, FPR` | Chờ **Tùng** hoàn thiện các hàm tính chỉ số trong `src/main.py` ở Tuần 2. |
| **TC-16** | Kiểm thử end-to-end kịch bản né tránh & module phát hiện bất thường | Chờ **Tùng** và **Quang** hoàn tất kịch bản né tránh và giải pháp phát hiện bất thường ở Tuần 2. |
