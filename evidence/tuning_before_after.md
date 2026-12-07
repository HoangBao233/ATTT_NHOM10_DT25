# Kết quả kiểm thử tinh chỉnh tham số trước/sau — Luật 4 (Quang)

## 1. So sánh chỉ số giữa các lần tinh chỉnh

| Cấu hình Luật 4 | TP | FN | FP | TN | TPR | FPR | Precision | F1-Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Trước tinh chỉnh (Rule rộng `content:"select"`) | 2 | 0 | 1 | 1 | 100.0% | 50.0% | 66.7% | 80.0% |
| Sau tinh chỉnh chữ ký (`pcre:"/union\\s+select/i"`) | 1 | 1 | 0 | 2 | 50.0% | 0.0% | 100.0% | 66.7% |
| Sau tinh chỉnh + Anomaly Detector (`SID 1000004` + `anomaly_http_evasion`) | 2 | 0 | 0 | 2 | 100.0% | 0.0% | 100.0% | 100.0% |

## 2. Chi tiết trên từng mẫu HTTP

| Mã | Kịch bản HTTP | Nhãn | Trước (Rule rộng) | Sau (Rule chặt) | Sau + Anomaly |
| :--- | :--- | :---: | :---: | :---: | :---: |
| H1 | HTTP Benign (normal search) | benign | MISS | MISS | MISS |
| H2 | HTTP Benign (tu khoa 'select course') | benign | ALERT | MISS | MISS |
| H3 | HTTP SQLi chuan (UNION SELECT) | attack | ALERT | ALERT | ALERT |
| H4 | HTTP SQLi ne tranh (/**/ + %25) | attack | ALERT | MISS | ALERT |
