# Bảng kết quả phát hiện xâm nhập & báo động sai (ĐT25 - Nhóm 10)

## 1. So sánh tổng hợp: Signature-only vs Signature + Anomaly

| Chế độ phát hiện | TP | FN | FP | TN | Tỷ lệ phát hiện (TPR) | Báo động sai (FPR) | Precision | F1-Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Suricata Signature-only | 5 | 3 | 0 | 4 | 62.5% | 0.0% | 100.0% | 76.9% |
| Suricata + Anomaly Detector | 8 | 0 | 0 | 4 | 100.0% | 0.0% | 100.0% | 100.0% |

## 2. Chi tiết từng kịch bản kiểm thử

| Mã | Kịch bản | Loại | Nhãn | Signature Alerts (SIDs) | Anomaly Findings | Sig Phát hiện | Hybrid Phát hiện |
| :--- | :--- | :--- | :---: | :--- | :--- | :---: | :---: |
| SC01 | Normal HTTP browsing | baseline | benign | 0 (-) | 0 (-) | NO | NO |
| SC02 | Normal DNS queries | baseline | benign | 0 (-) | 0 (-) | NO | NO |
| SC03 | Normal single SSH login | baseline | benign | 0 (-) | 0 (-) | NO | NO |
| SC04 | Fast TCP SYN port scan (nmap -sS) [Luat 1 - Bao] | standard_attack | attack | 1 (1000001) | 1 (anomaly_port_scan) | YES | YES |
| SC05 | SSH brute-force attack (hydra) [Luat 2 - Bao] | standard_attack | attack | 1 (1000002) | 1 (anomaly_ssh_bruteforce) | YES | YES |
| SC06 | Oversized DNS tunneling query [Luat 3 - Tan] | standard_attack | attack | 1 (1000003) | 1 (anomaly_dns_tunneling) | YES | YES |
| SC07 | Standard HTTP SQL injection (UNION SELECT) [Luat 4 - Quang] | standard_attack | attack | 1 (1000004) | 1 (anomaly_http_evasion) | YES | YES |
| SC08 | ICMP echo flood (hping3) [Luat 5 - Tung] | standard_attack | attack | 1 (1000005) | 1 (anomaly_icmp_flood) | YES | YES |
| SC09 | Boundary: 3 normal SSH logins (duoi nguong 5) | boundary | benign | 0 (-) | 0 (-) | NO | NO |
| SC10 | Evasion 1: Slow low-rate TCP SYN scan (ne cua so 5s) | evasion | attack | 0 (-) | 1 (anomaly_port_scan) | NO | YES |
| SC11 | Evasion 2: Obfuscated & double-encoded HTTP SQLi | evasion | attack | 0 (-) | 2 (anomaly_http_evasion) | NO | YES |
| SC12 | Evasion 3: Short high-entropy DNS tunneling (<55B) | evasion | attack | 0 (-) | 1 (anomaly_dns_tunneling) | NO | YES |
