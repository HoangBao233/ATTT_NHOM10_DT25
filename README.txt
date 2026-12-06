================================================================================
NHÓM 10 - ĐỀ TÀI 25 (ĐT25): PHÁT HIỆN XÂM NHẬP BẰNG SNORT/SURICATA
================================================================================

1. THÀNH VIÊN NHÓM 10
- Bảo (Nhóm trưởng): Hạ tầng lab Docker, docker-compose.yml, run.sh, Luật 1 (quét cổng TCP SYN), Luật 2 (SSH brute-force).
- Tấn: Luật 3 (DNS bất thường), tập traffic sạch (benign), bộ >= 10 ca kiểm thử trong tests/.
- Quang: Luật 4 (tấn công Web/HTTP), kiểm thử tinh chỉnh tham số trước/sau, Threat model, tính tay chỉ số, Báo cáo, Slide, Video.
- Tùng: Luật 5 (ICMP flood / quét bất thường), kịch bản né tránh (evasion), script phân tích log (src/main.py), đề xuất phát hiện bất thường (src/anomaly_detector.py).

2. MÔI TRƯỜNG & PHẦN MỀM YÊU CẦU
- Hệ điều hành thử nghiệm: Windows 10/11 (Docker Desktop + WSL2) hoặc Ubuntu 24.04.
- Docker Desktop (Docker 29+, Compose v5+), Python 3.10+ (kiểm thử với Python 3.14.0).
- Thư viện Python: xem `requirements.txt` (`pip install -r requirements.txt`, tối thiểu `pytest` và `matplotlib` để chạy test & vẽ biểu đồ).
- Công cụ xem gói tin: Wireshark (kiểm thử với TShark 5.0.0).
- Ảnh Docker sử dụng: `jasonish/suricata:latest`, `ubuntu:24.04`.

3. CẤU TRÚC THƯ MỤC
- `docker-compose.yml`, `docker/`, `run.sh`, `run.ps1`, `run.bat`: Dựng mạng lab cô lập (172.28.0.0/24, `internal: true`).
- `config/local.rules`: 5 luật Suricata tự viết của nhóm (`SID 1000001` - `1000005`).
- `src/main.py`: Đọc `eve.json`, tính TP/FP/TN/FN, TPR, FPR, Precision, F1, xuất CSV/JSON/Markdown & biểu đồ.
- `src/anomaly_detector.py`: Phát hiện bất thường (quét cổng chậm, SSH brute-force chậm, entropy DNS, làm rối URI HTTP, lưu lượng ICMP).
- `tests/`: Unit/boundary tests (`test_main.py`, `test_anomaly_and_metrics.py`) và bộ 12 kịch bản thực nghiệm trong lab (`run_experiments.py`).
- `data/`: `demo_keys/demo_credentials.env`, `passwords_demo.txt`, và `pcaps/*.pcap` (sạch, tấn công, né tránh).
- `evidence/`: Log cảnh báo (`fast.log`, `eve.json`, `offline_logs/`, `summary_fast.log`), `detection_metrics.{csv,json,md}`, biểu đồ `detection_comparison.png`.

4. CÁCH CHẠY BẰNG MỘT LỆNH
- Trên Windows (CMD / PowerShell):
    .\run.bat
- Trên Linux / WSL2 / Git Bash:
    ./run.sh
- Chạy script phân tích riêng một tệp log sau khi thử nghiệm:
    python src/main.py --eve evidence/offline_logs/SC11/eve.json
- Dừng và dọn dẹp container sau khi thử nghiệm:
    docker compose down

5. LƯU Ý ĐẠO ĐỨC THỰC NGHIỆM
- Mạng `lab_net` được cấu hình `internal: true`, cô lập hoàn toàn khỏi mạng ngoài.
- Tài khoản trong `data/demo_keys/demo_credentials.env` (`labuser:LabDemoOnly!2026`) chỉ dùng để demo trong lab, không hard-code trong mã nguồn Python.
