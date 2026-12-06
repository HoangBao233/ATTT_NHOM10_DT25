================================================================================
NHÓM 10 - ĐỀ TÀI 25 (ĐT25): PHÁT HIỆN XÂM NHẬP BẰNG SNORT/SURICATA
================================================================================

1. THÀNH VIÊN NHÓM 10
- Bảo (Nhóm trưởng): Hạ tầng lab Docker, docker-compose.yml, run.sh, Luật 1 (quét cổng TCP SYN), Luật 2 (SSH brute-force).
- Tấn: Luật 3 (DNS bất thường), tập traffic sạch (benign), bộ >= 10 ca kiểm thử trong tests/.
- Quang: Luật 4 (tấn công Web/HTTP), kiểm thử tinh chỉnh tham số trước/sau, Threat model, tính tay chỉ số, Báo cáo, Slide, Video.
- Tùng: Luật 5 (ICMP flood / quét bất thường), kịch bản né tránh (evasion), script phân tích log (src/main.py), đề xuất phát hiện bất thường.

2. MÔI TRƯỜNG & PHẦN MỀM YÊU CẦU
- Hệ điều hành thử nghiệm: Windows 11 (Docker Desktop + WSL2) hoặc Ubuntu 24.04.
- Docker Desktop (hỗ trợ `docker compose`), Python 3.10+ (kiểm thử với 3.13.1).
- Thư viện Python: xem `requirements.txt` (`pip install -r requirements.txt`).
- Công cụ xem gói tin: Wireshark.
- Ảnh Docker sử dụng: `jasonish/suricata:latest`, `ubuntu:24.04`.

3. CẤU TRÚC THƯ MỤC
- `docker-compose.yml`, `docker/`, `run.sh`: Dựng mạng lab cô lập (172.28.0.0/24, `internal: true`).
- `config/local.rules`: 5 luật Suricata tự viết của nhóm.
- `src/main.py`: Script Python đọc `evidence/eve.json`, tính tỷ lệ phát hiện / báo động sai.
- `tests/`: Bộ >= 10 ca kiểm thử (chuẩn, biên, lỗi, né tránh).
- `data/`: Các tệp `.pcap` (tấn công, sạch, né tránh).
- `evidence/`: Log cảnh báo (`fast.log`, `eve.json`), biểu đồ, ảnh chụp minh chứng.

4. CÁCH CHẠY BẰNG MỘT LỆNH
- Trên Linux / WSL2 / Git Bash:
    ./run.sh
- Hoặc trên PowerShell (Windows):
    docker compose up -d --build
- Chạy script thống kê log sau khi thử nghiệm:
    python src/main.py --eve evidence/eve.json

5. LƯU Ý ĐẠO ĐỨC THỰC NGHIỆM
- Mạng `lab_net` được cấu hình `internal: true`, cô lập hoàn toàn khỏi mạng ngoài.
- Tài khoản `labuser:LabDemoOnly!2026` trong `victim.Dockerfile` chỉ dùng để demo trong lab.
