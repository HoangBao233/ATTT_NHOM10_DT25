#!/usr/bin/env bash
# Author: Nhóm 10 (Bảo) - ĐT25
# Script dựng mạng lab Suricata bằng Docker Compose và chạy toàn bộ kiểm thử bằng 1 lệnh.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

mkdir -p data/pcaps evidence/offline_logs

echo "[1/4] Build và khởi động mạng lab cô lập (victim, ids, attacker)..."
docker compose up -d --build

echo "[2/4] Kiểm tra cấu hình luật Suricata (suricata -T)..."
docker exec dt25_suricata suricata -T -k none -S /opt/dt25_config/local.rules

echo "[3/4] Chạy unit tests (tests/test_main.py, tests/test_anomaly_and_metrics.py)..."
python3 -m pytest -v tests/

echo "[4/4] Chạy 12 kịch bản lab và xuất minh chứng vào data/pcaps & evidence/..."
python3 tests/run_experiments.py --root "${SCRIPT_DIR}"
