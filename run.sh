#!/usr/bin/env bash
# Author: Nhóm 10 (Bảo) - ĐT25
# Script dựng và kiểm tra nhanh môi trường lab Suricata bằng Docker Compose.

set -euo pipefail

echo "[1/3] Build và khởi động mạng lab cô lập (victim, ids, attacker)..."
docker compose up -d --build

echo "[2/3] Trạng thái các container:"
docker compose ps

echo "[3/3] Hoàn tất. Để xem cảnh báo Suricata theo thời gian thực:"
echo "      tail -f evidence/fast.log"
echo "      Để mở shell máy tấn công trong lab:"
echo "      docker exec -it dt25_attacker bash"
