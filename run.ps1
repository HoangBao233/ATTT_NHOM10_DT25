# Author: Nhóm 10 (Bảo) - ĐT25
# Script dựng mạng lab Suricata bằng Docker Compose và chạy kiểm thử trên Windows PowerShell.
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

New-Item -ItemType Directory -Force -Path (Join-Path $RootDir "data\pcaps") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $RootDir "evidence\offline_logs") | Out-Null

Write-Host "[1/4] Build và khởi động mạng lab cô lập (victim, ids, attacker)..."
docker compose up -d --build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[2/4] Kiểm tra cấu hình luật Suricata (suricata -T)..."
docker exec dt25_suricata suricata -T -k none -S /opt/dt25_config/local.rules
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[3/4] Chạy unit tests (pytest)..."
python -m pytest -v tests/
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[4/4] Chạy 12 kịch bản lab và xuất minh chứng vào data/pcaps & evidence/..."
python tests\run_experiments.py --root $RootDir
exit $LASTEXITCODE
