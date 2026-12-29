Set-Location -Path $PSScriptRoot
Write-Host "[1/2] Installing/verifying Python dependencies..." -ForegroundColor Cyan
python -m pip install -r requirements.txt --quiet
Write-Host "[2/2] Starting VeriTrace-MAS Web Application..." -ForegroundColor Green
python run.py
