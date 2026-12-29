@echo off
title VeriTrace-MAS Launcher
cd /d "%~dp0"

echo [1/2] Installing/verifying Python dependencies...
python -m pip install -r requirements.txt --quiet
if errorlevel 1 (
  echo ERROR: Failed to install dependencies. Make sure Python 3.10+ is installed and on PATH.
  pause
  exit /b 1
)

echo [2/2] Starting VeriTrace-MAS Web Application...
python run.py
pause
