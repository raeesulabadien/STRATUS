@echo off
setlocal
title STRATUS Security Operations Console
cd /d "%~dp0"

echo.
echo ============================================================
echo   STRATUS - Dual-Engine Terraform Security ^& CTI Console
echo ============================================================
echo   Starting FastAPI backend and loading CodeBERT v2 offline...
echo   First boot takes ~15-35s while CodeBERT ^& Checkov load.
echo   Your browser will open automatically once the server is ready.
echo   Dashboard URL: http://127.0.0.1:8000
echo   Press Ctrl+C in this window to stop the server.
echo ============================================================
echo.

if not exist "%~dp0.venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found at "%~dp0.venv\Scripts\python.exe"
    echo Run setup first: python -m venv .venv ^&^& .venv\Scripts\pip install -r requirements.txt
    pause
    exit /b 1
)

"%~dp0.venv\Scripts\python.exe" -u "%~dp0run_dashboard.py" --host 127.0.0.1 --port 8000 --open
if errorlevel 1 (
    echo.
    echo [ERROR] STRATUS exited with code %errorlevel%.
)
pause
