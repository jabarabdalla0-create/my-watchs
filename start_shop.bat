@echo off
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3 was not found. Install Python 3 and try again.
  pause
  exit /b 1
)
start "" /b python server.py
timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:8765/"
echo.
echo Keep this window open while using the ROLEX shop.
pause