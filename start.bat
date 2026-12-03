@echo off
cd /d "%~dp0"
rem Set LAN=1 to make the dashboard reachable from your phone (read-only). Set to 0 for local only.
set LAN=1
start "" http://127.0.0.1:8080
python monitor.py
pause
