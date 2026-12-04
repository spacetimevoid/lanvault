@echo off
chcp 65001 >nul
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo [LOI] Chua cai dat Node.js (>= 18). Hay cai Node.js tren may nay truoc.
  pause
  exit /b 1
)
node src\cli.mjs ui
pause
