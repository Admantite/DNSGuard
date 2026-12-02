@echo off
rem  Starts DNSGuard and opens the dashboard at http://127.0.0.1:8080
setlocal
cd /d "%~dp0"
title DNSGuard - keep this window open

if not exist ".venv\Scripts\python.exe" goto :need_setup
".venv\Scripts\python.exe" -c "import flask, dnslib" >nul 2>&1
if errorlevel 1 goto :need_setup

".venv\Scripts\python.exe" app.py
rem  Keep the window open so any final warning can be read.
pause
exit /b

:need_setup
echo.
echo  DNSGuard is not set up yet. Please run Setup.bat first.
echo.
pause
exit /b 1
