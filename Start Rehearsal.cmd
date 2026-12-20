@echo off
cd /d "%~dp0"
"%~dp0venv\Scripts\python.exe" -B -u rehearse.py
if errorlevel 1 pause
