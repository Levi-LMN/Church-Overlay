@echo off
cd /d "%~dp0"
"%~dp0venv\Scripts\python.exe" -B run.py
if errorlevel 1 pause
