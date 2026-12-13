@echo off
REM Windows launcher (use run.sh on Linux).
cd /d "%~dp0"
if exist .venv\Scripts\python.exe (.venv\Scripts\python.exe main.py %*) else (python main.py %*)
