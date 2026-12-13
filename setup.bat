@echo off
REM One-time setup on Windows: virtual environment, dependencies, native library (needs MinGW-w64 gcc on PATH).
cd /d "%~dp0"
python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install --force-reinstall -r requirements.txt
python native\build.py || echo Native build failed - the Python fallback will be used.
echo Done. Start the application with run.bat
pause
