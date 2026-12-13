#!/usr/bin/env bash
# One-time setup on Linux / macOS: virtual environment, dependencies, native assembly library.
set -e
cd "$(dirname "$0")"
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
pip install --force-reinstall -r requirements.txt
if python native/build.py; then echo "assembly backend built"; else echo "native build failed (needs gcc) - the Python fallback will be used"; fi
echo "Done. Start the application with:  ./run.sh"
