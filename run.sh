#!/usr/bin/env bash
# Start the simulator on Linux / macOS (uses .venv if setup.sh created it). Extra arguments are passed on,
# for example:  ./run.sh --cli --all
cd "$(dirname "$0")"
if [ -x .venv/bin/python ]; then exec .venv/bin/python main.py "$@"; else exec python3 main.py "$@"; fi
