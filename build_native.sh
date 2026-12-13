#!/usr/bin/env bash
# Build the assembly backend on Linux (needs gcc).
cd "$(dirname "$0")"
if [ -x .venv/bin/python ]; then .venv/bin/python native/build.py; else python3 native/build.py; fi
