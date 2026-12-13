@echo off
REM Builds the assembly backend on Windows. Needs MinGW-w64 gcc on PATH (MSYS2: pacman -S mingw-w64-ucrt-x86_64-gcc).
python native\build.py
pause
