@echo off
REM ============================================================
REM  ISO 27001 Compliance Agent - Windows quick run (no EXE)
REM  Requires Python 3.10+ installed on Windows
REM ============================================================

cd /d %~dp0

if not exist agent.json (
    copy agent.json.example agent.json
    echo Created agent.json - edit if your server IP differs from localhost
)

where python >nul 2>&1
if errorlevel 1 (
    echo Python not found. Install Python 3.10+ from https://python.org
    pause
    exit /b 1
)

if not exist .venv (
    echo Setting up agent environment...
    python -m venv .venv
    call .venv\Scripts\activate.bat
    pip install -e ..\shared\
    pip install -e .
) else (
    call .venv\Scripts\activate.bat
)

echo.
echo Connecting to server in agent.json ...
echo.

python -m agent.main --once -v
echo.
echo Done. Check the web UI at http://localhost:3000
pause
