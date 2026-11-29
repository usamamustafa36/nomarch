@echo off
REM Build ComplianceAgent.exe on Windows
cd /d %~dp0\..

echo Agent root: %CD%

if not exist agent\main.py (
    echo ERROR: agent\main.py not found. Folder layout should be:
    echo   win-complience\agent\agent\main.py
    pause
    exit /b 1
)

if not exist ..\\shared\pyproject.toml (
    echo ERROR: ..\\shared not found. Copy shared folder next to agent.
    pause
    exit /b 1
)

if not exist .venv (
    python -m venv .venv
)
call .venv\Scripts\activate.bat

pip install -e ..\shared\
pip install -e .
pip install pyinstaller

pyinstaller packaging\agent.spec --distpath dist --workpath build --noconfirm
if errorlevel 1 (
    echo PyInstaller FAILED
    pause
    exit /b 1
)

copy /Y agent.json.example dist\ComplianceAgent\agent.json

echo.
echo BUILD OK: dist\ComplianceAgent\ComplianceAgent.exe
echo Run: dist\ComplianceAgent\ComplianceAgent.exe --once -v
pause
