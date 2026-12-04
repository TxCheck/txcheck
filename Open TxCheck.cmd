@echo off
where pythonw.exe >nul 2>&1
if errorlevel 1 (
    python "%~dp0app.py"
    if errorlevel 1 pause
) else (
    start "" pythonw.exe "%~dp0app.py"
)
