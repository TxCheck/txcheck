@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "TXCHECK_BUILD_PYTHON=python"
if not "%~1"=="" set "TXCHECK_BUILD_PYTHON=%~1"
set "PYINSTALLER_CONFIG_DIR=%CD%\build\pyinstaller"
"%TXCHECK_BUILD_PYTHON%" -m PyInstaller --noconfirm --clean --onefile --windowed --noupx ^
    --name TxCheck --distpath dist --workpath build\work --specpath build app.py
set "TXCHECK_BUILD_EXIT=%ERRORLEVEL%"
popd
exit /b %TXCHECK_BUILD_EXIT%
