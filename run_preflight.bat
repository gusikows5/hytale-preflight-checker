@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
set "TARGET_DIR=%~1"
if "%TARGET_DIR%"=="" set "TARGET_DIR=."
python "%SCRIPT_DIR%hytale_preflight.py" check --server-dir "%TARGET_DIR%"
pause
