@echo off
setlocal
pushd "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
    set "PYTHON=python"
) else (
    set "PYTHON=py -3"
)
%PYTHON% -c "import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)"
if errorlevel 1 (
    echo Install Python 3.11 or newer from python.org and enable Add Python to PATH.
    goto fail
)
%PYTHON% -m venv .venv-windows
if errorlevel 1 goto fail
".venv-windows\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto fail
if not exist cert.pem goto certificate
if not exist key.pem goto certificate
goto secret
:certificate
".venv-windows\Scripts\python.exe" generate_cert.py
if errorlevel 1 goto fail
:secret
".venv-windows\Scripts\python.exe" -c "from pathlib import Path; import secrets; p=Path('.jwt_secret'); p.write_text(secrets.token_hex(32)) if not p.exists() or not p.stat().st_size else None"
if errorlevel 1 goto fail
echo Ready. Run: run_windows.bat v2  or  run_windows.bat v1
popd
exit /b 0
:fail
echo Setup failed. Check the error above.
popd
exit /b 1
