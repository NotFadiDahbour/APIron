@echo off
setlocal
pushd "%~dp0"
set "MODE=%~1"
if "%MODE%"=="" set "MODE=v2"
if "%MODE%"=="v1" goto v1
if "%MODE%"=="v2" goto v2
echo Usage: run_windows.bat [v1^|v2]
popd
exit /b 2
:v1
set "SCRIPT=v1_vulnerable.py"
goto launch
:v2
set "SCRIPT=v2_secured.py"
if not exist cert.pem goto setup
if not exist key.pem goto setup
if defined JWT_SECRET goto launch
if not exist .jwt_secret goto setup
set /p JWT_SECRET=<.jwt_secret
if not defined JWT_SECRET goto setup
:launch
if not exist ".venv-windows\Scripts\python.exe" goto setup
".venv-windows\Scripts\python.exe" "%SCRIPT%"
set "RESULT=%ERRORLEVEL%"
popd
exit /b %RESULT%
:setup
echo Run setup_windows.bat first.
popd
exit /b 1
