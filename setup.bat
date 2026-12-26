@echo off
rem Creates .venv next to this script and installs requirements.txt into it,
rem then opens a prompt with it activated.
rem Safe to re-run: an existing .venv is reused.
setlocal
cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" goto install

set "PY=python"
where py >nul 2>nul && set "PY=py -3"

echo Creating virtual environment in .venv ...
%PY% -m venv .venv
if errorlevel 1 goto fail

:install
echo Installing requirements ...
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto fail

echo.
echo Done. The virtual environment is active in this window. Type "exit" to leave it.
rem A script cannot activate its parent shell, so open an activated prompt here.
cmd /k .venv\Scripts\activate.bat
exit /b 0

:fail
echo.
echo Setup failed. See the error above. Python 3 must be installed.
pause
exit /b 1
