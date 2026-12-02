@echo off
rem ===============================================================
rem  DNSGuard setup: creates a private Python environment (.venv)
rem  and installs the two libraries DNSGuard needs.
rem  No administrator rights are needed.
rem ===============================================================
setlocal
cd /d "%~dp0"
echo.
echo  DNSGuard Setup
echo  --------------

rem 1) Find Python (the "py" launcher first, then "python").
set "PY="
py -3 --version >nul 2>&1 && set "PY=py -3"
if not defined PY python --version >nul 2>&1 && set "PY=python"
if not defined PY goto :no_python

%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if errorlevel 1 goto :old_python

rem 2) Create the virtual environment (only if it is missing or broken).
if exist ".venv\Scripts\python.exe" ".venv\Scripts\python.exe" -c "import sys" >nul 2>&1 && goto :install
echo  Creating virtual environment...
%PY% -m venv --clear .venv
if errorlevel 1 goto :venv_failed

:install
echo  Installing libraries (internet needed this one time)...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto :pip_failed

echo.
echo  Setup finished. Now double-click "Start DNSGuard.bat".
echo.
pause
exit /b 0

:no_python
echo  ERROR: Python was not found. Install Python 3 from python.org
echo         and tick "Add python.exe to PATH" during installation.
pause
exit /b 1

:old_python
echo  ERROR: DNSGuard needs Python 3.10 or newer.
pause
exit /b 1

:venv_failed
echo  ERROR: Could not create the virtual environment.
echo         Close any running DNSGuard window and try again.
pause
exit /b 1

:pip_failed
echo  ERROR: Could not install the libraries. Check your internet
echo         connection and run Setup.bat again.
pause
exit /b 1
