@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title ServiceWatch

echo ========================================
echo SERVICEWATCH - DESKTOP APP
echo ========================================
echo.

set "PYEXE="

echo [1/4] Looking for Python...
where.exe python >nul 2>nul
if not errorlevel 1 (
    for /f "delims=" %%P in ('where.exe python 2^>nul') do if not defined PYEXE (
        "%%P" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
        if not errorlevel 1 set "PYEXE=%%P"
    )
)

if not defined PYEXE if exist "%LocalAppData%\Programs\Python\Python313\python.exe" set "PYEXE=%LocalAppData%\Programs\Python\Python313\python.exe"
if not defined PYEXE if exist "%LocalAppData%\Programs\Python\Python312\python.exe" set "PYEXE=%LocalAppData%\Programs\Python\Python312\python.exe"
if not defined PYEXE if exist "%ProgramFiles%\Python313\python.exe" set "PYEXE=%ProgramFiles%\Python313\python.exe"
if not defined PYEXE if exist "%ProgramFiles%\Python312\python.exe" set "PYEXE=%ProgramFiles%\Python312\python.exe"

if defined PYEXE goto PYTHON_READY

echo Python was not found. Trying to install Python 3.13...
where.exe winget >nul 2>nul
if errorlevel 1 goto MANUAL_INSTALL
winget install --id Python.Python.3.13 --exact --scope user --silent --accept-package-agreements --accept-source-agreements
if errorlevel 1 goto MANUAL_INSTALL
if exist "%LocalAppData%\Programs\Python\Python313\python.exe" set "PYEXE=%LocalAppData%\Programs\Python\Python313\python.exe"
if not defined PYEXE goto MANUAL_INSTALL

:PYTHON_READY
echo Found Python:
"%PYEXE%" --version

echo.
echo [2/4] Checking virtual environment...
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
    if errorlevel 1 rmdir /s /q ".venv"
)
if not exist ".venv\Scripts\python.exe" (
    "%PYEXE%" -m venv .venv
    if errorlevel 1 goto FAILED
)

echo.
echo [3/4] Installing application packages...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto FAILED

echo.
echo [4/4] Opening ServiceWatch desktop window...
".venv\Scripts\python.exe" desktop.py
if errorlevel 1 goto FAILED
goto END

:MANUAL_INSTALL
echo.
echo Automatic Python installation was not possible.
echo Please install Python 3.13 from:
echo https://www.python.org/downloads/windows/
start "" "https://www.python.org/downloads/windows/"
goto FAILED

:FAILED
echo.
echo ServiceWatch could not start. Read the error messages above.
pause
exit /b 1

:END
endlocal
