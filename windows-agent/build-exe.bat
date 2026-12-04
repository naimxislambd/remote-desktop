@echo off
REM MyControl Windows agent — one-click EXE builder (run on your Windows PC)
REM Double-click this file. It installs Python 3.12 (via winget, if needed),
REM installs PyInstaller, and builds:
REM   dist\MyControlAgent.exe  - console agent (HTTPS API on port 18741)
REM   dist\MyControl.exe       - GUI (dashboard, pairing code, power buttons)
REM No GitHub account or upload needed. Run it from the windows-agent folder.

setlocal
cd /d "%~dp0"

if not exist agent.py (
  echo ERROR: agent.py is missing from this folder.
  echo You probably ran only build-exe.bat by itself.
  echo Please unzip the FULL mycontrol-windows-agent.zip first, then
  echo double-click build-exe.bat inside the unzipped folder.
  pause
  exit /b 1
)
if not exist windows_app.py (
  echo ERROR: windows_app.py is missing from this folder.
  echo Please unzip the FULL mycontrol-windows-agent.zip first, then
  echo double-click build-exe.bat inside the unzipped folder.
  pause
  exit /b 1
)

where python >nul 2>nul
if %errorlevel% neq 0 (
  echo Python not found. Installing Python 3.12 with winget...
  winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements
  if %errorlevel% neq 0 (
    echo ERROR: Could not install Python. Install it from https://www.python.org/downloads/
    echo and tick "Add python.exe to PATH", then run this file again.
    pause
    exit /b 1
  )
  REM Refresh PATH for this session
  set "PATH=%LOCALAPPDATA%\Programs\Python\Python312;%LOCALAPPDATA%\Programs\Python\Python312\Scripts;%PATH%"
)

echo Installing PyInstaller...
python -m pip install --upgrade pyinstaller
if %errorlevel% neq 0 (
  echo ERROR: PyInstaller install failed.
  pause
  exit /b 1
)

echo Building MyControlAgent.exe ...
python -m PyInstaller --onefile --console --name MyControlAgent agent.py
if %errorlevel% neq 0 (
  echo ERROR: Agent build failed.
  pause
  exit /b 1
)

echo Building MyControl.exe ...
python -m PyInstaller --onefile --windowed --name MyControl windows_app.py
if %errorlevel% neq 0 (
  echo ERROR: GUI build failed.
  pause
  exit /b 1
)

echo.
echo DONE. Your EXE files are in:
echo   %CD%\dist\MyControlAgent.exe
echo   %CD%\dist\MyControl.exe
echo.
echo Run MyControl.exe for the GUI, or MyControlAgent.exe --execute for the
echo background agent. First run: turn off Fast Startup, enable Wake-on-LAN
echo in BIOS and on the network adapter (see README.md).
echo.
pause
