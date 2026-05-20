@echo off
setlocal
echo ==========================================
echo   Port Scanner - Windows Build
echo ==========================================
echo.

REM Check if Python is available
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not installed or not in PATH.
    echo Please install Python 3.8+ from https://python.org
    pause
    exit /b 1
)

echo [1/4] Installing PyInstaller...
pip install pyinstaller -q --disable-pip-version-check
if errorlevel 1 (
    echo [ERROR] Failed to install PyInstaller.
    pause
    exit /b 1
)

echo [2/4] Building scan.exe (CLI)...
pyinstaller --onefile --console --name scan ^
    --add-data "scanner;scanner" ^
    --clean ^
    scan.py
if errorlevel 1 (
    echo [ERROR] scan.exe build failed.
    pause
    exit /b 1
)

echo [3/4] Building scan-gui.exe (GUI)...
pyinstaller --onefile --windowed --name scan-gui ^
    --add-data "scanner;scanner" ^
    --hidden-import tkinter ^
    --hidden-import tkinter.scrolledtext ^
    --clean ^
    scan-gui.py
if errorlevel 1 (
    echo [ERROR] scan-gui.exe build failed.
    pause
    exit /b 1
)

echo [4/4] Build complete!
echo.
echo Executables:
echo   dist\scan.exe     - CLI scanner
echo   dist\scan-gui.exe - GUI scanner
echo.
echo Usage:
echo   scan.exe -t 192.168.1.0/24 -p 1-1024
echo   scan-gui.exe        (double-click to launch)
echo ==========================================

endlocal
pause
