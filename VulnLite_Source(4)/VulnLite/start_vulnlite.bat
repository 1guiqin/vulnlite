@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
if exist "dist\VulnLite\VulnLite.exe" (
    if not exist "dist\VulnLite\_internal\python311.dll" (
        echo [VulnLite] dist\VulnLite is incomplete. Please extract dist\VulnLite_Portable.zip again.
        pause
        exit /b 1
    )
    start "" "dist\VulnLite\VulnLite.exe"
    exit /b 0
)
if exist "dist\VulnLite.exe" (
    start "" "dist\VulnLite.exe"
    exit /b 0
)
where python >nul 2>nul
if errorlevel 1 (
    echo [VulnLite] Python 3.10+ was not found in PATH.
    pause
    exit /b 1
)
python run.py
if errorlevel 1 pause
