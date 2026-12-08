@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"

if not exist "VulnLite.exe" (
    echo [错误] 当前目录缺少 VulnLite.exe。
    echo 请完整解压 VulnLite_Portable.zip 后再运行。
    pause
    exit /b 1
)

if not exist "_internal\python311.dll" (
    echo.
    echo [错误] 缺少 _internal\python311.dll
    echo.
    echo 原因：VulnLite.exe 被单独移动，或者 _internal 文件夹不完整。
    echo VulnLite.exe 必须和 _internal 文件夹放在同一目录下。
    echo 请完整解压 VulnLite_Portable.zip。
    echo.
    pause
    exit /b 1
)

start "" "VulnLite.exe" %*
exit /b 0
