@echo off
setlocal enabledelayedexpansion
title Cybersecurity Companion
cd /d "%~dp0"

echo ============================================
echo   Cybersecurity Companion - Launcher
echo ============================================
echo.

:: Ensure virtual environment exists and works on this machine
if not exist "venv\Scripts\python.exe" (
    echo [1/2] Creating Python virtual environment...
    python -m venv venv
    if errorlevel 1 (
        echo ERROR: Python was not found in PATH. Please install Python 3.10+.
        pause
        exit /b 1
    )
    echo [2/2] Installing required packages...
    "venv\Scripts\python.exe" -m pip install --upgrade pip --quiet
    "venv\Scripts\pip.exe" install -r requirements.txt
    if errorlevel 1 (
        echo ERROR: Failed to install dependencies from requirements.txt.
        pause
        exit /b 1
    )
) else (
    "venv\Scripts\python.exe" -c "import PyQt6, PyQt6.QtWebEngineWidgets" >nul 2>&1
    if errorlevel 1 (
        echo Virtual environment needs dependency repair. Installing requirements...
        "venv\Scripts\pip.exe" install -r requirements.txt
        if errorlevel 1 (
            echo ERROR: Failed to install dependencies.
            pause
            exit /b 1
        )
    )
)

echo Launching Cybersecurity Companion...
"venv\Scripts\python.exe" main.py

if errorlevel 1 (
    echo.
    echo Application exited with an error code (%errorlevel%).
    pause
    exit /b %errorlevel%
)

endlocal
