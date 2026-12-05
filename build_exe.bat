@echo off
echo Building Cybersecurity Companion as EXE...
python -m PyInstaller build.spec -y
if %errorlevel% neq 0 (
    echo Build failed!
    pause
    exit /b %errorlevel%
)
echo Build completed successfully!
echo Executable is in the 'dist' folder.
pause
