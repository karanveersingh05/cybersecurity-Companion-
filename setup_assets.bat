@echo off
echo Installing Pillow...
pip install Pillow
if %errorlevel% neq 0 (
    echo Pillow installation failed.
    exit /b %errorlevel%
)

echo Generating assets...
python generate_assets.py
if %errorlevel% neq 0 (
    echo Asset generation failed.
    exit /b %errorlevel%
)

echo All done!
