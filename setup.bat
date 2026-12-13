@echo off
setlocal
cd /d "%~dp0"
echo ============================================================
echo   PolyVerso - one-time setup
echo ============================================================
echo.
py --version >nul 2>&1
if errorlevel 1 goto nopy
echo Found Python:
py --version
echo.
echo Installing the packages the recorder needs
echo (cryptography, pyatv, srptools 1.0.1, pywebview for the window)...
echo.
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
if errorlevel 1 goto piperr
echo.
echo ------------------------------------------------------------
echo Setup complete.
where ffmpeg >nul 2>&1
if errorlevel 1 echo (optional) for a double-click .mp4: winget install Gyan.FFmpeg
echo To record, double-click record.bat
echo ------------------------------------------------------------
echo.
pause
exit /b 0
:piperr
echo.
echo A dependency failed to install. Scroll up to see which one.
echo.
pause
exit /b 1
:nopy
echo Python was not found on this PC.
echo Install it:  winget install Python.Python.3.12
echo (or https://python.org  -- tick "Add python.exe to PATH")
echo Then run setup again.
echo.
pause
exit /b 1
