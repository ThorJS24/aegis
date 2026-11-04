@echo off
title Aegis - Security Command
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
  echo Python 3.10 or newer is required. Install it from python.org, then run this file again.
  pause
  exit /b 1
)

if not exist "backend\.deps-installed" (
  echo Installing Python packages ^(first run only^)...
  python -m pip install -r backend\requirements.txt || (pause & exit /b 1)
  echo ok> "backend\.deps-installed"
)

if not exist "frontend\dist\index.html" (
  where npm >nul 2>nul
  if errorlevel 1 (
    echo The interface has not been built and Node.js is not installed. Install Node 20+ from nodejs.org, then run this file again.
    pause
    exit /b 1
  )
  echo Building the interface ^(first run only^)...
  pushd frontend
  call npm install || (popd & pause & exit /b 1)
  call npm run build || (popd & pause & exit /b 1)
  popd
)

echo.
echo  Aegis is starting at http://127.0.0.1:8000
echo  Close this window to stop it.
echo.
if not defined AEGIS_NO_BROWSER start "" cmd /c "timeout /t 3 >nul & start http://127.0.0.1:8000"
python run.py
if not defined AEGIS_NO_BROWSER pause
