@echo off
title Aegis - Security Command
cd /d "%~dp0"

rem Pick the newest supported Python (3.11 or newer). The "py" launcher lists what is installed; otherwise use whatever "python" is.
set "PY="
for %%V in (3.14 3.13 3.12 3.11) do if not defined PY (
  py -%%V -c "import sys" >nul 2>nul && set "PY=py -%%V"
)
if not defined PY (
  where python >nul 2>nul && set "PY=python"
)
if not defined PY (
  echo Python 3.11 or newer is required. Install it from python.org, then run this file again.
  pause
  exit /b 1
)

%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 (
  echo.
  echo  WARNING: the newest Python found here is older than 3.11, which is no longer supported.
  echo  Packages for it have known security problems that are only fixed on 3.11 or newer.
  echo  Install Python 3.12 from python.org and run this file again for the supported setup.
  echo  Starting anyway.
  echo.
)

for /f %%i in ('%PY% -c "import sys; print(str(sys.version_info[0]) + str(sys.version_info[1]))"') do set "PYV=%%i"
if defined AEGIS_CHECK_ONLY (
  echo %PY% %PYV%
  exit /b 0
)

rem One marker per Python version, so switching to a newer Python installs its packages instead of starting without them.
if not exist "backend\.deps-installed-%PYV%" (
  echo Installing Python packages for Python %PYV% ^(first run only^)...
  %PY% -m pip install -r backend\requirements.txt || (pause & exit /b 1)
  echo ok> "backend\.deps-installed-%PYV%"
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
%PY% run.py
if not defined AEGIS_NO_BROWSER pause
