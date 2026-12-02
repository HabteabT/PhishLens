@echo off
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo Setting up PhishLens for the first time...
  py -3 -m venv .venv
  if errorlevel 1 goto fail
  .venv\Scripts\python.exe -m pip install -r requirements.txt
  if errorlevel 1 goto fail
)

echo.
echo PhishLens is starting.
echo Open http://127.0.0.1:8000 in your browser.
echo Leave this window open. Press Ctrl+C to stop.
echo.
.venv\Scripts\python.exe -m phishlens
if errorlevel 1 goto fail
goto end

:fail
echo.
echo PhishLens did not start.
pause

:end
