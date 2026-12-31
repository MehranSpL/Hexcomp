@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    py -3 -m venv .venv
    if errorlevel 1 goto failed
)

".venv\Scripts\python.exe" -c "import PySide6" >nul 2>nul
if errorlevel 1 (
    echo Installing Hexcomp dependencies...
    ".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
    if errorlevel 1 goto failed
)

".venv\Scripts\python.exe" -m hexcomp.main
if errorlevel 1 goto failed
goto end

:failed
echo.
echo Hexcomp could not start. Check the Python installation and the error above.
pause

:end
endlocal
