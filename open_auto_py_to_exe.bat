@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    py -3 -m venv .venv
    if errorlevel 1 goto failed
)

".venv\Scripts\python.exe" -m pip install --disable-pip-version-check --upgrade -r requirements-auto-py-to-exe.txt
if errorlevel 1 goto failed

".venv\Scripts\python.exe" -m auto_py_to_exe
if errorlevel 1 goto failed
goto end

:failed
echo.
echo Could not open auto-py-to-exe. Check the Python installation and the error above.
pause
:end
endlocal
