@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    py -3 -m venv .venv
    if errorlevel 1 goto failed
)

echo Installing build requirements...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check --upgrade -r requirements-build.txt
if errorlevel 1 goto failed

echo.
echo Building single-file Hexcomp.exe...
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean Hexcomp.spec
if errorlevel 1 goto failed

echo.
echo Build complete: dist\Hexcomp.exe
echo This is a one-file build. It can be copied to another compatible Windows PC.
pause
goto end

:failed
echo.
echo Build failed. Review the error above.
pause
:end
endlocal
