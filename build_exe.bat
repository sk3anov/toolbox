@echo off
rem One-click build: installs what is needed, then builds dist\toolbox.exe
where python >nul 2>nul || (winget install -e --id Python.Python.3.13 --silent --accept-package-agreements --accept-source-agreements & echo Python installed. Close this window and run build_exe.bat again. & pause & exit /b)
python -m pip install --upgrade psutil pywebview pyinstaller pycaw
set ICON=
if exist toolbox.ico set ICON=--icon toolbox.ico
python -m PyInstaller --onefile --noconsole --uac-admin --hidden-import comtypes --hidden-import pycaw.pycaw --name toolbox %ICON% toolbox.py
echo.
echo Done: dist\toolbox.exe
pause
