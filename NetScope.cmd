@echo off
setlocal
set "netscope_launch=import pathlib, subprocess, sys; import psutil, websocket, tkinter; assert sys.version_info >= (3,10); subprocess.Popen([str(pathlib.Path(sys.executable).with_name('pythonw.exe')), '-B', sys.argv[1]])"
python.exe -c "%netscope_launch%" "%~dp0NetScope.pyw" >nul 2>nul
if errorlevel 1 goto use_py
exit /b

:use_py
py -3 -c "%netscope_launch%" "%~dp0NetScope.pyw" >nul 2>nul
if errorlevel 1 goto missing
exit /b

:missing
echo NetScope requires Python 3 and the packages in requirements.txt.
echo py -3 -m pip install -r "%~dp0requirements.txt"
pause
