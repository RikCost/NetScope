@echo off
rem Builds dist\NetScope.exe - a single file that runs without Python installed.
rem Needs Python 3.10+ with the packages from requirements.txt and PyInstaller:
rem   py -3 -m pip install -r requirements.txt pyinstaller
setlocal
cd /d "%~dp0"

set "PY=python.exe"
%PY% -c "import sys; assert sys.version_info >= (3,10)" >nul 2>nul
if errorlevel 1 set "PY=py -3"

%PY% -c "import PyInstaller, psutil, websocket, tkinter" >nul 2>nul
if errorlevel 1 (
  echo PyInstaller or a NetScope dependency is missing. Install them with:
  echo   py -3 -m pip install -r requirements.txt pyinstaller
  exit /b 1
)

echo Running tests...
%PY% -B -m unittest discover -s tests -t . -q
if errorlevel 1 (
  echo Tests failed - the build was stopped.
  exit /b 1
)

echo Building dist\NetScope.exe...
%PY% -m PyInstaller --noconfirm --clean --log-level WARN ^
  --onefile --windowed --name NetScope ^
  --icon "%~dp0netscope.ico" --add-data "%~dp0netscope.ico;." ^
  --workpath build --distpath dist --specpath build ^
  NetScope.pyw
if errorlevel 1 (
  echo PyInstaller failed.
  exit /b 1
)

start "" /wait dist\NetScope.exe --smoke-test
if errorlevel 1 (
  echo The built program did not start.
  exit /b 1
)
echo Done: %~dp0dist\NetScope.exe
