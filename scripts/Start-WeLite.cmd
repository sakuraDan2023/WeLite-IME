@echo off
setlocal
set "PYTHONPATH=%~dp0..\dist\audit-tools"
set "PYTHONUTF8=1"
set "PYTHONHOME="
set "PYTHONNOUSERSITE=1"
set "runner="
if defined VIRTUAL_ENV if exist "%VIRTUAL_ENV%\Scripts\python.exe" set "runner=%VIRTUAL_ENV%\Scripts\python.exe"
for /f "delims=" %%P in ('where.exe "$PATH:python.exe" 2^>nul ^| findstr.exe /I /V /L /C:"\Microsoft\WindowsApps\python.exe"') do if not defined runner set "runner=%%P"
if not defined runner (
    echo Python was not found on PATH. Activate your Python environment first.
    exit /b 2
)
if /I "%~1"=="--tsf" goto tsf
if /I "%~1"=="--tsf-test" goto tsf
if /I "%~1"=="--tsf-check" goto tsf
set "mode=--editor"
if /I "%~1"=="--native" set "mode=--native"
if /I "%~1"=="--native-test" set "mode=--native-test"
if /I "%~1"=="--check-only" set "mode=--check-only"
if /I "%~1"=="--test" set "mode="
echo Verifying the WeLite offline trial...
"%runner%" -B "%~dp0..\tools\verify_typing.py" %mode%
exit /b %errorlevel%
:tsf
set "mode="
if /I "%~1"=="--tsf" set "mode=--focus"
if /I "%~1"=="--tsf-check" set "mode=--check-only"
"%runner%" -B "%~dp0..\tools\verify_pad.py" %mode%
exit /b %errorlevel%
