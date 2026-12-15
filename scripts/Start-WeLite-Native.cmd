@echo off
setlocal
call "%~dp0Start-WeLite.cmd" --native
if errorlevel 1 (
    echo The native typing window did not finish normally.
    pause
    exit /b 1
)
exit /b 0
