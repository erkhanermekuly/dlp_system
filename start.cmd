@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" %*
rem Keep the window open when the start failed, so the reason can be read.
if errorlevel 1 pause
