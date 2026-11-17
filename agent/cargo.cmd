@echo off
rem cargo with the Rust toolchain of the project; see cargo.ps1. Usage: agent\cargo.cmd test -p dlp-core
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0cargo.ps1" %*
exit /b %ERRORLEVEL%
