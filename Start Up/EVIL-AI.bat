@echo off
setlocal
cd /d "%~dp0" || exit /b 1
title EVIL AI - Offline Cybersecurity Assistant
curl.exe --noproxy "*" --fail --silent --max-time 2 http://127.0.0.1:11434/api/tags >nul 2>&1
if errorlevel 1 (
    where ollama.exe >nul 2>&1
    if not errorlevel 1 start "" /min ollama.exe serve
)
python main.py
set "assistant_exit=%errorlevel%"
if not "%assistant_exit%"=="0" pause
exit /b %assistant_exit%
