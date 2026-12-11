@echo off
rem hfids - double-click to start. Opens the dashboard in the browser.
rem Asks once for administrator rights (needed to capture live network traffic).
rem Say "No" and it still runs, with recordings only.
cd /d "%~dp0"
title hfids

net session >nul 2>&1
if errorlevel 1 if not "%~1"=="noadmin" (
  powershell -NoProfile -Command "try { Start-Process -FilePath '%~f0' -Verb RunAs -ErrorAction Stop; exit 0 } catch { exit 1 }"
  if not errorlevel 1 exit /b
  echo No administrator rights: recordings work, live capture does not.
)

set "NODE=node"
if exist "%~dp0node\node.exe" (
  set "NODE=%~dp0node\node.exe"
) else (
  where node >nul 2>nul || for /d %%D in ("C:\tools\node-*") do set "NODE=%%D\node.exe"
)

rem After a git clone the big recordings are compressed; unpack them once.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0bin\unpack-recordings.ps1"

echo Starting hfids. The browser opens by itself; loading the rules takes about a minute.
echo Keep this window open. Close it to stop hfids.
echo.
"%NODE%" bin\hfids-ui.js --open
if errorlevel 1 pause
