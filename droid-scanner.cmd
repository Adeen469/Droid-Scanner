@echo off
rem Droid Scanner - Android phone ka read-only scanner (USB ya Wi-Fi)
setlocal
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js nahi mila. https://nodejs.org se LTS install karo, phir dubara chalao.
  pause
  exit /b 1
)
node "%~dp0src\cli.js" %*
endlocal
