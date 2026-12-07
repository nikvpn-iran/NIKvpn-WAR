@echo off
setlocal
cd /d "%~dp0"
if exist "dist\nikvpn-war-windows-amd64.exe" (
  "dist\nikvpn-war-windows-amd64.exe" serve --open --data "%~dp0data"
) else if exist "nikvpn-war-windows-amd64.exe" (
  "nikvpn-war-windows-amd64.exe" serve --open --data "%~dp0data"
) else (
  echo Build first: npm run build
  pause
  exit /b 1
)
