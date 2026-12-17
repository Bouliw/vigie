@echo off
rem Double-click to install Vigie for this Windows user.
rem It runs installer\install.ps1, allowing that script for this run only.
rem PowerShell is named by its full path: cmd.exe would run a powershell.exe or
rem powershell.cmd found in the current folder (a download folder) first.
rem The window stays open at the end, even when Windows refuses to run the script.
setlocal
set "VIGIE_INSTALL_NO_PAUSE=1"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer\install.ps1"
if errorlevel 1 (
  echo.
  echo   If no message above says what went wrong, this computer may block
  echo   PowerShell scripts. The details, if any, are in this file:
  echo   %LOCALAPPDATA%\Vigie\install.log
)
echo.
pause
