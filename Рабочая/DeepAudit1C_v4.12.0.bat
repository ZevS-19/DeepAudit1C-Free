@echo off
setlocal
rem Windows PowerShell modules only; avoid inheriting incompatible PowerShell 7 modules.
set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules;%ProgramFiles%\WindowsPowerShell\Modules;%USERPROFILE%\Documents\WindowsPowerShell\Modules"
set "ps51=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "ps51=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
if not "%~1"=="" goto cli
"%ps51%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0DeepAudit1C_v4.12.0.ps1" -Mode Quick -Anonymize -AuditMenu
set "rc=%errorlevel%"
echo.
echo Exit code: %rc%
if "%rc%"=="0" (echo Audit completed or operator exited.) else if "%rc%"=="1" (echo Critical findings or PowerShell failure - review output above.) else (echo Audit failed - review output above.)
pause
exit /b %rc%

:cli
"%ps51%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0DeepAudit1C_v4.12.0.ps1" -Mode Quick -LauncherDefaultQuick -Anonymize %*
exit /b %errorlevel%
