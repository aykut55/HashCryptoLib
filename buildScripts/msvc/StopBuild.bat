@echo off
setlocal
powershell.exe -NoLogo -NoProfile -File "%~dp0..\common\StopOrphanedCompilers.ps1" %*
set "stopExit=%errorlevel%"
pause
exit /b %stopExit%
