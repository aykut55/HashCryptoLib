@echo off
powershell.exe -NoLogo -NoProfile -File "%~dp0..\common\ClearAllBuildJunk.ps1" -CppBuilder %*
set "clearExit=%errorlevel%"
pause
exit /b %clearExit%
