@echo off
setlocal EnableExtensions DisableDelayedExpansion

echo.
echo MSVC - All.sln
echo.
echo   0. All.sln - All configurations
echo   1. All.sln - x64 Debug and Release
echo   2. All.sln - x86 Debug and Release
echo   3. All.sln - x64 Debug
echo   4. All.sln - x64 Release
echo   5. All.sln - x86 Debug
echo   6. All.sln - x86 Release
echo   Q. Quit
echo.
choice /c 0123456Q /n /m "Select an option: "
set /a "selection=%errorlevel%-1" >nul
if "%selection%"=="7" exit /b 0
if "%selection%"=="-1" exit /b 1
if "%selection%"=="254" exit /b 1

set "solution=%~dp0..\..\projects\msvc\All\All.sln"
if not exist "%solution%" (
    >&2 echo Could not find All.sln at "%solution%".
    exit /b 1
)

echo.
echo   1. Visual Studio 2022
echo   2. Visual Studio 2026
echo   Q. Quit
choice /c 12Q /n /m "Select Visual Studio: "
set "vsChoice=%errorlevel%"
if "%vsChoice%"=="3" exit /b 0
set "vsYear="
if "%vsChoice%"=="1" set "vsYear=2022"
if "%vsChoice%"=="2" set "vsYear=2026"
if not defined vsYear exit /b 1
call "%~dp0FindVisualStudio.bat" %vsYear%
if errorlevel 1 (
    >&2 echo Visual Studio %vsYear% with MSBuild and MSVC C++ tools was not found.
    pause
    exit /b 1
)
set "msbuild=%HASHCRYPTO_VS_ROOT%\MSBuild\Current\Bin\MSBuild.exe"
if not exist "%msbuild%" (
    >&2 echo MSBuild.exe could not be found at "%msbuild%".
    pause
    exit /b 1
)
echo Using Visual Studio %vsYear% at "%HASHCRYPTO_VS_ROOT%"

powershell.exe -NoLogo -NoProfile -File "%~dp0..\common\StopOrphanedCompilers.ps1"
if errorlevel 1 (
    >&2 echo Could not check or stop orphaned compiler processes.
    pause
    exit /b 1
)

set "buildLog="
for /f %%I in ('powershell.exe -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss-fff"') do set "buildLog=%~dp0BuildAll-%%I.log"
if not defined buildLog (
    >&2 echo Could not create a log filename.
    pause
    exit /b 1
)
>"%buildLog%" echo MSVC - All.sln - %DATE% %TIME% - Visual Studio %vsYear%
if not exist "%buildLog%" (
    >&2 echo Could not write to "%buildLog%".
    pause
    exit /b 1
)

set "buildDashboardState="
for %%I in ("%buildLog%") do set "buildDashboardState=%TEMP%\%%~nI-status.tmp"
>"%buildDashboardState%" echo START
if exist "%buildDashboardState%" (
    start "MSVC - Derleme Durumu" powershell.exe -NoLogo -NoProfile -File "%~dp0..\common\BuildStatus.ps1"
) else (
    set "buildDashboardState="
)

set "buildFailed=0"
if "%selection%"=="0" (
    for %%P in (x64 x86) do (
        for %%C in (Debug Release) do call :build %%C %%P
    )
)
if "%selection%"=="1" for %%C in (Debug Release) do call :build %%C x64
if "%selection%"=="2" for %%C in (Debug Release) do call :build %%C x86
if "%selection%"=="3" call :build Debug x64
if "%selection%"=="4" call :build Release x64
if "%selection%"=="5" call :build Debug x86
if "%selection%"=="6" call :build Release x86
echo.
echo Build summary
>>"%buildLog%" echo.
>>"%buildLog%" echo Build summary
for %%P in (x64 x86) do (
    for %%C in (Debug Release) do call :report %%C %%P
)
echo.
echo Log: "%buildLog%"
if defined buildDashboardState >>"%buildDashboardState%" echo DONE
pause
exit /b %buildFailed%

:build
echo.
echo Building All.sln [%~2 %~1]
if defined buildDashboardState >>"%buildDashboardState%" echo %~2 %~1 RUNNING %TIME%
>>"%buildLog%" echo.
>>"%buildLog%" echo === All.sln [%~2 %~1] ===
"%msbuild%" "%solution%" /m:1 /nr:false /t:Build "/p:Configuration=%~1" "/p:Platform=%~2" /nologo /v:minimal /clp:ForceConsoleColor /fl "/flp:LogFile=%buildLog%;Append;Verbosity=normal;Encoding=UTF-8"
set "buildExit=%errorlevel%"
if "%buildExit%"=="0" (
    set "result_%~2_%~1=PASS"
    if defined buildDashboardState >>"%buildDashboardState%" echo %~2 %~1 PASS %TIME%
) else (
    set "result_%~2_%~1=FAIL (MSBuild exit code %buildExit%)"
    set "buildFailed=1"
    if defined buildDashboardState >>"%buildDashboardState%" echo %~2 %~1 FAIL %TIME%
)
exit /b

:report
if not defined result_%~2_%~1 exit /b
setlocal EnableDelayedExpansion
set "reportResult=!result_%~2_%~1!"
set "reportColor=Red"
if "!reportResult!"=="PASS" set "reportColor=Green"
set "reportLine=%~2 %~1 - !reportResult!"
>>"!buildLog!" echo(!reportLine!
powershell.exe -NoProfile -Command "Write-Host $env:reportLine -ForegroundColor $env:reportColor"
endlocal
exit /b
