@echo off
setlocal EnableExtensions DisableDelayedExpansion

echo.
echo C++Builder - All.groupproj
echo.
echo   0. All.groupproj - Win64 Debug and Release
echo   1. All.groupproj - Win64 Debug
echo   2. All.groupproj - Win64 Release
echo   3. Dependencies only (OpenSslBuilder, CryptoPPBuilder, Libssh2Builder, Lua547Builder, LuaSolBuilder) - Win64 Debug and Release
echo   4. Dependencies only - Win64 Debug
echo   5. Dependencies only - Win64 Release
echo   Q. Quit
echo.
choice /c 012345Q /n /m "Select an option: "
set /a "selection=%errorlevel%-1" >nul
if "%selection%"=="6" exit /b 0
if "%selection%"=="-1" exit /b 1
if "%selection%"=="254" exit /b 1

set "solution=%~dp0..\..\projects\cppbuilder\All\All.groupproj"
if not exist "%solution%" (
    >&2 echo Could not find All.groupproj at "%solution%".
    pause
    exit /b 1
)

set "radVars="
if defined BDS if exist "%BDS%\bin\rsvars.bat" set "radVars=%BDS%\bin\rsvars.bat"
if not defined radVars (
    for /f "usebackq delims=" %%I in (`powershell.exe -NoProfile -Command "$studio = Join-Path ${env:ProgramFiles(x86)} 'Embarcadero\Studio'; Get-ChildItem -LiteralPath $studio -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d+(\.\d+)+$' -and (Test-Path -LiteralPath (Join-Path $_.FullName 'bin\rsvars.bat') -PathType Leaf) } | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1 | ForEach-Object { Join-Path $_.FullName 'bin\rsvars.bat' }"`) do set "radVars=%%I"
)
if not exist "%radVars%" (
    >&2 echo RAD Studio rsvars.bat was not found.
    pause
    exit /b 1
)
rem rsvars.bat can leave the previous CHOICE exit code in ERRORLEVEL.
set "BDS="
call "%radVars%"
if not defined BDS (
    >&2 echo rsvars.bat did not initialize the RAD Studio environment.
    pause
    exit /b 1
)
if not exist "%BDS%\bin\CodeGear.Cpp.Targets" (
    >&2 echo C++Builder build targets could not be found at "%BDS%".
    pause
    exit /b 1
)

echo Using RAD Studio at "%BDS%"
set "msbuild="
for %%I in (MSBuild.exe) do set "msbuild=%%~$PATH:I"
if not defined msbuild (
    >&2 echo MSBuild.exe was not found in the RAD Studio environment.
    pause
    exit /b 1
)

set "buildLog="
for /f %%I in ('powershell.exe -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss-fff"') do set "buildLog=%~dp0BuildAll-CppBuilder-%%I.log"
if not defined buildLog (
    >&2 echo Could not create a log filename.
    pause
    exit /b 1
)
>"%buildLog%" echo C++Builder - All.groupproj - %DATE% %TIME% - RAD Studio "%BDS%"
if not exist "%buildLog%" (
    >&2 echo Could not write to "%buildLog%".
    pause
    exit /b 1
)

set "buildDashboardState="
for %%I in ("%buildLog%") do set "buildDashboardState=%TEMP%\%%~nI-status.tmp"
>"%buildDashboardState%" echo START
if exist "%buildDashboardState%" (
    start "C++Builder - Derleme Durumu" powershell.exe -NoLogo -NoProfile -File "%~dp0..\common\BuildStatus.ps1" -CppBuilder
) else (
    set "buildDashboardState="
)

set "buildFailed=0"
if "%selection%"=="0" for %%C in (Debug Release) do call :build %%C Win64 Make
if "%selection%"=="1" call :build Debug Win64 Make
if "%selection%"=="2" call :build Release Win64 Make
if "%selection%"=="3" for %%C in (Debug Release) do call :build %%C Win64 Dependencies
if "%selection%"=="4" call :build Debug Win64 Dependencies
if "%selection%"=="5" call :build Release Win64 Dependencies
echo.
echo Build summary
>>"%buildLog%" echo.
>>"%buildLog%" echo Build summary
for %%C in (Debug Release) do call :report %%C Win64
echo.
echo Log: "%buildLog%"
if defined buildDashboardState >>"%buildDashboardState%" echo DONE
pause
exit /b %buildFailed%

:build
echo.
echo Building All.groupproj [%~2 %~1] (%~3)
if defined buildDashboardState >>"%buildDashboardState%" echo %~2 %~1 RUNNING %TIME%
>>"%buildLog%" echo.
>>"%buildLog%" echo === All.groupproj [%~2 %~1] (%~3) ===
"%msbuild%" "%solution%" /m:1 /nr:false /t:%~3 "/p:Config=%~1" "/p:Platform=%~2" /nologo /v:minimal /fl "/flp:LogFile=%buildLog%;Append;Verbosity=normal;Encoding=UTF-8"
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
