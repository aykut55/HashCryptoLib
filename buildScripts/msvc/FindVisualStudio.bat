@echo off
set "HASHCRYPTO_VS_ROOT="
set "hashCryptoVsRange="
if "%~1"=="2022" set "hashCryptoVsRange=[17.0,18.0)"
if "%~1"=="2026" set "hashCryptoVsRange=[18.0,19.0)"
if not defined hashCryptoVsRange exit /b 1
set "hashCryptoVsInstaller=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer"
if not exist "%hashCryptoVsInstaller%\vswhere.exe" exit /b 1
pushd "%hashCryptoVsInstaller%" || exit /b 1
for /f "usebackq delims=" %%I in (`vswhere.exe -latest -products * -version "%hashCryptoVsRange%" -requires Microsoft.Component.MSBuild Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "HASHCRYPTO_VS_ROOT=%%I"
popd
if not defined HASHCRYPTO_VS_ROOT exit /b 1
exit /b 0
