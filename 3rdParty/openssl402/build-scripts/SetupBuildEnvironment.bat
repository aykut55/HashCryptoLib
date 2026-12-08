@echo off
rem Called inside the configuration wrapper's setlocal.
if not defined HASHCRYPTO_VS_ROOT if defined VSINSTALLDIR set "HASHCRYPTO_VS_ROOT=%VSINSTALLDIR%"
if not defined HASHCRYPTO_VS_ROOT call "%~dp0..\..\..\buildScripts\msvc\FindVisualStudio.bat" 2022
if not defined HASHCRYPTO_VS_ROOT (
    >&2 echo Visual Studio 2022 with MSVC C++ tools was not found.
    exit /b 1
)
call "%HASHCRYPTO_VS_ROOT%\VC\Auxiliary\Build\vcvarsall.bat" %~1
if errorlevel 1 exit /b 1

if defined OPENSSL_PERL goto :checkPerl
if exist "C:\Strawberry\perl\bin\perl.exe" set "OPENSSL_PERL=C:\Strawberry\perl\bin\perl.exe"
if not defined OPENSSL_PERL for /f "delims=" %%I in ('where.exe perl.exe 2^>nul') do if not defined OPENSSL_PERL set "OPENSSL_PERL=%%I"

:checkPerl
if defined OPENSSL_PERL if exist "%OPENSSL_PERL%" (
    "%OPENSSL_PERL%" -e "exit($^O eq 'MSWin32' ? 0 : 1)" >nul 2>&1
    if not errorlevel 1 exit /b 0
)
>&2 echo OpenSSL needs native Windows Perl. Install Strawberry Perl, add it to PATH, or set OPENSSL_PERL to the full path of perl.exe.
exit /b 1
