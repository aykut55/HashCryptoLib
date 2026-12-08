@echo off
rem Rebuilds libcrypto.lib/libssl.lib for x64 Release and archives them under _libs\x64\Release.
rem OpenSSL's Configure+nmake build system only supports one configured target per in-tree
rem checkout at a time (out-of-tree builds fail under this environment's Perl), so a real rebuild
rem does a full distclean + reconfigure + rebuild rather than an incremental build; skip entirely
rem if the archived output already exists so VS does not redo this on every solution build.
setlocal
set ROOT=%~dp0..
if exist "%ROOT%\_libs\x64\Release\libcrypto.lib" (
  echo openssl x64 Release already built, skipping.
  exit /b 0
)
call "%~dp0SetupBuildEnvironment.bat" x64
if errorlevel 1 exit /b 1
cd /d "%ROOT%" || exit /b 1
if exist makefile (
  nmake "PERL=%OPENSSL_PERL%" distclean
  if errorlevel 1 exit /b 1
)
"%OPENSSL_PERL%" Configure VC-WIN64A no-asm no-shared enable-static-vcruntime no-makedepend --prefix=%ROOT%\_install\x64 --openssldir=%ROOT%\_install\x64\ssl
if errorlevel 1 exit /b 1
nmake build_libs
if errorlevel 1 exit /b 1
if not exist "%ROOT%\_libs\x64\Release" mkdir "%ROOT%\_libs\x64\Release"
copy /Y "%ROOT%\libcrypto.lib" "%ROOT%\_libs\x64\Release\libcrypto.lib" >nul || exit /b 1
copy /Y "%ROOT%\libssl.lib" "%ROOT%\_libs\x64\Release\libssl.lib" >nul || exit /b 1
