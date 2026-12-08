@echo off
rem See build_x64_release.bat for why this always does a full distclean + reconfigure + rebuild,
rem and why it skips entirely once the archived output already exists.
setlocal
set ROOT=%~dp0..
if exist "%ROOT%\_libs\Win32\Release\libcrypto.lib" (
  echo openssl Win32 Release already built, skipping.
  exit /b 0
)
call "%~dp0SetupBuildEnvironment.bat" x86
if errorlevel 1 exit /b 1
cd /d "%ROOT%" || exit /b 1
if exist makefile (
  nmake "PERL=%OPENSSL_PERL%" distclean
  if errorlevel 1 exit /b 1
)
"%OPENSSL_PERL%" Configure VC-WIN32 no-asm no-shared enable-static-vcruntime no-makedepend --prefix=%ROOT%\_install\win32 --openssldir=%ROOT%\_install\win32\ssl
if errorlevel 1 exit /b 1
nmake build_libs
if errorlevel 1 exit /b 1
if not exist "%ROOT%\_libs\Win32\Release" mkdir "%ROOT%\_libs\Win32\Release"
copy /Y "%ROOT%\libcrypto.lib" "%ROOT%\_libs\Win32\Release\libcrypto.lib" >nul || exit /b 1
copy /Y "%ROOT%\libssl.lib" "%ROOT%\_libs\Win32\Release\libssl.lib" >nul || exit /b 1
