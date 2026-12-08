@echo off
rem See build_x64_release.bat for why this always does a full distclean + reconfigure + rebuild,
rem and why it skips entirely once the archived output already exists.
setlocal
set ROOT=%~dp0..
if exist "%ROOT%\_libs\x64\Debug\libcrypto.lib" (
  echo openssl x64 Debug already built, skipping.
  exit /b 0
)
call "%~dp0SetupBuildEnvironment.bat" x64
if errorlevel 1 exit /b 1
cd /d "%ROOT%" || exit /b 1
if exist makefile (
  nmake "PERL=%OPENSSL_PERL%" distclean
  if errorlevel 1 exit /b 1
)
"%OPENSSL_PERL%" Configure VC-WIN64A no-asm no-shared enable-static-vcruntime no-makedepend --debug --prefix=%ROOT%\_install\x64d --openssldir=%ROOT%\_install\x64d\ssl
if errorlevel 1 exit /b 1
nmake build_libs
if errorlevel 1 exit /b 1
if not exist "%ROOT%\_libs\x64\Debug" mkdir "%ROOT%\_libs\x64\Debug"
copy /Y "%ROOT%\libcrypto.lib" "%ROOT%\_libs\x64\Debug\libcrypto.lib" >nul || exit /b 1
copy /Y "%ROOT%\libssl.lib" "%ROOT%\_libs\x64\Debug\libssl.lib" >nul || exit /b 1
