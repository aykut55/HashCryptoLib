@echo off
setlocal
rem Gunluk temizlik proje ciktilarini siler ve ucuncu taraf build ciktilarini saklar.
rem -IncludeOpenSsl     OpenSSL ciktilarini da temizler.
rem -IncludeDependencies tum ucuncu taraf build ciktilarini temizlige dahil eder.
rem -WhatIf             Silmeden hedefleri listeler.
rem Kararin gerekcesi ClearBuildDirectories.ps1 dosyasinda aciklanir.
powershell.exe -NoLogo -NoProfile -File "%~dp0..\common\ClearBuildDirectories.ps1" -CppBuilder %*
set "clearExit=%errorlevel%"
pause
exit /b %clearExit%
