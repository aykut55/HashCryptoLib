// Faz 3: AppBuilder.exe'yi ayri bir surecte calistirip exit code'unu kontrol eden minimal harness.
// MSVC'deki AppRunner'in "CLI'i ayri surecte calistiran test/ornek host" rolune denk; AppBuilder'in
// kendisi henuz bir CLI action parser icermiyor (sadece sabit hash+AEAD testini calistirip cikiyor),
// bu yuzden burada da sabit tek-adim bir cagri var.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdio>
#include <cstring>

int main()
{
    char commandLine[] = "AppBuilder.exe";

    STARTUPINFOA startupInfo;
    PROCESS_INFORMATION processInfo;
    memset(&startupInfo, 0, sizeof(startupInfo));
    memset(&processInfo, 0, sizeof(processInfo));
    startupInfo.cb = sizeof(startupInfo);

    if (!CreateProcessA(0, commandLine, 0, 0, FALSE, 0, 0, 0, &startupInfo, &processInfo))
    {
        printf("APPRUNNER FAIL: AppBuilder.exe baslatilamadi, hata kodu %lu\n", GetLastError());
        return 1;
    }

    WaitForSingleObject(processInfo.hProcess, INFINITE);

    DWORD exitCode = 1;
    GetExitCodeProcess(processInfo.hProcess, &exitCode);

    CloseHandle(processInfo.hProcess);
    CloseHandle(processInfo.hThread);

    if (exitCode == 0)
    {
        printf("APPRUNNER OK: AppBuilder.exe exit code 0 ile bitti\n");
        return 0;
    }

    printf("APPRUNNER FAIL: AppBuilder.exe exit code %lu ile bitti\n", exitCode);
    return 1;
}
