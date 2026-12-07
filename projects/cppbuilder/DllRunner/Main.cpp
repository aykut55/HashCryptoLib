// Faz 2 minimal dogrulama: DllBuilder.dll'i LoadLibraryA/GetProcAddress ile dinamik yukleyip
// CreateCryptoApi/DestroyCryptoApi uzerinden bir hash ve bir AEAD round-trip. src/DllLoader'daki
// CCryptoApiDllLoader kasitli olarak kullanilmiyor -- o sinif MSVC'nin tum 16 export'unu (Pgp/Ssh/
// Certificates/Tester dahil) zorunlu sayiyor ve herhangi biri eksikse LoadLibrary() basarisiz
// oluyor; bu DLL ise Faz 2 kapsaminda sadece CreateCryptoApi/DestroyCryptoApi disa aciyor.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#ifdef NO_ERROR
#undef NO_ERROR
#endif

#include <cstdio>
#include <cstring>

#include "Interfaces/ICryptoApi.h"

typedef CryptoApiNS::ICryptoApi* (*CreateCryptoApiFunc)(void);
typedef void (*DestroyCryptoApiFunc)(CryptoApiNS::ICryptoApi*);

static bool RunHashTest(CryptoApiNS::ICryptoApi* cryptoApi)
{
    const char* input = "CryptoAPI C++Builder Faz 2 (DLL)";
    const int inputSize = static_cast<int>(strlen(input));
    unsigned char digest[64];
    int digestSize = 0;

    int result = cryptoApi->ComputeHashString(input, inputSize, sizeof(digest), digest, &digestSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("HASH FAIL: ComputeHashString error code %d\n", result);
        return false;
    }

    printf("HASH OK: %d byte SHA-256 digest -> ", digestSize);
    for (int i = 0; i < digestSize; ++i)
    {
        printf("%02x", digest[i]);
    }
    printf("\n");
    return true;
}
// -----------------------------------------------------------------------------

static bool RunAeadTest(CryptoApiNS::ICryptoApi* cryptoApi)
{
    const char* password = "borland-faz2-dll-password";
    const int passwordSize = static_cast<int>(strlen(password));
    const char* plainText = "DLL sinirindan gercek SDK round-trip testi.";
    const int plainTextSize = static_cast<int>(strlen(plainText));

    unsigned char cipherBuffer[512];
    int cipherSize = 0;
    int result = cryptoApi->EncryptString(password, passwordSize, plainText, plainTextSize,
                                           sizeof(cipherBuffer), cipherBuffer, &cipherSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("AEAD FAIL: EncryptString error code %d\n", result);
        return false;
    }

    char decryptedBuffer[512];
    int decryptedSize = 0;
    result = cryptoApi->DecryptString(password, passwordSize, cipherBuffer, cipherSize,
                                       sizeof(decryptedBuffer), decryptedBuffer, &decryptedSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("AEAD FAIL: DecryptString error code %d\n", result);
        return false;
    }

    if (decryptedSize != plainTextSize || memcmp(decryptedBuffer, plainText, plainTextSize) != 0)
    {
        printf("AEAD FAIL: round-trip mismatch\n");
        return false;
    }

    printf("AEAD OK: %d byte ciphertext, round-trip matches plaintext\n", cipherSize);
    return true;
}
// -----------------------------------------------------------------------------

int main()
{
    HMODULE hDll = LoadLibraryA("DllBuilder.dll");
    if (!hDll)
    {
        printf("DLL FAIL: DllBuilder.dll yuklenemedi, hata kodu %lu\n", GetLastError());
        return 1;
    }

    CreateCryptoApiFunc CreateCryptoApi = reinterpret_cast<CreateCryptoApiFunc>(GetProcAddress(hDll, "CreateCryptoApi"));
    DestroyCryptoApiFunc DestroyCryptoApi = reinterpret_cast<DestroyCryptoApiFunc>(GetProcAddress(hDll, "DestroyCryptoApi"));
    if (!CreateCryptoApi || !DestroyCryptoApi)
    {
        printf("DLL FAIL: CreateCryptoApi/DestroyCryptoApi export'lari bulunamadi\n");
        FreeLibrary(hDll);
        return 1;
    }

    CryptoApiNS::ICryptoApi* cryptoApi = CreateCryptoApi();
    if (!cryptoApi)
    {
        printf("DLL FAIL: CreateCryptoApi() nullptr dondurdu\n");
        FreeLibrary(hDll);
        return 1;
    }

    const bool hashPassed = RunHashTest(cryptoApi);
    const bool aeadPassed = RunAeadTest(cryptoApi);

    DestroyCryptoApi(cryptoApi);
    FreeLibrary(hDll);

    if (hashPassed && aeadPassed)
    {
        printf("ALL TESTS PASSED\n");
        return 0;
    }

    printf("SOME TESTS FAILED\n");
    return 1;
}
