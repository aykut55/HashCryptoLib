// Faz 3 minimal dogrulama: dogrudan derleme (DLL/LIB siniri yok), cekirdek CCryptoApi + Windows
// CNG ile bir hash ve bir AEAD round-trip. LibRunner/DllRunner ile ayni kalip.
#include <cstdio>
#include <cstring>

#include "CryptoApi.h"

static bool RunHashTest(void)
{
    CryptoApiNS::CCryptoApi cryptoApi(CryptoApiNS::PROVIDER_MICROSOFT, CryptoApiNS::HASH_SHA256);

    const char* input = "CryptoAPI C++Builder Faz 3 (AppBuilder)";
    const int inputSize = static_cast<int>(strlen(input));
    unsigned char digest[64];
    int digestSize = 0;

    int result = cryptoApi.ComputeHashString(input, inputSize, sizeof(digest), digest, &digestSize, 0, 0);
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

static bool RunAeadTest(void)
{
    CryptoApiNS::CCryptoApi cryptoApi(CryptoApiNS::PROVIDER_MICROSOFT, CryptoApiNS::AEAD_AES_256_GCM);

    const char* password = "borland-faz3-appbuilder-password";
    const int passwordSize = static_cast<int>(strlen(password));
    const char* plainText = "AppBuilder dogrudan derleme round-trip testi.";
    const int plainTextSize = static_cast<int>(strlen(plainText));

    unsigned char cipherBuffer[512];
    int cipherSize = 0;
    int result = cryptoApi.EncryptString(password, passwordSize, plainText, plainTextSize,
                                          sizeof(cipherBuffer), cipherBuffer, &cipherSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("AEAD FAIL: EncryptString error code %d\n", result);
        return false;
    }

    char decryptedBuffer[512];
    int decryptedSize = 0;
    result = cryptoApi.DecryptString(password, passwordSize, cipherBuffer, cipherSize,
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
    const bool hashPassed = RunHashTest();
    const bool aeadPassed = RunAeadTest();

    if (hashPassed && aeadPassed)
    {
        printf("ALL TESTS PASSED\n");
        return 0;
    }

    printf("SOME TESTS FAILED\n");
    return 1;
}
