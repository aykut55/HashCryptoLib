// Faz 1/4 minimal dogrulama: statik olarak baglanan cekirdek CCryptoApi ile saglayici basina
// ayri ayri bir hash ve bir AEAD round-trip. CLI parser, scripting, Pgp/Ssh kasitli olarak yok --
// bu runner'in tek gorevi "gercek SDK kodu Borland'da derleniyor ve dogru calisiyor" iddiasini
// kanitlamak. Her saglayici icin ayri fonksiyon yazildi (ortak bir yardimci fonksiyona
// birlestirilmedi), bkz. feedback_no_dry_test_methods.
#include <cstdio>
#include <cstring>
#include <exception>

#include "CryptoApi.h"
#include "Pgp/PgpEngine.h"
#include "Certificates/CertificateManager.h"
#include "Ssh/SshManager.h"
#include "Scripts/LuaScript/LuaScriptEngineSol.h"

#if defined(__BORLANDC__) && defined(_WIN64)
#pragma link "LibBuilder.a"
#pragma link "OpenSslBuilder.a"
#pragma link "CryptoPPBuilder.a"
#pragma link "libgcrypt-20-bcc64.a"
#pragma link "Libssh2Builder.a"
#pragma link "Lua547Builder.a"
#pragma link "LuaSolBuilder.a"
#elif defined(__BORLANDC__)
#pragma link "LibBuilder.lib"
#pragma link "OpenSslBuilder.lib"
#pragma link "CryptoPPBuilder.lib"
#pragma link "Libssh2Builder.lib"
#pragma link "Lua547Builder.lib"
#endif

static bool RunHashTestCng(void)
{
    CryptoApiNS::CCryptoApi cryptoApi(CryptoApiNS::PROVIDER_MICROSOFT, CryptoApiNS::HASH_SHA256);

    const char* input = "CryptoAPI C++Builder Faz 1 (CNG)";
    const int inputSize = static_cast<int>(strlen(input));
    unsigned char digest[64];
    int digestSize = 0;

    int result = cryptoApi.ComputeHashString(input, inputSize, sizeof(digest), digest, &digestSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("HASH FAIL (CNG): ComputeHashString error code %d\n", result);
        return false;
    }

    printf("HASH OK (CNG): %d byte SHA-256 digest -> ", digestSize);
    for (int i = 0; i < digestSize; ++i)
    {
        printf("%02x", digest[i]);
    }
    printf("\n");
    return true;
}
// -----------------------------------------------------------------------------

static bool RunAeadTestCng(void)
{
    CryptoApiNS::CCryptoApi cryptoApi(CryptoApiNS::PROVIDER_MICROSOFT, CryptoApiNS::AEAD_AES_256_GCM);

    const char* password = "borland-faz1-cng-password";
    const int passwordSize = static_cast<int>(strlen(password));
    const char* plainText = "Borland tarafinda CNG ile gercek SDK round-trip testi.";
    const int plainTextSize = static_cast<int>(strlen(plainText));

    unsigned char cipherBuffer[512];
    int cipherSize = 0;
    int result = cryptoApi.EncryptString(password, passwordSize, plainText, plainTextSize,
                                          sizeof(cipherBuffer), cipherBuffer, &cipherSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("AEAD FAIL (CNG): EncryptString error code %d\n", result);
        return false;
    }

    char decryptedBuffer[512];
    int decryptedSize = 0;
    result = cryptoApi.DecryptString(password, passwordSize, cipherBuffer, cipherSize,
                                      sizeof(decryptedBuffer), decryptedBuffer, &decryptedSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("AEAD FAIL (CNG): DecryptString error code %d\n", result);
        return false;
    }

    if (decryptedSize != plainTextSize || memcmp(decryptedBuffer, plainText, plainTextSize) != 0)
    {
        printf("AEAD FAIL (CNG): round-trip mismatch\n");
        return false;
    }

    printf("AEAD OK (CNG): %d byte ciphertext, round-trip matches plaintext\n", cipherSize);
    return true;
}
// -----------------------------------------------------------------------------

static bool RunHashTestOpenSsl(void)
{
    CryptoApiNS::CCryptoApi cryptoApi(CryptoApiNS::PROVIDER_OPENSSL, CryptoApiNS::HASH_SHA256);

    const char* input = "CryptoAPI C++Builder Faz 4 (OpenSSL)";
    const int inputSize = static_cast<int>(strlen(input));
    unsigned char digest[64];
    int digestSize = 0;

    int result = cryptoApi.ComputeHashString(input, inputSize, sizeof(digest), digest, &digestSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("HASH FAIL (OpenSSL): ComputeHashString error code %d\n", result);
        return false;
    }

    printf("HASH OK (OpenSSL): %d byte SHA-256 digest -> ", digestSize);
    for (int i = 0; i < digestSize; ++i)
    {
        printf("%02x", digest[i]);
    }
    printf("\n");
    return true;
}
// -----------------------------------------------------------------------------

static bool RunAeadTestOpenSsl(void)
{
    CryptoApiNS::CCryptoApi cryptoApi(CryptoApiNS::PROVIDER_OPENSSL, CryptoApiNS::AEAD_AES_256_GCM);

    const char* password = "borland-faz4-openssl-password";
    const int passwordSize = static_cast<int>(strlen(password));
    const char* plainText = "Borland tarafinda OpenSSL ile gercek SDK round-trip testi.";
    const int plainTextSize = static_cast<int>(strlen(plainText));

    unsigned char cipherBuffer[512];
    int cipherSize = 0;
    int result = cryptoApi.EncryptString(password, passwordSize, plainText, plainTextSize,
                                          sizeof(cipherBuffer), cipherBuffer, &cipherSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("AEAD FAIL (OpenSSL): EncryptString error code %d\n", result);
        return false;
    }

    char decryptedBuffer[512];
    int decryptedSize = 0;
    result = cryptoApi.DecryptString(password, passwordSize, cipherBuffer, cipherSize,
                                      sizeof(decryptedBuffer), decryptedBuffer, &decryptedSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("AEAD FAIL (OpenSSL): DecryptString error code %d\n", result);
        return false;
    }

    if (decryptedSize != plainTextSize || memcmp(decryptedBuffer, plainText, plainTextSize) != 0)
    {
        printf("AEAD FAIL (OpenSSL): round-trip mismatch\n");
        return false;
    }

    printf("AEAD OK (OpenSSL): %d byte ciphertext, round-trip matches plaintext\n", cipherSize);
    return true;
}
// -----------------------------------------------------------------------------

static bool RunHashTestCryptoPP(void)
{
    CryptoApiNS::CCryptoApi cryptoApi(CryptoApiNS::PROVIDER_CRYPTOPP, CryptoApiNS::HASH_SHA256);

    const char* input = "CryptoAPI C++Builder Faz 5 (CryptoPP)";
    const int inputSize = static_cast<int>(strlen(input));
    unsigned char digest[64];
    int digestSize = 0;

    int result = cryptoApi.ComputeHashString(input, inputSize, sizeof(digest), digest, &digestSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("HASH FAIL (CryptoPP): ComputeHashString error code %d\n", result);
        return false;
    }

    printf("HASH OK (CryptoPP): %d byte SHA-256 digest -> ", digestSize);
    for (int i = 0; i < digestSize; ++i)
    {
        printf("%02x", digest[i]);
    }
    printf("\n");
    return true;
}
// -----------------------------------------------------------------------------

static bool RunAeadTestCryptoPP(void)
{
    CryptoApiNS::CCryptoApi cryptoApi(CryptoApiNS::PROVIDER_CRYPTOPP, CryptoApiNS::AEAD_AES_256_GCM);

    const char* password = "borland-faz5-cryptopp-password";
    const int passwordSize = static_cast<int>(strlen(password));
    const char* plainText = "Borland tarafinda CryptoPP ile gercek SDK round-trip testi.";
    const int plainTextSize = static_cast<int>(strlen(plainText));

    unsigned char cipherBuffer[512];
    int cipherSize = 0;
    int result = cryptoApi.EncryptString(password, passwordSize, plainText, plainTextSize,
                                          sizeof(cipherBuffer), cipherBuffer, &cipherSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("AEAD FAIL (CryptoPP): EncryptString error code %d\n", result);
        return false;
    }

    char decryptedBuffer[512];
    int decryptedSize = 0;
    result = cryptoApi.DecryptString(password, passwordSize, cipherBuffer, cipherSize,
                                      sizeof(decryptedBuffer), decryptedBuffer, &decryptedSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("AEAD FAIL (CryptoPP): DecryptString error code %d\n", result);
        return false;
    }

    if (decryptedSize != plainTextSize || memcmp(decryptedBuffer, plainText, plainTextSize) != 0)
    {
        printf("AEAD FAIL (CryptoPP): round-trip mismatch\n");
        return false;
    }

    printf("AEAD OK (CryptoPP): %d byte ciphertext, round-trip matches plaintext\n", cipherSize);
    return true;
}
// -----------------------------------------------------------------------------

static bool RunHashTestLibgcrypt(void)
{
    CryptoApiNS::CCryptoApi cryptoApi(CryptoApiNS::PROVIDER_LIBGCRYPT, CryptoApiNS::HASH_SHA256);

    const char* input = "CryptoAPI C++Builder Faz 6 (libgcrypt)";
    const int inputSize = static_cast<int>(strlen(input));
    unsigned char digest[64];
    int digestSize = 0;

    int result = cryptoApi.ComputeHashString(input, inputSize, sizeof(digest), digest, &digestSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("HASH FAIL (libgcrypt): ComputeHashString error code %d\n", result);
        return false;
    }

    printf("HASH OK (libgcrypt): %d byte SHA-256 digest -> ", digestSize);
    for (int i = 0; i < digestSize; ++i)
    {
        printf("%02x", digest[i]);
    }
    printf("\n");
    return true;
}
// -----------------------------------------------------------------------------

static bool RunAeadTestLibgcrypt(void)
{
    CryptoApiNS::CCryptoApi cryptoApi(CryptoApiNS::PROVIDER_LIBGCRYPT, CryptoApiNS::AEAD_AES_256_GCM);

    const char* password = "borland-faz6-libgcrypt-password";
    const int passwordSize = static_cast<int>(strlen(password));
    const char* plainText = "Borland tarafinda libgcrypt ile gercek SDK round-trip testi.";
    const int plainTextSize = static_cast<int>(strlen(plainText));

    unsigned char cipherBuffer[512];
    int cipherSize = 0;
    int result = cryptoApi.EncryptString(password, passwordSize, plainText, plainTextSize,
                                          sizeof(cipherBuffer), cipherBuffer, &cipherSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("AEAD FAIL (libgcrypt): EncryptString error code %d\n", result);
        return false;
    }

    char decryptedBuffer[512];
    int decryptedSize = 0;
    result = cryptoApi.DecryptString(password, passwordSize, cipherBuffer, cipherSize,
                                      sizeof(decryptedBuffer), decryptedBuffer, &decryptedSize, 0, 0);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("AEAD FAIL (libgcrypt): DecryptString error code %d\n", result);
        return false;
    }

    if (decryptedSize != plainTextSize || memcmp(decryptedBuffer, plainText, plainTextSize) != 0)
    {
        printf("AEAD FAIL (libgcrypt): round-trip mismatch\n");
        return false;
    }

    printf("AEAD OK (libgcrypt): %d byte ciphertext, round-trip matches plaintext\n", cipherSize);
    return true;
}
// -----------------------------------------------------------------------------

static bool RunPgpTest(void)
{
    CryptoApiNS::CPgpEngine pgpEngine;

    const char* userId = "LibRunner Faz 7 (Borland) <libRunner@example.test>";
    const char* password = "borland-faz7-pgp-password";
    int result = pgpEngine.GenerateKeyPair(userId, static_cast<int>(strlen(userId)), password, static_cast<int>(strlen(password)));
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("PGP FAIL: GenerateKeyPair error code %d\n", result);
        return false;
    }

    char pubKeyBuffer[8192];
    int pubKeySize = 0;
    result = pgpEngine.ExportPublicKeyArmored(sizeof(pubKeyBuffer), pubKeyBuffer, &pubKeySize);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("PGP FAIL: ExportPublicKeyArmored error code %d\n", result);
        return false;
    }

    result = pgpEngine.ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(pubKeyBuffer), pubKeySize);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("PGP FAIL: ImportPeerPublicKey (self as peer) error code %d\n", result);
        return false;
    }

    const char* message = "Borland tarafinda native PGP engine (CryptoPP+OpenSSL) ile sign/verify testi.";
    const int messageSize = static_cast<int>(strlen(message));
    unsigned char signatureBuffer[2048];
    int signatureSize = 0;
    result = pgpEngine.SignBuffer(password, static_cast<int>(strlen(password)),
                                  reinterpret_cast<const unsigned char*>(message), messageSize,
                                  sizeof(signatureBuffer), signatureBuffer, &signatureSize);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("PGP FAIL: SignBuffer error code %d\n", result);
        return false;
    }

    bool isValid = false;
    result = pgpEngine.VerifyBuffer(reinterpret_cast<const unsigned char*>(message), messageSize,
                                    signatureBuffer, signatureSize, &isValid);
    if (result != CryptoApiNS::NO_ERROR || !isValid)
    {
        printf("PGP FAIL: VerifyBuffer error code %d, isValid %d\n", result, isValid ? 1 : 0);
        return false;
    }

    printf("PGP OK (native, CryptoPP+OpenSSL): %d byte signature, sign/verify round-trip matches\n", signatureSize);
    return true;
}
// -----------------------------------------------------------------------------

static bool RunCertificateTest(void)
{
    CryptoApiNS::CCertificateManager certManager;

    const char* subjectCommonName = "libRunner.faz7.borland.test";
    unsigned char certBuffer[4096];
    int certSize = 0;
    char keyBuffer[4096];
    int keySize = 0;
    int result = certManager.CreateSelfSignedCertificate(
        subjectCommonName, static_cast<int>(strlen(subjectCommonName)),
        nullptr, 0,
        CryptoApiNS::CERTIFICATE_KEY_RSA_2048, 365,
        0, 0,
        CryptoApiNS::CERTIFICATE_DIGEST_SHA256,
        sizeof(certBuffer), certBuffer, &certSize,
        sizeof(keyBuffer), keyBuffer, &keySize);
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("CERTIFICATE FAIL: CreateSelfSignedCertificate error code %d\n", result);
        return false;
    }

    if (certSize <= 0 || keySize <= 0)
    {
        printf("CERTIFICATE FAIL: empty certificate or key output\n");
        return false;
    }

    printf("CERTIFICATE OK (OpenSSL): %d byte self-signed DER certificate, %d byte PEM key generated\n", certSize, keySize);
    return true;
}
// -----------------------------------------------------------------------------

static bool RunSshTest(void)
{
    // Gercek bir SSH sunucusu bu makinede yok (bkz. project_ssh_csshmanager_v1_done.md -- MSVC
    // tarafinda da ayni nedenle canli-sunucu testi SKIPPED), bu yuzden burada sadece libssh2'nin
    // Borland'a dogru linklendigini ve CSshManager'in insa/yikimin calistigini dogruluyoruz; bir
    // ag round-trip'i degil.
    CryptoApiNS::CSshManager sshManager;
    if (sshManager.IsConnected())
    {
        printf("SSH FAIL: freshly constructed CSshManager reports IsConnected() == true\n");
        return false;
    }

    printf("SSH OK (libssh2, link+construct only, no live server available): IsConnected() correctly false\n");
    return true;
}
// -----------------------------------------------------------------------------

static bool RunLuaSolTest(void)
{
    try
    {
        CryptoApiNS::CLuaScriptEngineSol luaEngine;
        luaEngine.RunString(
            "local api = CryptoApi.new(ProviderKind.PROVIDER_MICROSOFT, HashAlgorithm.HASH_SHA256)\n"
            "local digest = api:ComputeHashString(\"Borland LibRunner Lua/Sol2 test\")\n"
            "ok = (#digest == 32)\n"
        );

        if (!luaEngine.GetGlobalBool("ok"))
        {
            printf("LUA/SOL2 FAIL: script-side 'ok' check failed\n");
            return false;
        }
    }
    catch (const std::exception& ex)
    {
        printf("LUA/SOL2 FAIL: exception: %s\n", ex.what());
        return false;
    }

    printf("LUA/SOL2 OK: CryptoApi usertype constructed and ComputeHashString called from Lua, 32 byte digest\n");
    return true;
}
// -----------------------------------------------------------------------------

int main()
{
    const bool cngHashPassed = RunHashTestCng();
    const bool cngAeadPassed = RunAeadTestCng();
    const bool openSslHashPassed = RunHashTestOpenSsl();
    const bool openSslAeadPassed = RunAeadTestOpenSsl();
    const bool cryptoPPHashPassed = RunHashTestCryptoPP();
    const bool cryptoPPAeadPassed = RunAeadTestCryptoPP();
    const bool libgcryptHashPassed = RunHashTestLibgcrypt();
    const bool libgcryptAeadPassed = RunAeadTestLibgcrypt();
    const bool pgpPassed = RunPgpTest();
    const bool certificatePassed = RunCertificateTest();
    const bool sshPassed = RunSshTest();
    const bool luaSolPassed = RunLuaSolTest();

    if (cngHashPassed && cngAeadPassed && openSslHashPassed && openSslAeadPassed
        && cryptoPPHashPassed && cryptoPPAeadPassed
        && libgcryptHashPassed && libgcryptAeadPassed
        && pgpPassed && certificatePassed && sshPassed
        && luaSolPassed)
    {
        printf("ALL TESTS PASSED\n");
        return 0;
    }

    printf("SOME TESTS FAILED\n");
    return 1;
}
