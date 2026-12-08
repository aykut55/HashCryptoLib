// Faz 1/4 minimal dogrulama: statik olarak baglanan cekirdek CCryptoApi ile saglayici basina
// ayri ayri bir hash ve bir AEAD round-trip. CLI parser, scripting, Pgp/Ssh kasitli olarak yok --
// bu runner'in tek gorevi "gercek SDK kodu Borland'da derleniyor ve dogru calisiyor" iddiasini
// kanitlamak. Her saglayici icin ayri fonksiyon yazildi (ortak bir yardimci fonksiyona
// birlestirilmedi), bkz. feedback_no_dry_test_methods.
// Faz 8 ek (DLL-hosted scripting testi): <windows.h> burada, NOMINMAX ile, bu TU'nun windows.h'a
// ilk dokunusu olarak -- chaiscript.hpp'nin kendi transitive windows.h'i ve asagidaki
// LoadLibraryA/GetProcAddress ihtiyaci AYNI kokten (bkz. Ssh/SshManager.cpp'nin ayni deseni).
// WinError.h'nin "#define NO_ERROR 0L"i burada tek seferde undef edilince, windows.h'in kendi
// include guard'i sayesinde chaiscript.hpp'nin transitive include'u bunu BIR DAHA tanimlamiyor --
// bu yuzden asagida ChaiScriptEngine.h'tan sonra ayrica bir undef gerekmiyor.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#ifdef NO_ERROR
#undef NO_ERROR
#endif

#include <cstdio>
#include <cstring>
#include <exception>

#include "CryptoApi.h"
#include "CryptoApiTester.h"
#include "Pgp/PgpEngine.h"
#include "Certificates/CertificateManager.h"
#include "Ssh/SshManager.h"
#include "Scripts/LuaScript/LuaScriptEngineSol.h"
#include "Scripts/LuaScript/LuaScriptEngineLuaBridge.h"
#include "Scripts/LuaScript/LuaScriptEngineLuaBridgeLegacy.h"
#include "Scripts/ChaiScript/ChaiScriptEngine.h"
#include "Scripts/PythonScript/PythonScriptEngine.h"
#include "Scripts/ScriptCryptoApiDll.h"

// DllBuilder.dll'in CreateCryptoApi/DestroyCryptoApi export'lari -- DllRunner/Main.cpp'deki AYNI
// typedef+LoadLibraryA/GetProcAddress deseni (bkz. o dosyanin kendi yorumu: CCryptoApiDllLoader
// kasitli olarak kullanilmiyor, o sinif MSVC'nin tum 16 export'unu zorunlu sayiyor).
typedef CryptoApiNS::ICryptoApi* (*CreateCryptoApiFunc)(void);
typedef void (*DestroyCryptoApiFunc)(CryptoApiNS::ICryptoApi*);

#if defined(__BORLANDC__) && defined(_WIN64)
#pragma link "LibBuilder.a"
#pragma link "OpenSslBuilder.a"
#pragma link "CryptoPPBuilder.a"
#pragma link "libgcrypt-20-bcc64.a"
#pragma link "Libssh2Builder.a"
#pragma link "Lua547Builder.a"
#pragma link "LuaSolBuilder.a"
#pragma link "LuaBridgeLegacyBuilder.a"
#pragma link "ChaiScriptBuilder.a"
#pragma link "PythonScriptBuilder.a"
#pragma link "python312-bcc64.a"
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

static bool RunLuaBridge3Test(void)
{
    try
    {
        CryptoApiNS::CLuaScriptEngineLuaBridge luaEngine;
        luaEngine.RunString(
            "local api = CryptoApi(ProviderKind.PROVIDER_MICROSOFT, HashAlgorithm.HASH_SHA256)\n"
            "local digest = api:ComputeHashString(\"Borland LibRunner LuaBridge3 test\")\n"
            "ok = (#digest == 32)\n"
        );

        if (!luaEngine.GetGlobalBool("ok"))
        {
            printf("LUABRIDGE3 FAIL: script-side 'ok' check failed\n");
            return false;
        }
    }
    catch (const std::exception& ex)
    {
        printf("LUABRIDGE3 FAIL: exception: %s\n", ex.what());
        return false;
    }

    printf("LUABRIDGE3 OK: CryptoApi usertype constructed and ComputeHashString called from Lua, 32 byte digest\n");
    return true;
}
// -----------------------------------------------------------------------------

static bool RunLuaBridgeLegacyTest(void)
{
    try
    {
        CryptoApiNS::CLuaScriptEngineLuaBridgeLegacy luaEngine;
        luaEngine.RunString(
            "local api = CryptoApi()\n"
            "local digest = api:ComputeHashString(\"Borland LibRunner LuaBridge2.10 test\")\n"
            "ok = (#digest == 32)\n"
        );

        if (!luaEngine.GetGlobalBool("ok"))
        {
            printf("LUABRIDGE2.10 FAIL: script-side 'ok' check failed\n");
            return false;
        }
    }
    catch (const std::exception& ex)
    {
        printf("LUABRIDGE2.10 FAIL: exception: %s\n", ex.what());
        return false;
    }

    printf("LUABRIDGE2.10 OK: default-constructed CryptoApi usertype, ComputeHashString called from Lua, 32 byte digest\n");
    return true;
}
// -----------------------------------------------------------------------------

static bool RunChaiScriptTest(void)
{
    try
    {
        CryptoApiNS::CChaiScriptEngine chaiEngine;
        chaiEngine.RunString(
            "var api = CryptoApi(PROVIDER_MICROSOFT, HASH_SHA256);\n"
            "var digest = api.ComputeHashString(\"Borland LibRunner ChaiScript test\");\n"
            "var ok = (digest.size() == 32);\n"
        );

        if (!chaiEngine.GetGlobalBool("ok"))
        {
            printf("CHAISCRIPT FAIL: script-side 'ok' check failed\n");
            return false;
        }
    }
    catch (const std::exception& ex)
    {
        printf("CHAISCRIPT FAIL: exception: %s\n", ex.what());
        return false;
    }

    printf("CHAISCRIPT OK: CryptoApi object constructed and ComputeHashString called from ChaiScript, 32 byte digest\n");
    return true;
}
// -----------------------------------------------------------------------------

static bool RunPythonTest(void)
{
    try
    {
        CryptoApiNS::CPythonScriptEngine pythonEngine;
        pythonEngine.RunString(
            "api = CryptoApi(PROVIDER_MICROSOFT, HASH_SHA256)\n"
            "digest = api.ComputeHashString(\"Borland LibRunner Python test\")\n"
            "ok = (len(digest) == 32)\n"
        );

        if (!pythonEngine.GetGlobalBool("ok"))
        {
            printf("PYTHON FAIL: script-side 'ok' check failed\n");
            return false;
        }
    }
    catch (const std::exception& ex)
    {
        printf("PYTHON FAIL: exception: %s\n", ex.what());
        return false;
    }

    printf("PYTHON OK: CryptoApi object constructed and ComputeHashString called from Python, 32 byte digest\n");
    return true;
}
// -----------------------------------------------------------------------------

static bool RunDllHostedScriptingTest(void)
{
    // Faz 2'nin DllBuilder.dll'ini DllRunner/Main.cpp'deki AYNI LoadLibraryA/GetProcAddress
    // deseniyle yukler, CScriptCryptoApiDll ile sarar ve sol2 motoruna (zaten LibRunner'a statik
    // baglandigi icin yeni bir build bagimliligi gerektirmiyor) global "cryptoApi" olarak enjekte
    // eder -- sol2'nin kendi ".new()" constructor sozdizimi degil, SetDllCryptoApi'nin dokumante
    // ettigi onceden-var-olan global uzerinden cagri (bkz. LuaScriptEngineSol.h'nin SetDllCryptoApi
    // yorumu). LibRunner.cbproj'un CopyDllBuilderDll hedefi DllBuilder.dll'i build\bin'e kopyaliyor.
    HMODULE hDll = LoadLibraryA("DllBuilder.dll");
    if (!hDll)
    {
        printf("DLL-HOSTED SCRIPTING FAIL: DllBuilder.dll yuklenemedi, hata kodu %lu\n", GetLastError());
        return false;
    }

    CreateCryptoApiFunc CreateCryptoApi = reinterpret_cast<CreateCryptoApiFunc>(GetProcAddress(hDll, "CreateCryptoApi"));
    DestroyCryptoApiFunc DestroyCryptoApi = reinterpret_cast<DestroyCryptoApiFunc>(GetProcAddress(hDll, "DestroyCryptoApi"));
    if (!CreateCryptoApi || !DestroyCryptoApi)
    {
        printf("DLL-HOSTED SCRIPTING FAIL: CreateCryptoApi/DestroyCryptoApi export'lari bulunamadi\n");
        FreeLibrary(hDll);
        return false;
    }

    CryptoApiNS::ICryptoApi* cryptoApi = CreateCryptoApi();
    if (!cryptoApi)
    {
        printf("DLL-HOSTED SCRIPTING FAIL: CreateCryptoApi() nullptr dondurdu\n");
        FreeLibrary(hDll);
        return false;
    }

    bool passed = false;
    try
    {
        CryptoApiNS::CScriptCryptoApiDll scriptCryptoApiDll(cryptoApi);
        CryptoApiNS::CLuaScriptEngineSol luaEngine;
        luaEngine.SetDllCryptoApi(&scriptCryptoApiDll);
        luaEngine.RunString(
            "local digest = cryptoApi:ComputeHashString(\"Borland LibRunner DLL-hosted sol2 test\")\n"
            "ok = (#digest == cryptoApi:GetHashSize())\n"
        );

        passed = luaEngine.GetGlobalBool("ok");
        if (!passed)
        {
            printf("DLL-HOSTED SCRIPTING FAIL: script-side 'ok' check failed\n");
        }
    }
    catch (const std::exception& ex)
    {
        printf("DLL-HOSTED SCRIPTING FAIL: exception: %s\n", ex.what());
        passed = false;
    }

    DestroyCryptoApi(cryptoApi);
    FreeLibrary(hDll);

    if (passed)
    {
        printf("DLL-HOSTED SCRIPTING OK: DllBuilder.dll'den CreateCryptoApi(), CScriptCryptoApiDll ile sarilip sol2'ye global 'cryptoApi' olarak enjekte edildi, Lua'dan ComputeHashString basariyla cagrildi\n");
    }
    return passed;
}
// -----------------------------------------------------------------------------

static bool RunCryptoApiTesterSuiteTest(void)
{
    // CryptoApiTester.cpp (27000+ lines, MSVC's own big built-in test suite) now compiles into
    // LibBuilder on Borland too -- CRYPTOAPI_EXCLUDE_TESTER removed, parity with MSVC's
    // LibBuilder.vcxproj which has never excluded it. Only one real Borland fix was needed in the
    // whole file: _dupenv_s (MSVC-only secure CRT, absent from Borland's headers) guarded with a
    // std::getenv fallback, see that call site's own comment.
    //
    // CCryptoApiTester::Run() itself -- NOT the individual RunXxxTest() methods below it -- is the
    // only one actually invoked here, matching MSVC's OWN LibRunner/Main.cpp precedent exactly:
    // every individual cryptoApiTester.RunXxxTest() call there lives inside a disabled "#if 0"
    // inventory block (never compiled, let alone executed) and Run() itself is just an environment/
    // version printout (project/arch/build defines + CryptoApi::GetVersion()), not a full-suite
    // driver. Calling only Run() here is genuine behavioral parity with what MSVC's LibRunner.exe
    // actually does today, not a reduced substitute for it.
    CryptoApiNS::CCryptoApiTester cryptoApiTester;
    const int result = cryptoApiTester.Run();
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("CRYPTOAPITESTER FAIL: Run() error code %d\n", result);
        return false;
    }

    printf("CRYPTOAPITESTER OK: CCryptoApiTester::Run() executed (environment/version printout above)\n");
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
    const bool luaBridge3Passed = RunLuaBridge3Test();
    const bool luaBridgeLegacyPassed = RunLuaBridgeLegacyTest();
    const bool chaiScriptPassed = RunChaiScriptTest();
    const bool pythonPassed = RunPythonTest();
    const bool dllHostedScriptingPassed = RunDllHostedScriptingTest();
    const bool cryptoApiTesterPassed = RunCryptoApiTesterSuiteTest();

    if (cngHashPassed && cngAeadPassed && openSslHashPassed && openSslAeadPassed
        && cryptoPPHashPassed && cryptoPPAeadPassed
        && libgcryptHashPassed && libgcryptAeadPassed
        && pgpPassed && certificatePassed && sshPassed
        && luaSolPassed && luaBridge3Passed && luaBridgeLegacyPassed && chaiScriptPassed
        && pythonPassed && dllHostedScriptingPassed && cryptoApiTesterPassed)
    {
        printf("ALL TESTS PASSED\n");
        return 0;
    }

    printf("SOME TESTS FAILED\n");
    return 1;
}
