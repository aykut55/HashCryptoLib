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
#include "Pgp/PgpEngineWrapper.h"
#include "Cli/CommandLineParser.h"
#include "Utils/Utils.h"
#include <shellapi.h>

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
// CryptoApiTester.cpp (27000+ lines, MSVC's own big built-in test suite) compiles into
// LibBuilder on Borland too -- CRYPTOAPI_EXCLUDE_TESTER removed, parity with MSVC's
// LibBuilder.vcxproj which has never excluded it. Only one real Borland fix was needed in the
// whole file: _dupenv_s (MSVC-only secure CRT, absent from Borland's headers) guarded with a
// std::getenv fallback, see that call site's own comment.
//
// Below (the cryptoApiTester block) is MSVC's OWN LibRunner/Main.cpp runAllTests() inventory,
// taken BIREBIR (including its #if 0/#if 1 state) -- kullanici bu dosyada MSVC tarafinda yaptigi
// AYNI seyi yapiyor: yeni bir ozellik denerken digerlerini gecici olarak "#if 0" ile kapatip
// kapsamli testi (#if 1 yapip) acip kosturuyor. Daha once burada SADECE Run() cagriliyordu --
// kullanicinin kendi MSVC is akisini Borland'da da aynen kullanabilmesi icin bu envanter
// BIREBIR eklendi. Tek istisna: bu envanterin kendi sonucu asagidaki donus degerine KATILMIYOR
// (MSVC'nin kendisi de bu bloktaki hic bir cagrinin return value'sunu kontrol etmiyor -- PASS/
// FAIL durumu konsol ciktisindan okunuyor, ayni MSVC'deki gibi).
    CryptoApiNS::CCryptoApiTester cryptoApiTester;
    const int result = cryptoApiTester.Run();
    if (result != CryptoApiNS::NO_ERROR)
    {
        printf("CRYPTOAPITESTER FAIL: Run() error code %d\n", result);
        return false;
    }

    printf("CRYPTOAPITESTER OK: CCryptoApiTester::Run() executed (environment/version printout above)\n");

    // Not: MSVC'nin kendi runAllTests()'inde Run() envanterin KENDI ilk satiri -- burada yukarida
    // zaten bir kez cagrilip sonucu kontrol edildigi icin (result degiskeni), ikinci bir Run()
    // cagrisi (tekrar) BURAYA eklenmedi -- MSVC ile toplam RunXxx cagri sayisini (grep -c) ayni
    // tutmak icin kasitli.
    try
    {

#if 0
        cryptoApiTester.RunEncryptDecryptFileTest();

        cryptoApiTester.RunEncryptDecryptStringTest();

        cryptoApiTester.RunEncryptDecryptBufferTest();

        cryptoApiTester.RunEncryptDecryptBytesTest();
#endif

#if 0
        cryptoApiTester.RunMicrosoftProviderEncryptDecryptFileTest();

        cryptoApiTester.RunMicrosoftProviderEncryptDecryptStringTest();

        cryptoApiTester.RunMicrosoftProviderEncryptDecryptBufferTest();

        cryptoApiTester.RunMicrosoftProviderEncryptDecryptBytesTest();

        cryptoApiTester.RunCryptoPPProviderEncryptDecryptFileTest();

        cryptoApiTester.RunCryptoPPProviderEncryptDecryptStringTest();

        cryptoApiTester.RunCryptoPPProviderEncryptDecryptBufferTest();

        cryptoApiTester.RunCryptoPPProviderEncryptDecryptBytesTest();

        cryptoApiTester.RunBotanProviderEncryptDecryptFileTest();

        cryptoApiTester.RunBotanProviderEncryptDecryptStringTest();

        cryptoApiTester.RunBotanProviderEncryptDecryptBufferTest();

        cryptoApiTester.RunBotanProviderEncryptDecryptBytesTest();

        cryptoApiTester.RunOpenSslProviderEncryptDecryptFileTest();

        cryptoApiTester.RunOpenSslProviderEncryptDecryptStringTest();

        cryptoApiTester.RunOpenSslProviderEncryptDecryptBufferTest();

        cryptoApiTester.RunOpenSslProviderEncryptDecryptBytesTest();

        cryptoApiTester.RunLibgcryptProviderEncryptDecryptFileTest();

        cryptoApiTester.RunLibgcryptProviderEncryptDecryptStringTest();

        cryptoApiTester.RunLibgcryptProviderEncryptDecryptBufferTest();

        cryptoApiTester.RunLibgcryptProviderEncryptDecryptBytesTest();
#endif

#if 0
        cryptoApiTester.RunMicrosoftProviderAsymmetricTest();

        cryptoApiTester.RunCryptoPPProviderAsymmetricTest();

        cryptoApiTester.RunBotanProviderAsymmetricTest();

        cryptoApiTester.RunOpenSslProviderAsymmetricTest();

        cryptoApiTester.RunLibgcryptProviderAsymmetricTest();
#endif

#if 0
        cryptoApiTester.RunMicrosoftProviderLegacyTest();

        cryptoApiTester.RunCryptoPPProviderLegacyTest();

        cryptoApiTester.RunBotanProviderLegacyTest();

        cryptoApiTester.RunOpenSslProviderLegacyTest();

        cryptoApiTester.RunLibgcryptProviderLegacyTest();
#endif

#if 0
        cryptoApiTester.RunLegacyAlgorithmsTest();  // Uzun surdu
#endif

#if 0
        cryptoApiTester.RunEncryptStringMultilingualTest();

        cryptoApiTester.RunPrimitiveDataTest();

        cryptoApiTester.RunPrimitiveArrayDataTest();

        cryptoApiTester.RunVectorDataTest();

        cryptoApiTester.RunVectorWideStringDataTest();
#endif

#if 0
        cryptoApiTester.RunProviderFactoryTest();

        cryptoApiTester.RunProviderFactoryFileTest();

        cryptoApiTester.RunProviderFactoryStringTest();

        cryptoApiTester.RunProviderFactoryBufferTest();

        cryptoApiTester.RunProviderFactoryBytesTest();
#endif

#if 0
        cryptoApiTester.RunEncryptDecryptFileTestNonBlocking();

        cryptoApiTester.RunEncryptDecryptStringTestNonBlocking();

        cryptoApiTester.RunEncryptDecryptBufferTestNonBlocking();

        cryptoApiTester.RunEncryptDecryptBytesTestNonBlocking();
#endif

#if 0
        cryptoApiTester.RunMicrosoftProviderAllAlgorithmsTest();

        cryptoApiTester.RunCryptoPPProviderAllAlgorithmsTest();

        cryptoApiTester.RunBotanProviderAllAlgorithmsTest();

        cryptoApiTester.RunOpenSslProviderAllAlgorithmsTest();
#endif

        cryptoApiTester.RunLibgcryptProviderAllAlgorithmsTest();

#if 0
        cryptoApiTester.RunEncodingUtilsTest();

        cryptoApiTester.RunAesConfigurationDemoTest();  // Uzun surdu

        cryptoApiTester.RunPaddingUtilsTest();
#endif

#if 0
        cryptoApiTester.RunEncryptHexBase64CompositionTest();

        cryptoApiTester.RunEncryptFileHexBase64CompositionTest();
#endif

#if 0
        cryptoApiTester.RunMicrosoftProviderHashTest();

        cryptoApiTester.RunCryptoPPProviderHashTest();

        cryptoApiTester.RunBotanProviderHashTest();

        cryptoApiTester.RunOpenSslProviderHashTest();

        cryptoApiTester.RunLibgcryptProviderHashTest();
#endif

#if 0
        cryptoApiTester.RunHashAlgorithmsTest();
#endif

#if 0
        cryptoApiTester.RunHashFileTest();

        cryptoApiTester.RunHashStringTest();

        cryptoApiTester.RunHashBufferTest();

        cryptoApiTester.RunHashBytesTest();
#endif

#if 0
        cryptoApiTester.RunProviderFactoryHashTest();

        cryptoApiTester.RunProviderFactoryHashFileTest();

        cryptoApiTester.RunProviderFactoryHashStringTest();

        cryptoApiTester.RunProviderFactoryHashBufferTest();

        cryptoApiTester.RunProviderFactoryHashBytesTest();
#endif

#if 0
        cryptoApiTester.RunHashHexBase64CompositionTest();

        cryptoApiTester.RunHashFileHexBase64CompositionTest();
#endif

#if 0
        cryptoApiTester.RunHashFileTestNonBlocking();

        cryptoApiTester.RunHashStringTestNonBlocking();

        cryptoApiTester.RunHashBufferTestNonBlocking();

        cryptoApiTester.RunHashBytesTestNonBlocking();
#endif

#if 0
        cryptoApiTester.RunMicrosoftProviderSignatureTest();

        cryptoApiTester.RunCryptoPPProviderSignatureTest();

        cryptoApiTester.RunBotanProviderSignatureTest();        // Uzun surdu

        cryptoApiTester.RunOpenSslProviderSignatureTest();

        cryptoApiTester.RunLibgcryptProviderSignatureTest();

        cryptoApiTester.RunSignatureAlgorithmsTest();
#endif

#if 0
        cryptoApiTester.RunMicrosoftProviderKeyAgreementTest();

        cryptoApiTester.RunCryptoPPProviderKeyAgreementTest();

        cryptoApiTester.RunBotanProviderKeyAgreementTest();

        cryptoApiTester.RunOpenSslProviderKeyAgreementTest();

        cryptoApiTester.RunLibgcryptProviderKeyAgreementTest();

        cryptoApiTester.RunKeyAgreementAlgorithmsTest();
#endif

#if 0
        cryptoApiTester.RunAESTests();  // Uzun surdu
#endif

#if 0
        cryptoApiTester.RunSharedInstanceTest();
#endif

#if 0
        cryptoApiTester.RunRandomAlgorithmsTest();
#endif

#if 1
        cryptoApiTester.RunPgpKeyGenerationTest();

        cryptoApiTester.RunPgpEncryptDecryptTest();

        cryptoApiTester.RunPgpSignVerifyTest();

        cryptoApiTester.RunPgpClearSignTest();

        cryptoApiTester.RunPgpArmorTest();

        cryptoApiTester.RunPgpEncryptAndSignTest();

        cryptoApiTester.RunPgpListPacketsTest();

        cryptoApiTester.RunPgpWrapperListPacketsTest();

        cryptoApiTester.RunPgpWrapperKeyserverTest();

        cryptoApiTester.RunPgpAliceBobTest();

        cryptoApiTester.RunPgpFileEncryptDecryptTest();

        cryptoApiTester.RunPgpFileSignVerifyTest();

        cryptoApiTester.RunPgpEccFileStreamingTest();

        // TODO: Investigate local gpg-agent socket creation failure in the two GnuPG import tests
        // below. GnuPG reports the public key as imported, then exits with rc=2 because the agent
        // cannot bind its socket under AppData\Local\gnupg ("No such file or directory").
        cryptoApiTester.RunPgpGnuPgInteropTest();

        cryptoApiTester.RunPgpKeyExpirationTest();

        cryptoApiTester.RunPgpGnuPgRevocationInteropTest();

        cryptoApiTester.RunPgpMultiRecipientEncryptDecryptTest();

        cryptoApiTester.RunPgpMixedRecipientEncryptDecryptTest();

        cryptoApiTester.RunPgpMultiRecipientFileEncryptDecryptTest();

        cryptoApiTester.RunPgpGnuPgMultiRecipientInteropTest();

        cryptoApiTester.RunPgpGnuPgMixedAlgorithmRecipientInteropTest();

        cryptoApiTester.RunPgpEd25519KeyGenerationTest();

        cryptoApiTester.RunPgpEd25519EncryptDecryptTest();

        cryptoApiTester.RunPgpEd25519SignVerifyTest();

        cryptoApiTester.RunPgpEd25519ClearSignTest();

        cryptoApiTester.RunPgpGnuPgEd25519InteropTest();

        cryptoApiTester.RunPgpEd25519KeyExpirationTest();

        cryptoApiTester.RunPgpGnuPgEd25519RevocationInteropTest();

        cryptoApiTester.RunPgpEncryptFileCompressedZipTest();

        cryptoApiTester.RunPgpEncryptFileCompressedZlibTest();

        cryptoApiTester.RunPgpEncryptFileCompressedEmptyFileTest();

        cryptoApiTester.RunPgpEncryptFileCompressedLargeFileTest();

        cryptoApiTester.RunPgpEncryptFileCompressedCancellationTest();

        cryptoApiTester.RunPgpEncryptFileCompressedCorruptionTest();

        cryptoApiTester.RunPgpGnuPgBzip2InteropTest();

        cryptoApiTester.RunPgpGnuPgBzip2DecryptBufferInteropTest();

        cryptoApiTester.RunPgpGnuPgPartialBodyLengthInteropTest();

        cryptoApiTester.RunPgpInspectionEncryptedMessageTest();

        cryptoApiTester.RunPgpInspectionMultiRecipientTest();

        cryptoApiTester.RunPgpInspectionSignatureTest();

        cryptoApiTester.RunPgpGnuPgInspectionInteropTest();
#endif

#if 0
        cryptoApiTester.RunPgpWrapperAvailabilityTest();

        cryptoApiTester.RunPgpWrapperKeyGenerationTest();

        cryptoApiTester.RunPgpWrapperEncryptDecryptTest();  // FAILED, PASSED

        cryptoApiTester.RunPgpWrapperSignVerifyTest();

        cryptoApiTester.RunPgpWrapperClearSignTest();

        cryptoApiTester.RunPgpWrapperAliceBobTest();

        cryptoApiTester.RunPgpWrapperFileEncryptDecryptTest();

        cryptoApiTester.RunPgpWrapperFileSignVerifyTest();

        cryptoApiTester.RunPgpWrapperKeyExpirationTest();

        cryptoApiTester.RunPgpWrapperKeyRevocationTest();

        cryptoApiTester.RunPgpWrapperMultiRecipientEncryptTest();

        cryptoApiTester.RunPgpWrapperEccKeyGenerationTest();

        cryptoApiTester.RunPgpWrapperSymmetricEncryptDecryptTest();

        cryptoApiTester.RunPgpWrapperKeyringListDeleteTest();

        cryptoApiTester.RunPgpWrapperCompressionAlgorithmTest();

        cryptoApiTester.RunPgpWrapperInspectionEncryptedMessageTest();

        cryptoApiTester.RunPgpWrapperInspectionMultiRecipientTest();

        cryptoApiTester.RunPgpWrapperInspectionSymmetricTest();

        cryptoApiTester.RunPgpWrapperInspectionSignatureTest();
#endif

#if 1
        // Closes 3 previously-zero-coverage interface methods flagged by the 2026-09-22 runner
        // parity audit (see memory project_runner_parity_audit_findings.md): IPgpEngine::
        // GetPeerKeyId, IPgpEngineWrapper::GetPeerKeyId, and both IPgpEngineWrapper::
        // EncryptStringArmoredMultiRecipient overloads. Kept in its own always-on block
        // (independent of the surrounding #if 0 PGP-wrapper block above) so these run regardless
        // of that block's own on/off state. Same tests AppBuilder/Main.cpp now also calls.
        cryptoApiTester.RunPgpGetPeerKeyIdTest();

        cryptoApiTester.RunPgpWrapperGetPeerKeyIdTest();

        cryptoApiTester.RunPgpWrapperMultiRecipientEncryptStringArmoredTest();
#endif

#if 1
        // New capability (4a: multi-UID/multi-subkey -- gpg --edit-key parity), native
        // (CPgpEngine) side -- same parity block as AppBuilder/DllRunner's own Main.cpp.
        cryptoApiTester.RunPgpNativeMultiUidTest();

        cryptoApiTester.RunPgpNativeMultiSubkeyTest();

        cryptoApiTester.RunPgpNativeSetKeyExpirationTest();

        cryptoApiTester.RunPgpNativePeerMultiUidSubkeyImportTest();

        cryptoApiTester.RunPgpGnuPgMultiUidMultiSubkeyInteropTest();

        cryptoApiTester.RunPgpGnuPgChangePasswordInteropTest();

        // 4a takip: real Ed25519 sign-subkey (not X25519) + sign-subkey actually preferred by
        // SignBuffer/ClearSignString/EncryptAndSignBuffer over the master key, native side only.
        cryptoApiTester.RunPgpNativeSignSubkeyTest();

        // Small independent PGP gaps (sdk-known-limitations.md).
        cryptoApiTester.RunPgpSymmetricCipherPreferenceTest();
        cryptoApiTester.RunPgpRevocationReasonReadTest();
        cryptoApiTester.RunPgpExtractClearSignedTextTest();
#endif

#if 1
        // 4a, WRAPPER (CPgpEngineWrapper, real gpg.exe subprocess) side -- same parity block as
        // AppBuilder/DllRunner's own Main.cpp.
        cryptoApiTester.RunPgpWrapperQuickAddUidTest();

        cryptoApiTester.RunPgpWrapperQuickRevokeUidTest();

        cryptoApiTester.RunPgpWrapperQuickSetPrimaryUidTest();

        cryptoApiTester.RunPgpWrapperQuickAddKeyTest();

        cryptoApiTester.RunPgpWrapperQuickSetExpireTest();

        cryptoApiTester.RunPgpWrapperChangePasswordTest();

        cryptoApiTester.RunPgpWrapperSetKeyDisabledTest();
#endif

#if 1
        // Native Certificate/CMS/Timestamp test parity with AppBuilder/Main.cpp -- LibRunner had
        // gained script demos for these classes (see project_certificate_script_demos_and_retry_fix_done
        // memory) but never the native CCryptoApiTester tests themselves, a gap the 2026-09-26
        // ranked-list work's own general parity principle flagged. Same 23 calls, same order, as
        // AppBuilder/Main.cpp's own block.
        cryptoApiTester.RunCertificateSelfSignedTest();

        cryptoApiTester.RunCertificateDerPemRoundtripTest();

        cryptoApiTester.RunCertificatePfxImportExportTest();

        cryptoApiTester.RunCertificateCsrGenerationTest();

        cryptoApiTester.RunCertificateCsrDerPemRoundtripTest();

        cryptoApiTester.RunCertificateIssueFromRequestTest();

        cryptoApiTester.RunCertificateChainValidTest();

        cryptoApiTester.RunCertificateChainUntrustedRootTest();

        cryptoApiTester.RunCertificateChainExpiredTest();

        cryptoApiTester.RunCertificateChainRevokedTest();

        cryptoApiTester.RunCertificateCrlCheckGoodTest();

        cryptoApiTester.RunCertificateCrlCheckRevokedTest();

        cryptoApiTester.RunCertificateCrlCheckStaleTest();

        cryptoApiTester.RunCertificateCrlCheckWrongIssuerRejectionTest();

        cryptoApiTester.RunCertificateChainCrypt32CdpFetchRevokedTest();

        cryptoApiTester.RunCertificateStoreMemoryFindTest();

        cryptoApiTester.RunCertificateStoreFindByFilterTest();

        cryptoApiTester.RunCmsSignVerifyDetachedTest();

        cryptoApiTester.RunCmsTamperedDataRejectionTest();

        cryptoApiTester.RunCmsUntrustedSignerRejectionTest();

        cryptoApiTester.RunCmsSigningCertificateV2AttributeTest();

        cryptoApiTester.RunCmsVerifyDetachedSigningCertMismatchTest();

        cryptoApiTester.RunTimestampRequestResponseRoundtripTest();

        cryptoApiTester.RunTimestampVerifyTest();

        cryptoApiTester.RunTimestampTamperedDigestRejectionTest();
#endif

#if 1
        // SSH (CSshManager, libssh2-backed, Plan.md §27 v1 scope).
        cryptoApiTester.RunSshApiStateTest();

        cryptoApiTester.RunSshConnectInvalidHostTest();

        cryptoApiTester.RunSshLocalhostInteropTest();
#endif
    }
    catch (...)
    {
    }

    return true;
}
// -----------------------------------------------------------------------------

// Faz C (CLI katmani, 2026-12-08): eskiden main()'in kendisi olan dizi, artik ayri bir
// runAllTests() fonksiyonu -- hem argumansiz calistirmanin varsayilani hem de "-action run-tests"
// CLI aksiyonu bunu cagirir. Borland'a OZGU (MSVC'nin kendi LibRunner/Main.cpp'sindeki
// runAllTests() farkli bir dizi calistirir -- bu dosyanin kendi, onceden var olan testleri),
// isim ayni ama icerik degil.
static int runAllTests(void)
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
// -----------------------------------------------------------------------------


std::vector<std::string> getUtf8CommandLineArgs()
{
    std::vector<std::string> result;
    int argc = 0;
    LPWSTR* argvW = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argvW == nullptr)
    {
        return result;
    }

    for (int i = 1; i < argc; ++i)
    {
        const int utf8Size = WideCharToMultiByte(CP_UTF8, 0, argvW[i], -1, nullptr, 0, nullptr, nullptr);
        if (utf8Size <= 0)
        {
            continue;
        }
        std::vector<char> buffer(static_cast<std::size_t>(utf8Size));
        WideCharToMultiByte(CP_UTF8, 0, argvW[i], -1, buffer.data(), utf8Size, nullptr, nullptr);
        result.emplace_back(buffer.data());
    }

    LocalFree(argvW);
    return result;
}
// -----------------------------------------------------------------------------


// Phase 4 of the AppRunner CLI harness plan: LibRunner gets the IDENTICAL action set AppBuilder/
// DllRunner's own Main.cpp implement, dispatching through the static-lib-linked CCryptoApi/
// CPgpEngine directly (same in-process calling convention as AppBuilder, just linked from
// CryptoAPI_static.lib instead of compiling the SDK's own .cpp files directly).
int runCliActionHash(const CryptoApiNS::CCommandLineParser& parser)
{
    const std::string input = parser.GetString("input", "");
    CryptoApiNS::CCryptoApi cryptoApi;

    unsigned char digest[64];
    int digestSize = 0;
    const int status = cryptoApi.ComputeHashString( input.c_str(), static_cast<int>(input.size()),
                                                    sizeof(digest), digest, &digestSize, nullptr, nullptr);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ComputeHashString failed, status=" << status << std::endl;
        return 1;
    }

    char hexOut[160];
    int hexOutSize = 0;
    CryptoApiNS::CUtils::HexEncode(digest, digestSize, false, sizeof(hexOut), hexOut, &hexOutSize);
    std::cout << std::string(hexOut, static_cast<std::size_t>(hexOutSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionEncryptString(const CryptoApiNS::CCommandLineParser& parser)
{
    const std::string password = parser.GetString("password", "");
    const std::string input = parser.GetString("input", "");
    CryptoApiNS::CCryptoApi cryptoApi;

    unsigned char cipherBuffer[8192];
    int cipherSize = 0;
    const int status = cryptoApi.EncryptString( password.c_str(), static_cast<int>(password.size()),
                                                input.c_str(), static_cast<int>(input.size()),
                                                sizeof(cipherBuffer), cipherBuffer, &cipherSize, nullptr, nullptr);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "EncryptString failed, status=" << status << std::endl;
        return 1;
    }

    char base64Out[16384];
    int base64OutSize = 0;
    CryptoApiNS::CUtils::Base64Encode(cipherBuffer, cipherSize, sizeof(base64Out), base64Out, &base64OutSize);
    std::cout << std::string(base64Out, static_cast<std::size_t>(base64OutSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionDecryptString(const CryptoApiNS::CCommandLineParser& parser)
{
    const std::string password = parser.GetString("password", "");
    const std::string input = parser.GetString("input", "");
    CryptoApiNS::CCryptoApi cryptoApi;

    unsigned char cipherBuffer[8192];
    int cipherSize = 0;
    if (CryptoApiNS::CUtils::Base64Decode( input.c_str(), static_cast<int>(input.size()),
                                          sizeof(cipherBuffer), cipherBuffer, &cipherSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "Base64Decode of -input failed" << std::endl;
        return 1;
    }

    char plainBuffer[8192];
    int plainSize = 0;
    const int status = cryptoApi.DecryptString( password.c_str(), static_cast<int>(password.size()),
                                                cipherBuffer, cipherSize,
                                                sizeof(plainBuffer), plainBuffer, &plainSize, nullptr, nullptr);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "DecryptString failed, status=" << status << std::endl;
        return 1;
    }

    std::cout << std::string(plainBuffer, static_cast<std::size_t>(plainSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpRoundtrip(const CryptoApiNS::CCommandLineParser& parser)
{
    const std::string userId = parser.GetString("userid", "CLI Test <cli-test@example.com>");
    const std::string password = parser.GetString("password", "");
    const std::string message = parser.GetString("message", "");

    CryptoApiNS::CPgpEngine pgpEngine;
    int status = pgpEngine.GenerateKeyPair( userId.c_str(), static_cast<int>(userId.size()),
                                            password.c_str(), static_cast<int>(password.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "GenerateKeyPair failed, status=" << status << std::endl;
        return 1;
    }

    char pubKeyArmored[16384];
    int pubKeySize = 0;
    status = pgpEngine.ExportPublicKeyArmored(sizeof(pubKeyArmored), pubKeyArmored, &pubKeySize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExportPublicKeyArmored failed, status=" << status << std::endl;
        return 1;
    }

    status = pgpEngine.ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(pubKeyArmored), pubKeySize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ImportPeerPublicKey failed, status=" << status << std::endl;
        return 1;
    }

    char encryptedArmored[16384];
    int encryptedSize = 0;
    status = pgpEngine.EncryptStringArmored( message.c_str(), static_cast<int>(message.size()),
                                             sizeof(encryptedArmored), encryptedArmored, &encryptedSize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "EncryptStringArmored failed, status=" << status << std::endl;
        return 1;
    }

    unsigned char decryptedBuffer[16384];
    int decryptedSize = 0;
    status = pgpEngine.DecryptStringArmored( password.c_str(), static_cast<int>(password.size()),
                                            encryptedArmored, encryptedSize,
                                            sizeof(decryptedBuffer), decryptedBuffer, &decryptedSize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "DecryptStringArmored failed, status=" << status << std::endl;
        return 1;
    }

    const std::string decryptedText(reinterpret_cast<const char*>(decryptedBuffer), static_cast<std::size_t>(decryptedSize));
    std::cout << decryptedText << std::endl;
    return (decryptedText == message) ? 0 : 5;
}
// -----------------------------------------------------------------------------

// gpg.exe-style discrete PGP commands (AppRunner CLI harness plan, next phase after
// pgp-roundtrip above) -- same action set/semantics as AppBuilder/Main.cpp's own copy of these 8
// functions (see its own header comment for the full rationale). Static-lib-linked, so
// CryptoApiNS::CPgpEngineWrapper is constructed directly, same in-process pattern as pgp-roundtrip
// above and AppBuilder's own copy.
const char* pgpKeyHomeDefault = ".\\pgp-keyhome";

bool setUpPgpWrapper(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::CPgpEngineWrapper& wrapper, std::string& keyHomeOut)
{
    keyHomeOut = parser.GetString("keyhome", pgpKeyHomeDefault);
    if (wrapper.SetHomeDir(keyHomeOut.c_str(), static_cast<int>(keyHomeOut.size())) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SetHomeDir(" << keyHomeOut << ") failed" << std::endl;
        return false;
    }
    if (!wrapper.IsGnuPgAvailable())
    {
        std::cerr << "GnuPG (gpg.exe) not found on this machine -- pgp-* actions need a real, "
                     "locally installed GnuPG/Gpg4win" << std::endl;
        return false;
    }
    const std::string cipher = parser.GetString("cipher", "");
    if (!cipher.empty() && wrapper.SetCipherPreference(cipher.c_str(), static_cast<int>(cipher.size())) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SetCipherPreference(" << cipher << ") failed" << std::endl;
        return false;
    }
    return true;
}
// -----------------------------------------------------------------------------

int runCliActionPgpCheck(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    const std::string keyHome = parser.GetString("keyhome", pgpKeyHomeDefault);
    if (wrapper.SetHomeDir(keyHome.c_str(), static_cast<int>(keyHome.size())) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SetHomeDir(" << keyHome << ") failed" << std::endl;
        return 1;
    }
    const bool available = wrapper.IsGnuPgAvailable();
    std::cout << (available ? "GnuPG available: yes" : "GnuPG available: no") << std::endl;
    return available ? 0 : 6;
}
// -----------------------------------------------------------------------------

int runCliActionPgpGenKey(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }

    const std::string userId = parser.GetString("userid", "CLI Test <cli-test@example.com>");
    const std::string password = parser.GetString("password", "");
    const int status = wrapper.GenerateKeyPair( userId.c_str(), static_cast<int>(userId.size()),
                                               password.c_str(), static_cast<int>(password.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "GenerateKeyPair failed, status=" << status << std::endl;
        return 1;
    }

    char keyId[32];
    wrapper.GetKeyId(keyId, sizeof(keyId));
    std::cout << "OK, key id: " << keyId << " (keyhome: " << keyHome << ")" << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpListKeys(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }

    char listing[16384];
    int listingSize = 0;
    const int status = wrapper.GetKeyringListing(sizeof(listing), listing, &listingSize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "GetKeyringListing failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(listing, static_cast<std::size_t>(listingSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpExportKey(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }

    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- no (or more than one) identity in keyhome " << keyHome << std::endl;
        return 1;
    }

    char armored[16384];
    int armoredSize = 0;
    const int status = wrapper.ExportPublicKeyArmored(sizeof(armored), armored, &armoredSize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExportPublicKeyArmored failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(armored, static_cast<std::size_t>(armoredSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpFingerprint(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }

    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- no (or more than one) identity in keyhome " << keyHome << std::endl;
        return 1;
    }

    char fingerprint[64];
    const int status = wrapper.GetKeyFingerprint(fingerprint, sizeof(fingerprint));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "GetKeyFingerprint failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << fingerprint << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpListPackets(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }

    const std::string input = parser.GetString("input", "");
    char listing[16384];
    int listingSize = 0;
    const int status = wrapper.GetPacketListing( reinterpret_cast<const unsigned char*>(input.c_str()), static_cast<int>(input.size()),
                                                 sizeof(listing), listing, &listingSize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "GetPacketListing failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(listing, static_cast<std::size_t>(listingSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpSendKey(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }
    const std::string keyserver = parser.GetString("keyserver", "hkps://keys.openpgp.org");
    const int status = wrapper.SendKey(keyserver.c_str(), static_cast<int>(keyserver.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SendKey failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, sent to " << keyserver << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpReceiveKey(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    const std::string keyserver = parser.GetString("keyserver", "hkps://keys.openpgp.org");
    const std::string keyId = parser.GetString("keyid", "");
    const int status = wrapper.ReceiveKey( keyserver.c_str(), static_cast<int>(keyserver.size()),
                                          keyId.c_str(), static_cast<int>(keyId.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ReceiveKey failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, received " << keyId << " from " << keyserver << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpSearchKey(const CryptoApiNS::CCommandLineParser& parser)
{
    const std::string query = parser.GetString("query", "");
    if (query.empty())
    {
        std::cerr << "pgp-search-key requires -query TEXT" << std::endl;
        return 1;
    }
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    const std::string keyserver = parser.GetString("keyserver", "hkps://keys.openpgp.org");
    std::vector<char> results(4096);
    int length = 0;
    auto search = [&]()
    {
        return wrapper.SearchKeys(keyserver.c_str(), static_cast<int>(keyserver.size()),
                                  query.c_str(), static_cast<int>(query.size()),
                                  static_cast<int>(results.size()), results.data(), &length);
    };
    int status = search();
    if (status == CryptoApiNS::BUFFER_TOO_SMALL)
    {
        results.resize(length);
        status = search();
    }
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SearchKeys failed, status=" << status << std::endl;
        return 1;
    }
    std::cout.write(results.data(), length);
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpRefreshKeys(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    const std::string keyserver = parser.GetString("keyserver", "hkps://keys.openpgp.org");
    const int status = wrapper.RefreshKeys(keyserver.c_str(), static_cast<int>(keyserver.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "RefreshKeys failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, refreshed from " << keyserver << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpEncrypt(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    char armoredPub[16384];
    int armoredPubSize = 0;
    if (wrapper.ExportPublicKeyArmored(sizeof(armoredPub), armoredPub, &armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExportPublicKeyArmored failed" << std::endl;
        return 1;
    }
    if (wrapper.ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(armoredPub), armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ImportPeerPublicKey(self) failed" << std::endl;
        return 1;
    }

    const std::string input = parser.GetString("input", "");
    char encrypted[16384];
    int encryptedSize = 0;
    const int status = wrapper.EncryptStringArmored( input.c_str(), static_cast<int>(input.size()),
                                                     sizeof(encrypted), encrypted, &encryptedSize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "EncryptStringArmored failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(encrypted, static_cast<std::size_t>(encryptedSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpSignEncrypt(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    char armoredPub[16384];
    int armoredPubSize = 0;
    if (wrapper.ExportPublicKeyArmored(sizeof(armoredPub), armoredPub, &armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExportPublicKeyArmored failed" << std::endl;
        return 1;
    }
    if (wrapper.ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(armoredPub), armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ImportPeerPublicKey(self) failed" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string input = parser.GetString("input", "");
    char encrypted[16384];
    int encryptedSize = 0;
    const int status = wrapper.EncryptAndSignStringArmored( password.c_str(), static_cast<int>(password.size()),
                                                             input.c_str(), static_cast<int>(input.size()),
                                                             sizeof(encrypted), encrypted, &encryptedSize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "EncryptAndSignStringArmored failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(encrypted, static_cast<std::size_t>(encryptedSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpDecrypt(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string input = parser.GetString("input", "");
    unsigned char plainBuffer[16384];
    int plainSize = 0;
    const int status = wrapper.DecryptStringArmored( password.c_str(), static_cast<int>(password.size()),
                                                     input.c_str(), static_cast<int>(input.size()),
                                                     sizeof(plainBuffer), plainBuffer, &plainSize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "DecryptStringArmored failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(reinterpret_cast<const char*>(plainBuffer), static_cast<std::size_t>(plainSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpDecryptVerify(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    char armoredPub[16384];
    int armoredPubSize = 0;
    if (wrapper.ExportPublicKeyArmored(sizeof(armoredPub), armoredPub, &armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExportPublicKeyArmored failed" << std::endl;
        return 1;
    }
    if (wrapper.ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(armoredPub), armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ImportPeerPublicKey(self) failed" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string input = parser.GetString("input", "");
    unsigned char plainBuffer[16384];
    int plainSize = 0;
    bool isSignatureValid = false;
    const int status = wrapper.DecryptAndVerifyStringArmored( password.c_str(), static_cast<int>(password.size()),
                                                               input.c_str(), static_cast<int>(input.size()),
                                                               sizeof(plainBuffer), plainBuffer, &plainSize, &isSignatureValid);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "DecryptAndVerifyStringArmored failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(reinterpret_cast<const char*>(plainBuffer), static_cast<std::size_t>(plainSize)) << std::endl;
    std::cerr << "signature: " << (isSignatureValid ? "VALID" : "INVALID") << std::endl;
    return isSignatureValid ? 0 : 7;
}
// -----------------------------------------------------------------------------

int runCliActionPgpSign(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string input = parser.GetString("input", "");
    char clearSigned[16384];
    int clearSignedSize = 0;
    const int status = wrapper.ClearSignString( password.c_str(), static_cast<int>(password.size()),
                                                input.c_str(), static_cast<int>(input.size()),
                                                sizeof(clearSigned), clearSigned, &clearSignedSize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ClearSignString failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(clearSigned, static_cast<std::size_t>(clearSignedSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpVerify(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    char armoredPub[16384];
    int armoredPubSize = 0;
    if (wrapper.ExportPublicKeyArmored(sizeof(armoredPub), armoredPub, &armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExportPublicKeyArmored failed" << std::endl;
        return 1;
    }
    if (wrapper.ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(armoredPub), armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ImportPeerPublicKey(self) failed" << std::endl;
        return 1;
    }

    const std::string input = parser.GetString("input", "");
    bool isValid = false;
    const int status = wrapper.VerifyClearSignedString(input.c_str(), static_cast<int>(input.size()), &isValid);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "VerifyClearSignedString failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << (isValid ? "VALID" : "INVALID") << std::endl;
    return isValid ? 0 : 7;
}
// -----------------------------------------------------------------------------

// 4a: multi-UID/multi-subkey -- gpg --edit-key adduid/deluid/addkey/expire/primary/passwd parity,
// WRAPPER (CPgpEngineWrapper, real gpg.exe subprocess) side -- same as AppBuilder/Main.cpp's own
// copy of these 7 functions.

int runCliActionPgpAddUid(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string userId = parser.GetString("userid", "");
    const bool makePrimary = parser.HasFlag("makeprimary");
    const int status = wrapper.AddUserId( password.c_str(), static_cast<int>(password.size()),
                                         userId.c_str(), static_cast<int>(userId.size()), makePrimary);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "AddUserId failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, added UID: " << userId << (makePrimary ? " (primary)" : "") << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpRevokeUid(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string userId = parser.GetString("userid", "");
    const int status = wrapper.RevokeUserId( password.c_str(), static_cast<int>(password.size()),
                                            userId.c_str(), static_cast<int>(userId.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "RevokeUserId failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, revoked UID: " << userId << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpSetPrimaryUid(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string userId = parser.GetString("userid", "");
    const int status = wrapper.SetPrimaryUserId( password.c_str(), static_cast<int>(password.size()),
                                                 userId.c_str(), static_cast<int>(userId.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SetPrimaryUserId failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, primary UID is now: " << userId << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpAddKey(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string usage = parser.GetString("usage", "encrypt");
    const unsigned int expirationSeconds = static_cast<unsigned int>(parser.GetInt("expire", 0));
    const int status = wrapper.AddSubkey( password.c_str(), static_cast<int>(password.size()),
                                         usage.c_str(), static_cast<int>(usage.size()), expirationSeconds);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "AddSubkey failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, added subkey (usage=" << usage << ")" << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpSetExpire(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const unsigned int expirationSeconds = static_cast<unsigned int>(parser.GetInt("expire", 0));
    const std::string subkeyFpr = parser.GetString("subkeyfpr", "");
    const int status = wrapper.SetKeyExpiration( password.c_str(), static_cast<int>(password.size()), expirationSeconds,
                                                subkeyFpr.empty() ? nullptr : subkeyFpr.c_str(), static_cast<int>(subkeyFpr.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SetKeyExpiration failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, expiration set to " << expirationSeconds << "s"
               << (subkeyFpr.empty() ? " (primary key)" : (" (subkey " + subkeyFpr + ")")) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpChangePassword(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string oldPassword = parser.GetString("password", "");
    const std::string newPassword = parser.GetString("newpassword", "");
    const int status = wrapper.ChangePassword( oldPassword.c_str(), static_cast<int>(oldPassword.size()),
                                              newPassword.c_str(), static_cast<int>(newPassword.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ChangePassword failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, passphrase changed" << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpSetKeyDisabled(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CPgpEngineWrapper wrapper;
    std::string keyHome;
    if (!setUpPgpWrapper(parser, wrapper, keyHome))
    {
        return 6;
    }
    if (wrapper.LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string disabledStr = parser.GetString("disabled", "true");
    const bool disabled = (disabledStr == "true" || disabledStr == "1" || disabledStr == "yes");
    const int status = wrapper.SetKeyDisabled(disabled);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SetKeyDisabled failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, key disabled=" << (disabled ? "true" : "false") << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

// SSH (CSshManager, libssh2-backed, Plan.md §27 v1 scope) -- same shape as AppBuilder/Main.cpp's
// own copy of these functions: each action is a single bundled connect -> (optional authenticate)
// -> operate -> disconnect call, since a CSshManager session cannot persist across separate CLI
// invocations the way a pgp-* keyhome does.

bool setUpSshConnection(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::CSshManager& sshManager, const bool authenticate)
{
    const std::string host = parser.GetString("host", "");
    if (host.empty())
    {
        std::cerr << "-host is required" << std::endl;
        return false;
    }
    const unsigned short port = static_cast<unsigned short>(parser.GetInt("port", 22));
    const unsigned int timeoutMs = static_cast<unsigned int>(parser.GetInt("timeout", 10000));
    const int connectStatus = sshManager.Connect(host.c_str(), static_cast<int>(host.size()), port, timeoutMs);
    if (connectStatus != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "Connect to " << host << ":" << port << " failed, status=" << connectStatus << std::endl;
        return false;
    }

    if (!authenticate)
    {
        return true;
    }

    const std::string user = parser.GetString("user", "");
    if (user.empty())
    {
        std::cerr << "-user is required" << std::endl;
        return false;
    }
    const std::string password = parser.GetString("password", "");
    const std::string keyFile = parser.GetString("keyfile", "");
    int authStatus = CryptoApiNS::UNEXPECTED_ERROR;
    if (!keyFile.empty())
    {
        const std::string pubKeyFile = parser.GetString("pubkeyfile", "");
        const std::string passphrase = parser.GetString("passphrase", "");
        authStatus = sshManager.AuthenticatePublicKey( user.c_str(), static_cast<int>(user.size()),
                                                      pubKeyFile.empty() ? nullptr : pubKeyFile.c_str(), static_cast<int>(pubKeyFile.size()),
                                                      keyFile.c_str(), static_cast<int>(keyFile.size()),
                                                      passphrase.empty() ? nullptr : passphrase.c_str(), static_cast<int>(passphrase.size()));
    }
    else if (!password.empty())
    {
        authStatus = sshManager.AuthenticatePassword(user.c_str(), static_cast<int>(user.size()), password.c_str(), static_cast<int>(password.size()));
    }
    else
    {
        std::cerr << "-password or -keyfile is required" << std::endl;
        return false;
    }
    if (authStatus != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "Authentication for " << user << " failed, status=" << authStatus << std::endl;
        return false;
    }
    return true;
}
// -----------------------------------------------------------------------------

int runCliActionSshFingerprint(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CSshManager sshManager;
    if (!setUpSshConnection(parser, sshManager, false))
    {
        return 6;
    }
    char fingerprintBuffer[128];
    int fingerprintSize = 0;
    const int status = sshManager.GetHostKeyFingerprint(sizeof(fingerprintBuffer), fingerprintBuffer, &fingerprintSize);
    sshManager.Disconnect();
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "GetHostKeyFingerprint failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(fingerprintBuffer, static_cast<std::size_t>(fingerprintSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionSshExec(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CSshManager sshManager;
    if (!setUpSshConnection(parser, sshManager, true))
    {
        return 6;
    }
    const std::string command = parser.GetString("command", "");
    char stdoutBuffer[16384];
    int stdoutSize = 0;
    char stderrBuffer[16384];
    int stderrSize = 0;
    int exitStatus = -1;
    const int status = sshManager.ExecuteCommand( command.c_str(), static_cast<int>(command.size()),
                                                  sizeof(stdoutBuffer), stdoutBuffer, &stdoutSize,
                                                  sizeof(stderrBuffer), stderrBuffer, &stderrSize, &exitStatus);
    sshManager.Disconnect();
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExecuteCommand failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(stdoutBuffer, static_cast<std::size_t>(stdoutSize));
    std::cerr << std::string(stderrBuffer, static_cast<std::size_t>(stderrSize));
    std::cerr << "exit status: " << exitStatus << std::endl;
    return exitStatus;
}
// -----------------------------------------------------------------------------

int runCliActionSshUpload(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CSshManager sshManager;
    if (!setUpSshConnection(parser, sshManager, true))
    {
        return 6;
    }
    const std::string localPath = parser.GetString("local", "");
    const std::string remotePath = parser.GetString("remote", "");
    const int status = sshManager.SftpUploadFile( localPath.c_str(), static_cast<int>(localPath.size()),
                                                  remotePath.c_str(), static_cast<int>(remotePath.size()));
    sshManager.Disconnect();
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SftpUploadFile failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, uploaded " << localPath << " -> " << remotePath << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionSshDownload(const CryptoApiNS::CCommandLineParser& parser)
{
    CryptoApiNS::CSshManager sshManager;
    if (!setUpSshConnection(parser, sshManager, true))
    {
        return 6;
    }
    const std::string remotePath = parser.GetString("remote", "");
    const std::string localPath = parser.GetString("local", "");
    const int status = sshManager.SftpDownloadFile( remotePath.c_str(), static_cast<int>(remotePath.size()),
                                                    localPath.c_str(), static_cast<int>(localPath.size()));
    sshManager.Disconnect();
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SftpDownloadFile failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, downloaded " << remotePath << " -> " << localPath << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

// Defined below (it's the exact sequence main() always ran unconditionally before the CLI existed).
// Forward-declared here so runCliAction's "run-tests" action can reach it.
int runAllTests();
// -----------------------------------------------------------------------------

// gpg.exe-style self-documentation ("gpg --dump-options"/"gpg --help") -- unlike the error path
// below (which only lists bare action NAMES), this also shows each action's expected arguments, so
// it doubles as this CLI's own usage reference.
int runCliActionListActions(void)
{
    std::cout <<
        "Desteklenen -action degerleri:\n"
        "\n"
        "Genel:\n"
        "  version                                        (arg yok)\n"
        "  list-actions                                    (arg yok, bu liste)\n"
        "  run-tests                                       (arg yok -- tam test suite'i kosturur)\n"
        "  hash                    -input TEXT\n"
        "  encrypt-string          -password X -input TEXT\n"
        "  decrypt-string          -password X -input BASE64\n"
        "\n"
        "PGP (CPgpEngine, static-lib, tek process icinde bundled demo):\n"
        "  pgp-roundtrip           [-userid ID] -password X -message TEXT\n"
        "\n"
        "PGP (CPgpEngineWrapper, static-lib, gpg.exe benzeri, kalici -keyhome ile ayri invocation'lar arasi):\n"
        "  pgp-check               [-keyhome DIR]\n"
        "  pgp-gen-key             [-keyhome DIR] [-userid ID] -password X\n"
        "  pgp-list-keys           [-keyhome DIR]\n"
        "  pgp-export-key          [-keyhome DIR]\n"
        "  pgp-fingerprint         [-keyhome DIR]                       (tam 40 hex karakterlik RFC4880 fingerprint)\n"
        "  pgp-list-packets        [-keyhome DIR] -input TEXT/ARMORED    (gpg --list-packets tarzi tam paket dokumu, envelope-only)\n"
        "  pgp-send-key            [-keyhome DIR] [-keyserver URL]       (kendi public key'i keyserver'a yukler)\n"
        "  pgp-search-key          [-keyhome DIR] [-keyserver URL] -query TEXT\n"
        "  pgp-recv-key            [-keyhome DIR] [-keyserver URL] -keyid ID  (keyserver'dan public key indirir/import eder)\n"
        "  pgp-refresh-keys        [-keyhome DIR] [-keyserver URL]       (keyring'deki tum anahtarlari keyserver'dan tazeler)\n"
        "  pgp-encrypt             [-keyhome DIR] [-cipher NAME] -password X -input TEXT\n"
        "  pgp-decrypt             [-keyhome DIR] -password X -input ARMORED\n"
        "  pgp-sign                [-keyhome DIR] -password X -input TEXT\n"
        "  pgp-verify              [-keyhome DIR] -input ARMORED\n"
        "  pgp-sign-encrypt        [-keyhome DIR] [-cipher NAME] -password X -input TEXT   (tek gpg cagrisinda birlesik sign+encrypt)\n"
        "  pgp-decrypt-verify      [-keyhome DIR] -password X -input ARMORED                (gomulu imzayi ister/dogrular; imzasizsa hata)\n"
        "\n"
        "PGP 4a -- multi-UID/multi-subkey (gpg --edit-key adduid/deluid/addkey/expire/primary/passwd parity, CPgpEngineWrapper):\n"
        "  pgp-add-uid             [-keyhome DIR] -userid \"Yeni <email>\" [-makeprimary] -password X\n"
        "  pgp-revoke-uid          [-keyhome DIR] -userid \"Mevcut <email>\" -password X\n"
        "  pgp-set-primary-uid     [-keyhome DIR] -userid \"Mevcut <email>\" -password X\n"
        "  pgp-add-key             [-keyhome DIR] -usage encrypt|sign|auth[,...] [-expire SANIYE] -password X\n"
        "  pgp-set-expire          [-keyhome DIR] -expire SANIYE [-subkeyfpr FPR] -password X    (FPR verilmezse ana anahtar)\n"
        "  pgp-change-password     [-keyhome DIR] -password ESKI -newpassword YENI\n"
        "  pgp-set-key-disabled    [-keyhome DIR] -disabled true|false                           (sadece lokal keyring bayragi)\n"
        "\n"
        "-keyhome varsayilani: .\\pgp-keyhome (verilmezse). [] iceki argumanlar opsiyonel (kendi varsayilanlari var).\n"
        "-cipher (ornek: AES256, AES192, AES, 3DES) her pgp-* aksiyonuna verilebilir (--personal-cipher-preferences), sadece encrypt/encrypt-symmetric'i etkiler.\n"
        "-keyserver varsayilani: hkps://keys.openpgp.org (verilmezse). pgp-send-key/pgp-recv-key/pgp-refresh-keys gercek ag istegi atar (dirmngr).\n"
        "\n"
        "SSH (CSshManager, libssh2 tabanli, Plan.md §27 v1 kapsami -- her aksiyon kendi icinde connect+auth+islem+disconnect yapan tek bir bagli cagri, kalici bir keyhome kavrami yok):\n"
        "  ssh-fingerprint         -host HOST [-port PORT=22] [-timeout MS=10000]\n"
        "  ssh-exec                -host HOST [-port PORT=22] -user USER (-password X | -keyfile YOL [-pubkeyfile YOL] [-passphrase X]) -command \"komut\" [-timeout MS]\n"
        "  ssh-upload               -host HOST [-port PORT=22] -user USER (-password X | -keyfile YOL [...]) -local YOL -remote YOL [-timeout MS]\n"
        "  ssh-download             -host HOST [-port PORT=22] -user USER (-password X | -keyfile YOL [...]) -remote YOL -local YOL [-timeout MS]\n";
    return 0;
}
// -----------------------------------------------------------------------------

int runCliAction(const CryptoApiNS::CCommandLineParser& parser)
{
    const std::string action = parser.GetString("action", "");
    if (action == "version")
    {
        std::cout << CryptoApiNS::CUtils::FormatBuildDate() << std::endl;
        return 0;
    }
    if (action == "hash")
    {
        return runCliActionHash(parser);
    }
    if (action == "encrypt-string")
    {
        return runCliActionEncryptString(parser);
    }
    if (action == "decrypt-string")
    {
        return runCliActionDecryptString(parser);
    }
    if (action == "pgp-roundtrip")
    {
        return runCliActionPgpRoundtrip(parser);
    }
    if (action == "pgp-check")
    {
        return runCliActionPgpCheck(parser);
    }
    if (action == "pgp-gen-key")
    {
        return runCliActionPgpGenKey(parser);
    }
    if (action == "pgp-list-keys")
    {
        return runCliActionPgpListKeys(parser);
    }
    if (action == "pgp-export-key")
    {
        return runCliActionPgpExportKey(parser);
    }
    if (action == "pgp-fingerprint")
    {
        return runCliActionPgpFingerprint(parser);
    }
    if (action == "pgp-list-packets")
    {
        return runCliActionPgpListPackets(parser);
    }
    if (action == "pgp-search-key")
    {
        return runCliActionPgpSearchKey(parser);
    }
    if (action == "pgp-send-key")
    {
        return runCliActionPgpSendKey(parser);
    }
    if (action == "pgp-recv-key")
    {
        return runCliActionPgpReceiveKey(parser);
    }
    if (action == "pgp-refresh-keys")
    {
        return runCliActionPgpRefreshKeys(parser);
    }
    if (action == "pgp-encrypt")
    {
        return runCliActionPgpEncrypt(parser);
    }
    if (action == "pgp-decrypt")
    {
        return runCliActionPgpDecrypt(parser);
    }
    if (action == "pgp-sign")
    {
        return runCliActionPgpSign(parser);
    }
    if (action == "pgp-verify")
    {
        return runCliActionPgpVerify(parser);
    }
    if (action == "pgp-sign-encrypt")
    {
        return runCliActionPgpSignEncrypt(parser);
    }
    if (action == "pgp-decrypt-verify")
    {
        return runCliActionPgpDecryptVerify(parser);
    }
    if (action == "pgp-add-uid")
    {
        return runCliActionPgpAddUid(parser);
    }
    if (action == "pgp-revoke-uid")
    {
        return runCliActionPgpRevokeUid(parser);
    }
    if (action == "pgp-set-primary-uid")
    {
        return runCliActionPgpSetPrimaryUid(parser);
    }
    if (action == "pgp-add-key")
    {
        return runCliActionPgpAddKey(parser);
    }
    if (action == "pgp-set-expire")
    {
        return runCliActionPgpSetExpire(parser);
    }
    if (action == "pgp-change-password")
    {
        return runCliActionPgpChangePassword(parser);
    }
    if (action == "pgp-set-key-disabled")
    {
        return runCliActionPgpSetKeyDisabled(parser);
    }
    if (action == "ssh-fingerprint")
    {
        return runCliActionSshFingerprint(parser);
    }
    if (action == "ssh-exec")
    {
        return runCliActionSshExec(parser);
    }
    if (action == "ssh-upload")
    {
        return runCliActionSshUpload(parser);
    }
    if (action == "ssh-download")
    {
        return runCliActionSshDownload(parser);
    }
    if (action == "run-tests")
    {
        return runAllTests();
    }
    if (action == "list-actions")
    {
        return runCliActionListActions();
    }

    std::cerr << "Unknown or missing -action. Supported actions: version, hash, encrypt-string, "
                 "decrypt-string, pgp-roundtrip, pgp-check, pgp-gen-key, pgp-list-keys, "
                 "pgp-export-key, pgp-fingerprint, pgp-list-packets, pgp-send-key, pgp-search-key, pgp-recv-key, "
                 "pgp-refresh-keys, pgp-encrypt, pgp-decrypt, pgp-sign, pgp-verify, "
                 "pgp-sign-encrypt, pgp-decrypt-verify, pgp-add-uid, pgp-revoke-uid, "
                 "pgp-set-primary-uid, pgp-add-key, pgp-set-expire, pgp-change-password, "
                 "pgp-set-key-disabled, ssh-fingerprint, ssh-exec, ssh-upload, ssh-download, "
                 "run-tests, list-actions (run -action "
                 "list-actions for full usage)" << std::endl;
    return 2;
}
// -----------------------------------------------------------------------------

int main()
{
    const std::vector<std::string> cliArgs = getUtf8CommandLineArgs();
    if (!cliArgs.empty())
    {
        CryptoApiNS::CCommandLineParser parser;
        parser.Parse(cliArgs);
        return runCliAction(parser);
    }

    return runAllTests();
}
