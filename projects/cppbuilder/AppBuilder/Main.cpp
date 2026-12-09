// Faz 3 minimal dogrulama: dogrudan derleme (DLL/LIB siniri yok), cekirdek CCryptoApi + Windows
// CNG ile bir hash ve bir AEAD round-trip. LibRunner/DllRunner ile ayni kalip.
//
// MSVC parite taramasi (2026-12-08): MSVC'nin kendi AppBuilder/Main.cpp'si argumansiz
// calistirildiginda runAllTests()'i cagiriyor -- runTestsViaCryptoApiTester() (CCryptoApiTester,
// Run() + #if 1 ile acik birakilmis ~60 PGP-audit/Certificate/CMS/Timestamp/Ssh testi -- cogu
// provider-matrix testi orada da #if 0, bilerek kapali) + 5 scripting motorunun runTestsViaXxx
// fonksiyonlari (CScriptEngineTester, her biri kendi local script facade'i uzerinden calisiyor).
// Asagidaki bu fonksiyonlarin BIREBIR (satir satir, #if 0/#if 1 durumu dahil) Borland'a tasinmis
// hali -- CryptoApiTester.cpp/ScriptEngineTester.cpp paylasimli src/ dosyalari, davranis MSVC ile
// ayni. CLI (-action) katmani kasitli olarak bu fazda YOK (Faz C'nin isi) -- argumansiz davranis
// zaten MSVC'nin kendi "argc==0 -> runAllTests()" kuraliyla ayni.
#include <cstdio>
#include <cstring>

#include <iostream>

#include "CryptoApi.h"
#include "CryptoApiTester.h"
#include "Scripts/ScriptEngineTester.h"
#include "Pgp/PgpEngine.h"
#include "Pgp/PgpEngineWrapper.h"
#include "Ssh/SshManager.h"
#include "Cli/CommandLineParser.h"
#include "Utils/Utils.h"

// Faz C: getUtf8CommandLineArgs() (asagida, MSVC'den tasindi) icin -- Windows.h'a bu TU'nun
// ilk dokunusu, MSVC'nin kendi deseniyle ayni (NOMINMAX + shellapi.h icin CommandLineToArgvW).
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <shellapi.h>
#ifdef NO_ERROR
#undef NO_ERROR
#endif

#include <string>
#include <vector>

// AppBuilder kendi provider/Pgp/Certificates/Ssh/Scripting .cpp'lerini DOGRUDAN derliyor (LibBuilder
// gibi ayri bir statik lib araci yok), ama 3rdParty bagimlilik taraflari (OpenSSL/CryptoPP/libgcrypt/
// libssh2/Lua/scripting motorlari) hala kendi ayri .cbproj'larinda -- LibRunner/Main.cpp'deki AYNI
// #pragma link listesi (ILINK_LibraryPath sadece arama yolu ekler, gercek linklemeyi bu pragma'lar
// yapar).
#if defined(__BORLANDC__) && defined(_WIN64)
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
#endif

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

// =============================================================================
// MSVC AppBuilder/Main.cpp'den BIREBIR tasinan test fonksiyonlari (asagida). #if 0/#if 1
// durumlari, yorumlar ve cagri sirasi MSVC'nin kendisiyle AYNI -- bu, "MSVC'de yapmadiysak burda
// da yapmaya gerek yok" kuralinin birebir uygulanmasi.
// =============================================================================

int runTestsViaCryptoApiTester()
{
    CryptoApiNS::CCryptoApiTester cryptoApiTester;

    cryptoApiTester.Run();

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

#if 0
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
    // Closes 3 previously-zero-coverage interface methods flagged by the 2026-09-22 runner parity
    // audit (see memory project_runner_parity_audit_findings.md): IPgpEngine::GetPeerKeyId,
    // IPgpEngineWrapper::GetPeerKeyId, and both IPgpEngineWrapper::EncryptStringArmoredMultiRecipient
    // overloads. Kept in its own always-on block (independent of the surrounding #if 0 PGP-wrapper
    // block above) so these run regardless of that block's own on/off state.
    cryptoApiTester.RunPgpGetPeerKeyIdTest();

    cryptoApiTester.RunPgpWrapperGetPeerKeyIdTest();

    cryptoApiTester.RunPgpWrapperMultiRecipientEncryptStringArmoredTest();
#endif

#if 1
    // New capability (4g: real gpg's default combined "--sign --encrypt" wire format) -- kept in
    // its own always-on block, same reasoning as the parity-audit block above, so it runs
    // regardless of the surrounding #if 0 PGP block's own on/off state.
    cryptoApiTester.RunPgpEncryptAndSignTest();

    cryptoApiTester.RunPgpGnuPgPartialBodyLengthInteropTest();

    // New capability (4d: gpg-list-packets-style introspection) -- same always-on reasoning.
    cryptoApiTester.RunPgpListPacketsTest();

    cryptoApiTester.RunPgpWrapperListPacketsTest();

    // New capability (4e: real keyserver network operations) -- same always-on reasoning.
    cryptoApiTester.RunPgpWrapperKeyserverTest();
#endif

#if 1
    // New capability (4a: multi-UID/multi-subkey -- gpg --edit-key parity), native (CPgpEngine)
    // side -- kept in its own always-on block, same reasoning as the other new-capability blocks
    // above, so it runs regardless of the surrounding #if 0 PGP block's own on/off state.
    cryptoApiTester.RunPgpNativeMultiUidTest();

    cryptoApiTester.RunPgpNativeMultiSubkeyTest();

    cryptoApiTester.RunPgpNativeSetKeyExpirationTest();

    cryptoApiTester.RunPgpNativePeerMultiUidSubkeyImportTest();

    cryptoApiTester.RunPgpGnuPgMultiUidMultiSubkeyInteropTest();

    cryptoApiTester.RunPgpGnuPgChangePasswordInteropTest();

    // 4a, WRAPPER (CPgpEngineWrapper, real gpg.exe subprocess) side -- same always-on block.
    cryptoApiTester.RunPgpWrapperQuickAddUidTest();

    cryptoApiTester.RunPgpWrapperQuickRevokeUidTest();

    cryptoApiTester.RunPgpWrapperQuickSetPrimaryUidTest();

    cryptoApiTester.RunPgpWrapperQuickAddKeyTest();

    cryptoApiTester.RunPgpWrapperQuickSetExpireTest();

    cryptoApiTester.RunPgpWrapperChangePasswordTest();

    cryptoApiTester.RunPgpWrapperSetKeyDisabledTest();

    // 4a takip: real Ed25519 sign-subkey (not X25519) + sign-subkey actually preferred by
    // SignBuffer/ClearSignString/EncryptAndSignBuffer over the master key, native side only.
    cryptoApiTester.RunPgpNativeSignSubkeyTest();

    // Small independent PGP gaps (sdk-known-limitations.md).
    cryptoApiTester.RunPgpSymmetricCipherPreferenceTest();
    cryptoApiTester.RunPgpRevocationReasonReadTest();
    cryptoApiTester.RunPgpExtractClearSignedTextTest();
#endif

#if 1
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

    return 0;
}
// -----------------------------------------------------------------------------

int runTestsViaLuaScriptEngineSol()
{
    CryptoApiNS::CScriptEngineTester scriptEngineTester;

    scriptEngineTester.RunLuaScriptHashTest();

    scriptEngineTester.RunLuaScriptEncryptDecryptTest();

    scriptEngineTester.RunLuaScriptAsymmetricTest();

    scriptEngineTester.RunLuaScriptSignatureTest();

    scriptEngineTester.RunLuaScriptKeyAgreementTest();

    scriptEngineTester.RunLuaScriptRandomTest();

    scriptEngineTester.RunLuaScriptPgpKeyGenerationTest();

    scriptEngineTester.RunLuaScriptPgpEncryptDecryptTest();

    scriptEngineTester.RunLuaScriptPgpSignVerifyTest();

    scriptEngineTester.RunLuaScriptPgpWrapperAvailabilityTest();

    scriptEngineTester.RunLuaScriptProgressCallbackTest();

    scriptEngineTester.RunLuaScriptCertificateTest();

    scriptEngineTester.RunLuaScriptSshManagerTest();

    return 0;
}
// -----------------------------------------------------------------------------

int runTestsViaLuaScriptEngineLuaBridge()
{
    CryptoApiNS::CScriptEngineTester scriptEngineTester;

    scriptEngineTester.RunLuaBridgeScriptHashTest();

    scriptEngineTester.RunLuaBridgeScriptEncryptDecryptTest();

    scriptEngineTester.RunLuaBridgeScriptAsymmetricTest();

    scriptEngineTester.RunLuaBridgeScriptSignatureTest();

    scriptEngineTester.RunLuaBridgeScriptKeyAgreementTest();

    scriptEngineTester.RunLuaBridgeScriptRandomTest();

    scriptEngineTester.RunLuaBridgeScriptPgpKeyGenerationTest();

    scriptEngineTester.RunLuaBridgeScriptPgpEncryptDecryptTest();

    scriptEngineTester.RunLuaBridgeScriptPgpSignVerifyTest();

    scriptEngineTester.RunLuaBridgeScriptPgpWrapperAvailabilityTest();

    scriptEngineTester.RunLuaBridgeScriptProgressCallbackTest();

    scriptEngineTester.RunLuaBridgeScriptCertificateTest();

    scriptEngineTester.RunLuaBridgeScriptSshManagerTest();

    return 0;
}
// -----------------------------------------------------------------------------

int runTestsViaLuaScriptEngineLuaBridgeLegacy()
{
    CryptoApiNS::CScriptEngineTester scriptEngineTester;

    scriptEngineTester.RunLuaBridgeLegacyScriptHashTest();

    scriptEngineTester.RunLuaBridgeLegacyScriptEncryptDecryptTest();

    scriptEngineTester.RunLuaBridgeLegacyScriptAsymmetricTest();

    scriptEngineTester.RunLuaBridgeLegacyScriptSignatureTest();

    scriptEngineTester.RunLuaBridgeLegacyScriptKeyAgreementTest();

    scriptEngineTester.RunLuaBridgeLegacyScriptRandomTest();

    scriptEngineTester.RunLuaBridgeLegacyScriptPgpKeyGenerationTest();

    scriptEngineTester.RunLuaBridgeLegacyScriptPgpEncryptDecryptTest();

    scriptEngineTester.RunLuaBridgeLegacyScriptPgpSignVerifyTest();

    scriptEngineTester.RunLuaBridgeLegacyScriptPgpWrapperAvailabilityTest();

    scriptEngineTester.RunLuaBridgeLegacyScriptProgressCallbackTest();

    scriptEngineTester.RunLuaBridgeLegacyScriptCertificateTest();

    scriptEngineTester.RunLuaBridgeLegacyScriptSshManagerTest();

    return 0;
}
// -----------------------------------------------------------------------------

int runTestsViaChaiScriptEngine()
{
    CryptoApiNS::CScriptEngineTester scriptEngineTester;

    scriptEngineTester.RunChaiScriptHashTest();

    scriptEngineTester.RunChaiScriptEncryptDecryptTest();

    scriptEngineTester.RunChaiScriptAsymmetricTest();

    scriptEngineTester.RunChaiScriptSignatureTest();

    scriptEngineTester.RunChaiScriptKeyAgreementTest();

    scriptEngineTester.RunChaiScriptRandomTest();

    scriptEngineTester.RunChaiScriptPgpKeyGenerationTest();

    scriptEngineTester.RunChaiScriptPgpEncryptDecryptTest();

    scriptEngineTester.RunChaiScriptPgpSignVerifyTest();

    scriptEngineTester.RunChaiScriptPgpWrapperAvailabilityTest();

    scriptEngineTester.RunChaiScriptProgressCallbackTest();

    scriptEngineTester.RunChaiScriptCertificateTest();

    scriptEngineTester.RunChaiScriptSshManagerTest();

    return 0;
}
// -----------------------------------------------------------------------------

int runTestsViaPythonScriptEngine()
{
    CryptoApiNS::CScriptEngineTester scriptEngineTester;

    scriptEngineTester.RunPythonScriptHashTest();

    scriptEngineTester.RunPythonScriptEncryptDecryptTest();

    scriptEngineTester.RunPythonScriptAsymmetricTest();

    scriptEngineTester.RunPythonScriptSignatureTest();

    scriptEngineTester.RunPythonScriptKeyAgreementTest();

    scriptEngineTester.RunPythonScriptRandomTest();

    scriptEngineTester.RunPythonScriptPgpKeyGenerationTest();

    scriptEngineTester.RunPythonScriptPgpEncryptDecryptTest();

    scriptEngineTester.RunPythonScriptPgpSignVerifyTest();

    scriptEngineTester.RunPythonScriptPgpWrapperAvailabilityTest();

    scriptEngineTester.RunPythonScriptProgressCallbackTest();

    scriptEngineTester.RunPythonScriptCertificateTest();

    scriptEngineTester.RunPythonScriptSshManagerTest();
    return 0;
}
// -----------------------------------------------------------------------------

int runAllTests()
{
    printf("\nrunTestsViaCryptoApiTester()....\n\n");
    runTestsViaCryptoApiTester();

    printf("\nrunTestsViaLuaScriptEngineSol()....\n\n");
    runTestsViaLuaScriptEngineSol();

    printf("\nrunTestsViaLuaScriptEngineLuaBridge()....\n\n");
    runTestsViaLuaScriptEngineLuaBridge();

    printf("\nrunTestsViaLuaScriptEngineLuaBridgeLegacy()....\n\n");
    runTestsViaLuaScriptEngineLuaBridgeLegacy();

    printf("\nrunTestsViaChaiScriptEngine()....\n\n");
    runTestsViaChaiScriptEngine();

    printf("\nrunTestsViaPythonScriptEngine()....\n\n");
    runTestsViaPythonScriptEngine();

    printf("\n");
    return 0;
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

// Phase 2 actions -- a deliberately bounded, real action set (NOT 1:1 with gpg.exe's own ~200
// commands/options; see the AppRunner CLI harness plan). "hash"/"encrypt-string"/"decrypt-string"
// use CCryptoApi's own default-constructed configuration (no -algorithm selector yet). "encrypt-
// string"/"decrypt-string" are genuinely usable across two SEPARATE invocations (password-based, no
// persisted key material needed) -- "pgp-roundtrip" is a single self-contained demo (generates a
// fresh identity, encrypts to itself, decrypts, all within one process) since CPgpEngine has no
// persisted-keyring story yet (a real gap the Phase 3 audit against gpg.exe should surface, not
// paper over).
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
// pgp-roundtrip above): unlike pgp-roundtrip's single bundled call, each of these is meant to be
// invoked SEPARATELY, the way a real gpg.exe user actually works -- generate a key once, then use it
// across many later, separate invocations. All operate on CPgpEngineWrapper (shells out to real
// gpg.exe/GnuPG) using a caller-chosen -keyhome directory that PERSISTS across invocations (via the
// new SetHomeDir/LoadOwnIdentity methods), unlike CPgpEngine's own pgp-roundtrip which only ever
// exists for the lifetime of one process.
const char* pgpKeyHomeDefault = ".\\pgp-keyhome";

// Common setup every pgp-* action needs: point a fresh CPgpEngineWrapper at -keyhome (or the
// default), and confirm GnuPG is actually installed on this machine before doing anything else.
// Returns nullptr (with an error already printed) on failure -- callers check for that.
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
    std::string keyHome;
    keyHome = parser.GetString("keyhome", pgpKeyHomeDefault);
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
    // Self-encrypt (v1): the own identity is also the recipient -- true multi-party (two separate
    // -keyhome identities exchanging exported public keys) is a natural follow-up, not built now.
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

// Combined "gpg --sign --encrypt" in ONE gpg call -- real gpg's own default sign+encrypt wire
// format (signature embedded INSIDE the encrypted+compressed layer), NOT the same as running
// pgp-sign and pgp-encrypt separately (which would produce two independent messages).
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
    // Self-encrypt+self-verify (v1), same reasoning as pgp-encrypt/pgp-verify above.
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

// Counterpart to pgp-sign-encrypt above -- decrypts AND requires/verifies the embedded signature.
// Fails if the input has no embedded signature at all (use pgp-decrypt for a plain encrypted-only
// message).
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
    // DecryptAndVerifyStringArmored requires ImportPeerPublicKey to have run at least once on this
    // instance (same API-level guard VerifyClearSignedString already has) -- importing our own
    // pubkey here satisfies it for the self-signed scenario this action covers.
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
    // VerifyClearSignedString requires ImportPeerPublicKey to have run at least once on this
    // instance (an API-level guard, independent of what gpg's own keyring already contains) --
    // importing our own pubkey here satisfies it for the self-signed scenario this action covers.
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
// WRAPPER (CPgpEngineWrapper, real gpg.exe subprocess) side. Each delegates to one of gpg's own
// "--quick-*" one-shot commands (see Pgp/PgpEngineWrapper.h for the full per-method documentation).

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

// SSH (CSshManager, libssh2-backed, Plan.md §27 v1 scope). Unlike the pgp-* actions above, a
// CSshManager session cannot persist across separate CLI invocations (there is no file-backed
// "keyhome" equivalent for a live TCP/SSH connection) -- each ssh-* action below is a single
// bundled connect -> (optional authenticate) -> operate -> disconnect call, matching
// pgp-roundtrip's own bundled-demo shape rather than the pgp-gen-key/pgp-encrypt persistent-keyhome
// shape.

// Common setup every ssh-* action needs: -host (required), -port (default 22), -timeout
// (milliseconds, default 10000). authenticate=false skips the credential step (only
// ssh-fingerprint, which only needs the host-key handshake, passes false) -- otherwise -user is
// required plus either -password or -keyfile [-pubkeyfile] [-passphrase] (public-key auth from
// OpenSSH-format key files on local disk, same as AuthenticatePublicKey's own documented
// contract). Returns false (with an error already printed) on failure.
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
        "PGP (CPgpEngine, tek process icinde bundled demo):\n"
        "  pgp-roundtrip           [-userid ID] -password X -message TEXT\n"
        "\n"
        "PGP (CPgpEngineWrapper, gpg.exe benzeri, kalici -keyhome ile ayri invocation'lar arasi):\n"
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

// Phase 1 of the AppRunner CLI plan proved the argv-forwarding plumbing works end-to-end (AppRunner
// spawns this exe with the same args, this dispatches, AppRunner echoes the result); Phase 2 grows
// the action set above this dispatcher.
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

// Faz C (CLI katmani, 2026-12-08): argumanli calistirma MSVC ile birebir -- CommandLineParser +
// runCliAction uzerinden dispatch. Argumansiz calistirma (eski Faz 1/A davranisi, MSVC'de
// olmayan bir ek) once RunHashTest/RunAeadTest ile hizli bir saglik kontrolu yapiyor, SONRA
// runAllTests()'i cagiriyor -- MSVC'nin "argc==0 -> runAllTests()" davranisini genisletiyor,
// degistirmiyor.
int main()
{
    const std::vector<std::string> cliArgs = getUtf8CommandLineArgs();
    if (!cliArgs.empty())
    {
        CryptoApiNS::CCommandLineParser parser;
        parser.Parse(cliArgs);
        return runCliAction(parser);
    }

    const bool hashPassed = RunHashTest();
    const bool aeadPassed = RunAeadTest();

    if (!hashPassed || !aeadPassed)
    {
        printf("SOME TESTS FAILED\n");
        return 1;
    }

    runAllTests();

    printf("ALL TESTS PASSED\n");
    return 0;
}
