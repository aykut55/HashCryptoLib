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

#include "CryptoApi.h"
#include "CryptoApiTester.h"
#include "Scripts/ScriptEngineTester.h"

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

    cryptoApiTester.RunOpenSslProviderAsymmetricTest();

    cryptoApiTester.RunLibgcryptProviderAsymmetricTest();
#endif

#if 0
    cryptoApiTester.RunMicrosoftProviderLegacyTest();

    cryptoApiTester.RunCryptoPPProviderLegacyTest();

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

    cryptoApiTester.RunOpenSslProviderSignatureTest();

    cryptoApiTester.RunLibgcryptProviderSignatureTest();

    cryptoApiTester.RunSignatureAlgorithmsTest();
#endif

#if 0
    cryptoApiTester.RunMicrosoftProviderKeyAgreementTest();

    cryptoApiTester.RunCryptoPPProviderKeyAgreementTest();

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

int main()
{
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
