// Faz B (DllRunner-MSVC parite taramasi, 2026-12-08): DllBuilder.dll artik DllBuilder.cbproj'un
// Faz B genislemesiyle (CRYPTOAPI_EXCLUDE_* kaldirildi) tam C-ABI'yi (CreatePgpEngine/
// CreateCertificateManager/CreateCmsService/CreateTimestampService/CreateSshManager/
// CreateCryptoApiTester dahil) disa aciyor -- bu yuzden Faz 2'nin kendi el-yazimi
// LoadLibraryA/GetProcAddress deseni yerine, MSVC'nin DllRunner'inin zaten kullandigi
// CCryptoApiDllLoader (src/DllLoader/) kullaniliyor (tum 16 export'u tek seferde cozup, hepsi
// yoksa LoadLibrary() basarisiz oluyor -- artik hepsi var). runAllTests() MSVC'nin kendisinden
// BIREBIR tasindi (CLI/-action katmani kasitli olarak bu fazda YOK, Faz C'nin isi).
//
// ChaiScriptEngine.h pulls in <chaiscript/chaiscript.hpp>, which transitively includes
// <Windows.h> (for ChaiScript's own threading support) -- chaiscript_windows.hpp calls the real
// Win32 LoadLibrary function internally, relying on the UNICODE-charset macro that redirects the
// bare token "LoadLibrary" to LoadLibraryA/LoadLibraryW. DllLoader/CryptoApiDllLoader.h's own
// "#undef LoadLibrary" (below) exists so CCryptoApiDllLoader's own method of that same name keeps
// its exact compiled name instead of silently becoming LoadLibraryA/W -- but applied in this
// translation unit BEFORE ChaiScriptEngine.h, it would just as silently break ChaiScript's own,
// unrelated use of the real Win32 function. Including ChaiScriptEngine.h first, so its own
// Windows.h pull and every LoadLibrary token inside it are fully parsed before that undef runs,
// avoids the collision; the defensive NO_ERROR undef right after it is the same precedent every
// other file in this SDK uses around a Windows.h-pulling scripting library's own include.
#include <iostream>
#include <string>
#include <vector>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <fstream>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "Scripts/ChaiScript/ChaiScriptEngine.h"

#ifdef NO_ERROR
#undef NO_ERROR
#endif

#include "DllLoader/CryptoApiDllLoader.h"
#include "Utils/Utils.h"
#include "Cli/CommandLineParser.h"
#include <shellapi.h>

#include "Scripts/ScriptCryptoApiDll.h"
#include "Scripts/ScriptPgpEngineDll.h"
#include "Scripts/ScriptPgpEngineWrapperDll.h"
#include "Scripts/ScriptCertificateManagerDll.h"
#include "Scripts/ScriptCmsServiceDll.h"
#include "Scripts/ScriptTimestampServiceDll.h"
#include "Scripts/ScriptSshManagerDll.h"
#include "Scripts/LuaScript/LuaScriptEngineSol.h"
#include "Scripts/LuaScript/LuaScriptEngineLuaBridge.h"
#include "Scripts/LuaScript/LuaScriptEngineLuaBridgeLegacy.h"
#include "Scripts/PythonScript/PythonScriptEngine.h"

// DllRunner kendisi provider/Pgp/Certificates/Ssh koduna DOGRUDAN erismiyor (hepsi
// DllBuilder.dll icinde, calisma zamaninda LoadLibrary ile yukleniyor), sadece scripting
// motorlarinin kendi .cpp dosyalarini derliyor (LibRunner ile ayni desen), bu yuzden burada
// SADECE scripting-motoru .a dosyalari linkleniyor (OpenSSL/CryptoPP/libgcrypt/libssh2
// DllBuilder.dll icine zaten gomulu, DllRunner.exe bunlara dogrudan erismiyor).
#if defined(__BORLANDC__) && defined(_WIN64)
#pragma link "Lua547Builder.a"
#pragma link "LuaSolBuilderDll.a"
#pragma link "LuaBridgeLegacyBuilderDll.a"
#pragma link "ChaiScriptBuilderDll.a"
#pragma link "PythonScriptBuilderDll.a"
#pragma link "python312-bcc64.a"
#endif

int runAllTests()
{
    std::string dllFileName = "DllBuilder.dll";

    CryptoApiNS::CCryptoApiDllLoader* pCryptoApiDllLoader = nullptr;

	CryptoApiNS::ICryptoApi* pCryptoApi = nullptr;

    try
    {
        std::cout << "Hello World!\n";
        std::cout << std::endl;

        pCryptoApiDllLoader = new CryptoApiNS::CCryptoApiDllLoader();

        if (pCryptoApiDllLoader)
        {
            pCryptoApiDllLoader->SetFileName(dllFileName);

            if (pCryptoApiDllLoader->LoadLibrary())
            {
                std::cout << "DllBuilder.dll loaded successfully." << std::endl;
            }
            else
            {
                std::cout << "Failed to load DllBuilder.dll." << std::endl;
            }

            if (pCryptoApiDllLoader->IsLoaded())
            {
                pCryptoApi = pCryptoApiDllLoader->GetCryptoApiObject();

                if (pCryptoApi)
                {
                    std::cout << std::endl;

                    std::cout << "CryptoAPI version: " << pCryptoApi->GetVersion() << std::endl;

                    std::cout << std::endl;

                    // testleri kostur..
                    CryptoApiNS::ICryptoApiTester* pCryptoApiTester = pCryptoApiDllLoader->GetCryptoApiTesterObject();

                    if (pCryptoApiTester)
                    {
                        pCryptoApiTester->Run();

                        pCryptoApiTester->RunLibgcryptProviderAllAlgorithmsTest();

                        pCryptoApiTester->RunEncryptDecryptFileTest();

                        pCryptoApiTester->RunEncryptDecryptStringTest();

                        pCryptoApiTester->RunEncryptDecryptBufferTest();

                        pCryptoApiTester->RunEncryptDecryptBytesTest();

                        // Native ICryptoApiTester test parity with AppBuilder/LibRunner's own Main.cpp
                        // (ranked-list item 4 -- see prompt2.md/[[project_runner_parity_audit_findings]]):
                        // DllRunner previously only ever called the 4 basic EncryptDecrypt*Test methods
                        // above through the DLL boundary, even though ICryptoApiTester already declares
                        // every CCryptoApiTester test method as pure virtual (so CCryptoApiTester,
                        // constructed inside CryptoAPI.dll via CreateCryptoApiTester(), already implements
                        // all of them -- no new interface/header/cpp plumbing needed, purely additive
                        // calls here). Same PGP block, GetPeerKeyId block, and Certificate/CMS/Timestamp
                        // block LibRunner/Main.cpp enables (#if 1) as of its own native test parity pass.
                        pCryptoApiTester->RunPgpKeyGenerationTest();

                        pCryptoApiTester->RunPgpEncryptDecryptTest();

                        pCryptoApiTester->RunPgpSignVerifyTest();

                        pCryptoApiTester->RunPgpClearSignTest();

                        pCryptoApiTester->RunPgpArmorTest();

                        pCryptoApiTester->RunPgpEncryptAndSignTest();

                        pCryptoApiTester->RunPgpListPacketsTest();

                        pCryptoApiTester->RunPgpWrapperListPacketsTest();

                        pCryptoApiTester->RunPgpWrapperKeyserverTest();

                        pCryptoApiTester->RunPgpAliceBobTest();

                        pCryptoApiTester->RunPgpFileEncryptDecryptTest();

                        pCryptoApiTester->RunPgpFileSignVerifyTest();

                        pCryptoApiTester->RunPgpEccFileStreamingTest();

                        pCryptoApiTester->RunPgpGnuPgInteropTest();

                        pCryptoApiTester->RunPgpKeyExpirationTest();

                        pCryptoApiTester->RunPgpGnuPgRevocationInteropTest();

                        pCryptoApiTester->RunPgpMultiRecipientEncryptDecryptTest();

                        pCryptoApiTester->RunPgpMixedRecipientEncryptDecryptTest();

                        pCryptoApiTester->RunPgpMultiRecipientFileEncryptDecryptTest();

                        pCryptoApiTester->RunPgpGnuPgMultiRecipientInteropTest();

                        pCryptoApiTester->RunPgpGnuPgMixedAlgorithmRecipientInteropTest();

                        pCryptoApiTester->RunPgpEd25519KeyGenerationTest();

                        pCryptoApiTester->RunPgpEd25519EncryptDecryptTest();

                        pCryptoApiTester->RunPgpEd25519SignVerifyTest();

                        pCryptoApiTester->RunPgpEd25519ClearSignTest();

                        pCryptoApiTester->RunPgpGnuPgEd25519InteropTest();

                        pCryptoApiTester->RunPgpEd25519KeyExpirationTest();

                        pCryptoApiTester->RunPgpGnuPgEd25519RevocationInteropTest();

                        pCryptoApiTester->RunPgpEncryptFileCompressedZipTest();

                        pCryptoApiTester->RunPgpEncryptFileCompressedZlibTest();

                        pCryptoApiTester->RunPgpEncryptFileCompressedEmptyFileTest();

                        pCryptoApiTester->RunPgpEncryptFileCompressedLargeFileTest();

                        pCryptoApiTester->RunPgpEncryptFileCompressedCancellationTest();

                        pCryptoApiTester->RunPgpEncryptFileCompressedCorruptionTest();

                        pCryptoApiTester->RunPgpGnuPgBzip2InteropTest();

                        pCryptoApiTester->RunPgpGnuPgBzip2DecryptBufferInteropTest();

                        pCryptoApiTester->RunPgpGnuPgPartialBodyLengthInteropTest();

                        pCryptoApiTester->RunPgpInspectionEncryptedMessageTest();

                        pCryptoApiTester->RunPgpInspectionMultiRecipientTest();

                        pCryptoApiTester->RunPgpInspectionSignatureTest();

                        pCryptoApiTester->RunPgpGnuPgInspectionInteropTest();

                        pCryptoApiTester->RunPgpGetPeerKeyIdTest();

                        pCryptoApiTester->RunPgpWrapperGetPeerKeyIdTest();

                        pCryptoApiTester->RunPgpWrapperMultiRecipientEncryptStringArmoredTest();

                        // New capability (4a: multi-UID/multi-subkey -- gpg --edit-key parity),
                        // native (CPgpEngine) side -- same parity block as AppBuilder/LibRunner.
                        pCryptoApiTester->RunPgpNativeMultiUidTest();

                        pCryptoApiTester->RunPgpNativeMultiSubkeyTest();

                        pCryptoApiTester->RunPgpNativeSetKeyExpirationTest();

                        pCryptoApiTester->RunPgpNativePeerMultiUidSubkeyImportTest();

                        pCryptoApiTester->RunPgpGnuPgMultiUidMultiSubkeyInteropTest();

                        pCryptoApiTester->RunPgpGnuPgChangePasswordInteropTest();

                        // 4a, WRAPPER (CPgpEngineWrapper, real gpg.exe subprocess) side.
                        pCryptoApiTester->RunPgpWrapperQuickAddUidTest();

                        pCryptoApiTester->RunPgpWrapperQuickRevokeUidTest();

                        pCryptoApiTester->RunPgpWrapperQuickSetPrimaryUidTest();

                        pCryptoApiTester->RunPgpWrapperQuickAddKeyTest();

                        pCryptoApiTester->RunPgpWrapperQuickSetExpireTest();

                        pCryptoApiTester->RunPgpWrapperChangePasswordTest();

                        pCryptoApiTester->RunPgpWrapperSetKeyDisabledTest();

                        // 4a takip: real Ed25519 sign-subkey (not X25519) + sign-subkey actually
                        // preferred by SignBuffer/ClearSignString/EncryptAndSignBuffer over the
                        // master key, native side only.
                        pCryptoApiTester->RunPgpNativeSignSubkeyTest();

                        // Small independent PGP gaps (sdk-known-limitations.md).
                        pCryptoApiTester->RunPgpSymmetricCipherPreferenceTest();
                        pCryptoApiTester->RunPgpRevocationReasonReadTest();
                        pCryptoApiTester->RunPgpExtractClearSignedTextTest();

                        pCryptoApiTester->RunCertificateSelfSignedTest();

                        pCryptoApiTester->RunCertificateDerPemRoundtripTest();

                        pCryptoApiTester->RunCertificatePfxImportExportTest();

                        pCryptoApiTester->RunCertificateCsrGenerationTest();

                        pCryptoApiTester->RunCertificateCsrDerPemRoundtripTest();

                        pCryptoApiTester->RunCertificateIssueFromRequestTest();

                        pCryptoApiTester->RunCertificateChainValidTest();

                        pCryptoApiTester->RunCertificateChainUntrustedRootTest();

                        pCryptoApiTester->RunCertificateChainExpiredTest();

                        pCryptoApiTester->RunCertificateChainRevokedTest();

                        pCryptoApiTester->RunCertificateCrlCheckGoodTest();

                        pCryptoApiTester->RunCertificateCrlCheckRevokedTest();

                        pCryptoApiTester->RunCertificateCrlCheckStaleTest();

                        pCryptoApiTester->RunCertificateCrlCheckWrongIssuerRejectionTest();

                        pCryptoApiTester->RunCertificateChainCrypt32CdpFetchRevokedTest();

                        pCryptoApiTester->RunCertificateStoreMemoryFindTest();

                        pCryptoApiTester->RunCertificateStoreFindByFilterTest();

                        pCryptoApiTester->RunCmsSignVerifyDetachedTest();

                        pCryptoApiTester->RunCmsTamperedDataRejectionTest();

                        pCryptoApiTester->RunCmsUntrustedSignerRejectionTest();

                        pCryptoApiTester->RunCmsSigningCertificateV2AttributeTest();

                        pCryptoApiTester->RunCmsVerifyDetachedSigningCertMismatchTest();

                        pCryptoApiTester->RunTimestampRequestResponseRoundtripTest();

                        pCryptoApiTester->RunTimestampVerifyTest();

                        pCryptoApiTester->RunTimestampTamperedDigestRejectionTest();

                        // SSH (CSshManager, libssh2-backed, Plan.md §27 v1 scope).
                        pCryptoApiTester->RunSshApiStateTest();

                        pCryptoApiTester->RunSshConnectInvalidHostTest();

                        pCryptoApiTester->RunSshLocalhostInteropTest();

                        pCryptoApiDllLoader->DestroyCryptoApiTesterObject(pCryptoApiTester);
                    }
                }

                pCryptoApiDllLoader->DestroyCryptoApiObject(pCryptoApi);
            }

            if (pCryptoApiDllLoader->IsLoaded())
            {
                // IPgpEngine round trip through the DLL boundary: GenerateKeyPair, export this
                // instance's own public key, re-import it as its own "peer" (a self-contained
                // Alice-to-Alice round trip, same pattern CCryptoApiTester's own PGP tests use),
                // encrypt, decrypt, and compare -- proves the DLL's CreatePgpEngine()/IPgpEngine
                // virtual dispatch works end to end, not just that it links.
                CryptoApiNS::IPgpEngine* pPgpEngine = pCryptoApiDllLoader->GetPgpEngineObject();

                if (pPgpEngine)
                {
                    std::cout << std::endl;

                    const char* userId = "DllRunner Test <dllrunner@example.com>";
                    const char* password = "DllRunnerTestPassword123";
                    const char* plaintext = "Hello from DllRunner via IPgpEngine!";

                    int rc = pPgpEngine->GenerateKeyPair(userId, static_cast<int>(strlen(userId)),
                                                        password, static_cast<int>(strlen(password)));

                    if (rc == CryptoApiNS::NO_ERROR)
                    {
                        int pubKeySize = 0;
                        pPgpEngine->ExportPublicKeyArmored(0, nullptr, &pubKeySize);

                        std::vector<char> pubKeyBuffer(pubKeySize);
                        pPgpEngine->ExportPublicKeyArmored(pubKeySize, pubKeyBuffer.data(), &pubKeySize);

                        pPgpEngine->ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(pubKeyBuffer.data()), pubKeySize);

                        int cipherSize = 0;
                        pPgpEngine->EncryptStringArmored(plaintext, static_cast<int>(strlen(plaintext)), 0, nullptr, &cipherSize);

                        std::vector<char> cipherBuffer(cipherSize);
                        pPgpEngine->EncryptStringArmored(plaintext, static_cast<int>(strlen(plaintext)), cipherSize, cipherBuffer.data(), &cipherSize);

                        int plainSize = 0;
                        pPgpEngine->DecryptStringArmored(password, static_cast<int>(strlen(password)),
                                                        cipherBuffer.data(), cipherSize, 0, nullptr, &plainSize);

                        std::vector<unsigned char> plainBuffer(plainSize);
                        pPgpEngine->DecryptStringArmored(password, static_cast<int>(strlen(password)),
                                                        cipherBuffer.data(), cipherSize, plainSize, plainBuffer.data(), &plainSize);

                        std::string decrypted(reinterpret_cast<char*>(plainBuffer.data()), plainSize);

                        std::cout << "IPgpEngine EncryptStringArmored/DecryptStringArmored round trip: "
                                  << (decrypted == plaintext ? "PASSED" : "FAILED") << std::endl;
                    }
                    else
                    {
                        std::cout << "IPgpEngine::GenerateKeyPair failed, rc=" << rc << std::endl;
                    }

                    pCryptoApiDllLoader->DestroyPgpEngineObject(pPgpEngine);
                }

                // IPgpEngineWrapper round trip through the DLL boundary -- delegates to a real
                // gpg.exe child process instead of CPgpEngine's own RFC 4880 implementation.
                // Unlike IPgpEngine above, this cannot use a self-import (Alice-to-Alice) round
                // trip: gpg's own "--import" reports a key that is already present in the keyring
                // (as it would be here, right after this same instance's own GenerateKeyPair) as
                // "unchanged" rather than "IMPORTED", which importPeerPublicKeyCommon (see
                // Pgp/PgpEngineWrapper.cpp) treats as INVALID_DATA, not success -- verified
                // directly against this machine's gpg.exe while wiring this test up. Uses two
                // separate engine instances (each its own isolated --homedir) instead, matching
                // CCryptoApiTester::RunPgpWrapperEncryptDecryptTest's own Alice/Bob pattern.
                // Skipped gracefully if no local GnuPG install is found (IsGnuPgAvailable), same
                // convention every other GnuPG-backed test in this repo follows.
                CryptoApiNS::IPgpEngineWrapper* pAlice = pCryptoApiDllLoader->GetPgpEngineWrapperObject();
                CryptoApiNS::IPgpEngineWrapper* pBob = pCryptoApiDllLoader->GetPgpEngineWrapperObject();

                if (pAlice && pBob)
                {
                    std::cout << std::endl;

                    if (pAlice->IsGnuPgAvailable())
                    {
                        const char* aliceUserId = "DllRunner Alice <dllrunner-alice@example.com>";
                        const char* alicePassword = "DllRunnerAlicePassword123";
                        const char* bobUserId = "DllRunner Bob <dllrunner-bob@example.com>";
                        const char* bobPassword = "DllRunnerBobPassword123";
                        const char* plaintext = "Hello Bob from DllRunner via IPgpEngineWrapper!";

                        int rc = pAlice->GenerateKeyPair(aliceUserId, static_cast<int>(strlen(aliceUserId)),
                                                        alicePassword, static_cast<int>(strlen(alicePassword)));
                        int rcBob = (rc == CryptoApiNS::NO_ERROR)
                            ? pBob->GenerateKeyPair(bobUserId, static_cast<int>(strlen(bobUserId)),
                                                    bobPassword, static_cast<int>(strlen(bobPassword)))
                            : rc;

                        if (rc == CryptoApiNS::NO_ERROR && rcBob == CryptoApiNS::NO_ERROR)
                        {
                            int alicePubKeySize = 0;
                            pAlice->ExportPublicKeyArmored(0, nullptr, &alicePubKeySize);
                            std::vector<char> alicePubKeyBuffer(alicePubKeySize);
                            pAlice->ExportPublicKeyArmored(alicePubKeySize, alicePubKeyBuffer.data(), &alicePubKeySize);

                            int bobPubKeySize = 0;
                            pBob->ExportPublicKeyArmored(0, nullptr, &bobPubKeySize);
                            std::vector<char> bobPubKeyBuffer(bobPubKeySize);
                            pBob->ExportPublicKeyArmored(bobPubKeySize, bobPubKeyBuffer.data(), &bobPubKeySize);

                            // Alice imports Bob's public key (to encrypt TO Bob); Bob imports
                            // Alice's public key (needed by DecryptStringArmored's own peer
                            // precondition, mirroring CPgpEngine's own contract).
                            pAlice->ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(bobPubKeyBuffer.data()), bobPubKeySize);
                            pBob->ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(alicePubKeyBuffer.data()), alicePubKeySize);

                            int cipherSize = 0;
                            pAlice->EncryptStringArmored(plaintext, static_cast<int>(strlen(plaintext)), 0, nullptr, &cipherSize);

                            std::vector<char> cipherBuffer(cipherSize);
                            pAlice->EncryptStringArmored(plaintext, static_cast<int>(strlen(plaintext)), cipherSize, cipherBuffer.data(), &cipherSize);

                            int plainSize = 0;
                            pBob->DecryptStringArmored(bobPassword, static_cast<int>(strlen(bobPassword)),
                                                        cipherBuffer.data(), cipherSize, 0, nullptr, &plainSize);

                            std::vector<unsigned char> plainBuffer(plainSize);
                            pBob->DecryptStringArmored(bobPassword, static_cast<int>(strlen(bobPassword)),
                                                        cipherBuffer.data(), cipherSize, plainSize, plainBuffer.data(), &plainSize);

                            std::string decrypted(reinterpret_cast<char*>(plainBuffer.data()), plainSize);

                            std::cout << "IPgpEngineWrapper Alice->Bob EncryptStringArmored/DecryptStringArmored round trip: "
                                      << (decrypted == plaintext ? "PASSED" : "FAILED") << std::endl;
                        }
                        else
                        {
                            std::cout << "IPgpEngineWrapper::GenerateKeyPair failed, alice rc=" << rc << " bob rc=" << rcBob << std::endl;
                        }
                    }
                    else
                    {
                        std::cout << "IPgpEngineWrapper: GnuPG not available, skipping round trip." << std::endl;
                    }
                }

                if (pAlice)
                {
                    pCryptoApiDllLoader->DestroyPgpEngineWrapperObject(pAlice);
                }
                if (pBob)
                {
                    pCryptoApiDllLoader->DestroyPgpEngineWrapperObject(pBob);
                }
            }

            // Scripting via the DLL: fresh ICryptoApi*/IPgpEngine*/IPgpEngineWrapper* obtained
            // from the SAME loaded CryptoAPI.dll, wrapped in the lightweight CScriptCryptoApiDll/
            // CScriptPgpEngineDll/CScriptPgpEngineWrapperDll facades (see ScriptCryptoApiDll.h's
            // own header comment for why these are separate from CScriptCryptoApi/CScriptPgpEngine/
            // CScriptPgpEngineWrapper), then injected into each of the 5 script engines as the
            // globals "cryptoApi"/"pgpEngine"/"pgpEngineWrapper" via SetDllCryptoApi/SetDllPgpEngine/
            // SetDllPgpEngineWrapper. Every engine runs the SAME embedded script logic (only the
            // syntax differs per language): a hash length check, a PGP self-import encrypt/decrypt
            // round trip (see IPgpEngine's own DLL round trip above for why self-import is valid for
            // CPgpEngine but NOT for CPgpEngineWrapper's real-gpg backend -- so the wrapper portion
            // only exercises GenerateKeyPair/ExportPublicKeyArmored, not a full encrypt/decrypt,
            // matching that same constraint), each check length-only (no cross-language byte-vector
            // equality helper is registered for the *Dll facades, unlike the local ones' ToBytes/
            // ToStringFromBytes) rather than exact-string comparison.
            CryptoApiNS::ICryptoApi* pScriptCryptoApi = pCryptoApiDllLoader->GetCryptoApiObject();
            CryptoApiNS::IPgpEngine* pScriptPgpEngine = pCryptoApiDllLoader->GetPgpEngineObject();
            CryptoApiNS::IPgpEngineWrapper* pScriptPgpEngineWrapper = pCryptoApiDllLoader->GetPgpEngineWrapperObject();

            // Second, genuinely independent ICryptoApi instance ("bob") -- GetCryptoApiObject calls
            // CreateCryptoApi() inside the loaded DLL again, which allocates a fresh CCryptoApi, not
            // a second handle to the same one. Exists solely for the KeyAgreement demo below, which
            // needs two separate key pairs to do a real two-party exchange (unlike every other demo
            // in this block, which only ever needs the one shared pScriptCryptoApi/scriptCryptoApi).
            CryptoApiNS::ICryptoApi* pScriptCryptoApiBob = pCryptoApiDllLoader->GetCryptoApiObject();

            if (pScriptCryptoApi && pScriptPgpEngine && pScriptPgpEngineWrapper)
            {
                std::cout << std::endl;

                CryptoApiNS::CScriptCryptoApiDll scriptCryptoApi(pScriptCryptoApi);
                CryptoApiNS::CScriptPgpEngineDll scriptPgpEngine(pScriptPgpEngine);
                CryptoApiNS::CScriptPgpEngineWrapperDll scriptPgpEngineWrapper(pScriptPgpEngineWrapper);

                const char* luaScript =
                    "local hashResult = cryptoApi:ComputeHashString(\"hello\")\n"
                    "local hashOk = (#hashResult == cryptoApi:GetHashSize())\n"
                    "\n"
                    "pgpEngine:GenerateKeyPair(\"DLL Script Test <script@example.com>\", \"ScriptTestPassword123\")\n"
                    "local pub = pgpEngine:ExportPublicKeyArmored()\n"
                    "pgpEngine:ImportPeerPublicKey(pub)\n"
                    "local plaintext = \"Hello via script and DLL!\"\n"
                    "local cipher = pgpEngine:EncryptStringArmored(plaintext)\n"
                    "local plainBytes = pgpEngine:DecryptStringArmored(\"ScriptTestPassword123\", cipher)\n"
                    "local pgpOk = (#plainBytes == #plaintext)\n"
                    "\n"
                    "local wrapperOk = true\n"
                    "if pgpEngineWrapper:IsGnuPgAvailable() then\n"
                    "    pgpEngineWrapper:GenerateKeyPair(\"DLL Wrapper Test <wrapper@example.com>\", \"WrapperTestPassword123\")\n"
                    "    local wpub = pgpEngineWrapper:ExportPublicKeyArmored()\n"
                    "    wrapperOk = (#wpub > 0)\n"
                    "end\n"
                    "\n"
                    "ok = hashOk and pgpOk and wrapperOk\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineSol luaEngine;
                    luaEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaEngine.SetDllPgpEngine(&scriptPgpEngine);
                    luaEngine.SetDllPgpEngineWrapper(&scriptPgpEngineWrapper);
                    luaEngine.RunString(luaScript);
                    std::cout << "DLL-hosted scripting (sol2): " << (luaEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting (sol2): FAILED exception " << ex.what() << std::endl;
                }

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridge luaBridgeEngine;
                    luaBridgeEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaBridgeEngine.SetDllPgpEngine(&scriptPgpEngine);
                    luaBridgeEngine.SetDllPgpEngineWrapper(&scriptPgpEngineWrapper);
                    luaBridgeEngine.RunString(luaScript);
                    std::cout << "DLL-hosted scripting (LuaBridge3): " << (luaBridgeEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting (LuaBridge3): FAILED exception " << ex.what() << std::endl;
                }

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridgeLegacy luaBridgeLegacyEngine;
                    luaBridgeLegacyEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaBridgeLegacyEngine.SetDllPgpEngine(&scriptPgpEngine);
                    luaBridgeLegacyEngine.SetDllPgpEngineWrapper(&scriptPgpEngineWrapper);
                    luaBridgeLegacyEngine.RunString(luaScript);
                    std::cout << "DLL-hosted scripting (LuaBridge 2.10): " << (luaBridgeLegacyEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting (LuaBridge 2.10): FAILED exception " << ex.what() << std::endl;
                }

                const char* chaiScript =
                    "var hashResult = cryptoApi.ComputeHashString(\"hello\");\n"
                    "var hashOk = (hashResult.size() == cryptoApi.GetHashSize());\n"
                    "\n"
                    "pgpEngine.GenerateKeyPair(\"DLL Script Test <script@example.com>\", \"ScriptTestPassword123\");\n"
                    "var pub = pgpEngine.ExportPublicKeyArmored();\n"
                    "pgpEngine.ImportPeerPublicKey(pub);\n"
                    "var plaintext = \"Hello via script and DLL!\";\n"
                    "var cipher = pgpEngine.EncryptStringArmored(plaintext);\n"
                    "var plainBytes = pgpEngine.DecryptStringArmored(\"ScriptTestPassword123\", cipher);\n"
                    "var pgpOk = (plainBytes.size() == plaintext.size());\n"
                    "\n"
                    "var wrapperOk = true;\n"
                    "if (pgpEngineWrapper.IsGnuPgAvailable()) {\n"
                    "    pgpEngineWrapper.GenerateKeyPair(\"DLL Wrapper Test <wrapper@example.com>\", \"WrapperTestPassword123\");\n"
                    "    var wpub = pgpEngineWrapper.ExportPublicKeyArmored();\n"
                    "    wrapperOk = (wpub.size() > 0);\n"
                    "}\n"
                    "\n"
                    "global ok = (hashOk && pgpOk && wrapperOk);\n";

                try
                {
                    CryptoApiNS::CChaiScriptEngine chaiEngine;
                    chaiEngine.SetDllCryptoApi(&scriptCryptoApi);
                    chaiEngine.SetDllPgpEngine(&scriptPgpEngine);
                    chaiEngine.SetDllPgpEngineWrapper(&scriptPgpEngineWrapper);
                    chaiEngine.RunString(chaiScript);
                    std::cout << "DLL-hosted scripting (ChaiScript): " << (chaiEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting (ChaiScript): FAILED exception " << ex.what() << std::endl;
                }

                const char* pythonScript =
                    "hashResult = cryptoApi.ComputeHashString(\"hello\")\n"
                    "hashOk = (len(hashResult) == cryptoApi.GetHashSize())\n"
                    "\n"
                    "pgpEngine.GenerateKeyPair(\"DLL Script Test <script@example.com>\", \"ScriptTestPassword123\")\n"
                    "pub = pgpEngine.ExportPublicKeyArmored()\n"
                    "pgpEngine.ImportPeerPublicKey(pub)\n"
                    "plaintext = \"Hello via script and DLL!\"\n"
                    "cipher = pgpEngine.EncryptStringArmored(plaintext)\n"
                    "plainBytes = pgpEngine.DecryptStringArmored(\"ScriptTestPassword123\", cipher)\n"
                    "pgpOk = (len(plainBytes) == len(plaintext))\n"
                    "\n"
                    "wrapperOk = True\n"
                    "if pgpEngineWrapper.IsGnuPgAvailable():\n"
                    "    pgpEngineWrapper.GenerateKeyPair(\"DLL Wrapper Test <wrapper@example.com>\", \"WrapperTestPassword123\")\n"
                    "    wpub = pgpEngineWrapper.ExportPublicKeyArmored()\n"
                    "    wrapperOk = (len(wpub) > 0)\n"
                    "\n"
                    "ok = hashOk and pgpOk and wrapperOk\n";

                try
                {
                    CryptoApiNS::CPythonScriptEngine pythonEngine;
                    pythonEngine.SetDllCryptoApi(&scriptCryptoApi);
                    pythonEngine.SetDllPgpEngine(&scriptPgpEngine);
                    pythonEngine.SetDllPgpEngineWrapper(&scriptPgpEngineWrapper);
                    pythonEngine.RunString(pythonScript);
                    std::cout << "DLL-hosted scripting (Python): " << (pythonEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting (Python): FAILED exception " << ex.what() << std::endl;
                }

                // DLL-hosted progress-callback round trip: proves a script-supplied callback still
                // gets called once per chunk (C++-calls-INTO-script direction, see
                // ScriptProgressCallback.h's own comment) when EncryptFileWithProgress runs against
                // an ICryptoApi* obtained purely from CryptoAPI.dll at runtime
                // (CCryptoApiDllLoader::GetCryptoApiObject()), not linked against at compile time --
                // same mechanism AppBuilder's own RunXxxScriptProgressCallbackTest already proves for
                // the statically-linked CScriptCryptoApi. Reuses the same scriptCryptoApi/cryptoApi
                // global the hash/PGP demo above just exercised. File size (5120 bytes) and chunk
                // count assertion (>= 3 calls) match ScriptEngineTester.cpp's own
                // WriteProgressCallbackTestFile/kProgressCallbackTestFileSize convention.
                const char* progressInputPath = "dllrunner_progress_test_in.bin";
                const char* progressEncPath = "dllrunner_progress_test_enc.bin";

                {
                    std::vector<unsigned char> progressTestData(5120, 'A');
                    std::ofstream progressInputFile(progressInputPath, std::ios::binary);
                    progressInputFile.write(reinterpret_cast<const char*>(progressTestData.data()), static_cast<std::streamsize>(progressTestData.size()));
                }

                const char* progressLuaScript =
                    "callCount = 0\n"
                    "lastCurrentByte = 0\n"
                    "local function onProgress(currentByte, totalByte, percentage)\n"
                    "    callCount = callCount + 1\n"
                    "    lastCurrentByte = currentByte\n"
                    "    return true\n"
                    "end\n"
                    "cryptoApi:EncryptFileWithProgress(\"dllprogresstest\", \"dllrunner_progress_test_in.bin\", \"dllrunner_progress_test_enc.bin\", onProgress)\n"
                    "ok = (callCount >= 3) and (lastCurrentByte == 5120)\n";

                // sol2 only: a second level of C++-calls-INTO-script nesting on top of the per-chunk
                // onProgress callback -- inside onProgress itself, the script calls the bound C++
                // function OnProgress (now registered unconditionally in LuaScriptEngineSol.cpp's
                // registerBindings, see that binding's own comment), which immediately calls back
                // into a SECOND script-defined function (innerCallback), then unwinds all the way
                // back to the C++ file loop. Same demonstration LibRunner's own static-link progress
                // callback block already proves, now shown working against a DLL-hosted
                // CScriptCryptoApiDll too -- closes the parity gap this block used to have.
                const char* progressLuaScriptWithInnerCallback =
                    "callCount = 0\n"
                    "lastCurrentByte = 0\n"
                    "innerCallCount = 0\n"
                    "local function innerCallback()\n"
                    "    innerCallCount = innerCallCount + 1\n"
                    "end\n"
                    "local function onProgress(currentByte, totalByte, percentage)\n"
                    "    callCount = callCount + 1\n"
                    "    lastCurrentByte = currentByte\n"
                    "    OnProgress(innerCallback)\n"
                    "    return true\n"
                    "end\n"
                    "cryptoApi:EncryptFileWithProgress(\"dllprogresstest\", \"dllrunner_progress_test_in.bin\", \"dllrunner_progress_test_enc.bin\", onProgress)\n"
                    "ok = (callCount >= 3) and (lastCurrentByte == 5120) and (innerCallCount == callCount)\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineSol luaEngine;
                    luaEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaEngine.RunString(progressLuaScriptWithInnerCallback);
                    std::cout << "DLL-hosted progress callback (sol2): " << (luaEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED")
                              << " callCount=" << luaEngine.GetGlobalInt("callCount") << " innerCallCount=" << luaEngine.GetGlobalInt("innerCallCount") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted progress callback (sol2): FAILED exception " << ex.what() << std::endl;
                }

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridge luaBridgeEngine;
                    luaBridgeEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaBridgeEngine.RunString(progressLuaScript);
                    std::cout << "DLL-hosted progress callback (LuaBridge3): " << (luaBridgeEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << " callCount=" << luaBridgeEngine.GetGlobalInt("callCount") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted progress callback (LuaBridge3): FAILED exception " << ex.what() << std::endl;
                }

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridgeLegacy luaBridgeLegacyEngine;
                    luaBridgeLegacyEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaBridgeLegacyEngine.RunString(progressLuaScript);
                    std::cout << "DLL-hosted progress callback (LuaBridge 2.10): " << (luaBridgeLegacyEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << " callCount=" << luaBridgeLegacyEngine.GetGlobalInt("callCount") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted progress callback (LuaBridge 2.10): FAILED exception " << ex.what() << std::endl;
                }

                const char* progressChaiScript =
                    "global callCount = 0;\n"
                    "global lastCurrentByte = 0;\n"
                    "def onProgress(currentByte, totalByte, percentage) {\n"
                    "    callCount = callCount + 1;\n"
                    "    lastCurrentByte = currentByte;\n"
                    "    return true;\n"
                    "}\n"
                    "cryptoApi.EncryptFileWithProgress(\"dllprogresstest\", \"dllrunner_progress_test_in.bin\", \"dllrunner_progress_test_enc.bin\", onProgress);\n"
                    "global ok = (callCount >= 3) && (lastCurrentByte == 5120);\n";

                try
                {
                    CryptoApiNS::CChaiScriptEngine chaiEngine;
                    chaiEngine.SetDllCryptoApi(&scriptCryptoApi);
                    chaiEngine.RunString(progressChaiScript);
                    std::cout << "DLL-hosted progress callback (ChaiScript): " << (chaiEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << " callCount=" << chaiEngine.GetGlobalInt("callCount") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted progress callback (ChaiScript): FAILED exception " << ex.what() << std::endl;
                }

                const char* progressPythonScript =
                    "callCount = 0\n"
                    "lastCurrentByte = 0\n"
                    "def onProgress(currentByte, totalByte, percentage):\n"
                    "    global callCount, lastCurrentByte\n"
                    "    callCount = callCount + 1\n"
                    "    lastCurrentByte = currentByte\n"
                    "    return True\n"
                    "cryptoApi.EncryptFileWithProgress(\"dllprogresstest\", \"dllrunner_progress_test_in.bin\", \"dllrunner_progress_test_enc.bin\", onProgress)\n"
                    "ok = (callCount >= 3) and (lastCurrentByte == 5120)\n";

                try
                {
                    CryptoApiNS::CPythonScriptEngine pythonEngine;
                    pythonEngine.SetDllCryptoApi(&scriptCryptoApi);
                    pythonEngine.RunString(progressPythonScript);
                    std::cout << "DLL-hosted progress callback (Python): " << (pythonEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << " callCount=" << pythonEngine.GetGlobalInt("callCount") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted progress callback (Python): FAILED exception " << ex.what() << std::endl;
                }

                std::remove(progressInputPath);
                std::remove(progressEncPath);

                // Remaining script test families per the 2026-09-22 parity audit
                // ([[project_runner_parity_audit_findings]]): symmetric EncryptString/
                // DecryptString, asymmetric RSA round trip, signature Sign/Verify, ECDH/X25519 key
                // agreement, random byte generation, PGP clear-sign/verify, and PGP wrapper (real
                // GnuPG) availability -- reuses the SAME scriptCryptoApi/scriptPgpEngine/
                // scriptPgpEngineWrapper DLL-hosted facade instances the hash+PGP demo above just
                // exercised, over the SAME pre-injected globals ("cryptoApi"/"pgpEngine"/
                // "pgpEngineWrapper"). CScriptCryptoApiDll/CScriptPgpEngineDll's method surface was
                // extended (2026-09-26) specifically to make this possible -- see those classes' own
                // header comments.
                const char* encryptDecryptLuaScript =
                    "local password = \"s3cr3t-dllrunner-lua-password\"\n"
                    "local plaintext = \"Hello from DLL Lua!\"\n"
                    "local ciphertext = cryptoApi:EncryptString(password, plaintext)\n"
                    "local decrypted = cryptoApi:DecryptString(password, ciphertext)\n"
                    "ok = (decrypted == plaintext)\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineSol luaEngine;
                    luaEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaEngine.RunString(encryptDecryptLuaScript);
                    std::cout << "DLL-hosted scripting EncryptDecrypt (sol2): " << (luaEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting EncryptDecrypt (sol2): FAILED exception " << ex.what() << std::endl;
                }

                const char* encryptDecryptLuaBridgeScript =
                    "local password = \"s3cr3t-dllrunner-luabridge-password\"\n"
                    "local plaintext = \"Hello from DLL LuaBridge!\"\n"
                    "local ciphertext = cryptoApi:EncryptString(password, plaintext)\n"
                    "local decrypted = cryptoApi:DecryptString(password, ciphertext)\n"
                    "ok = (decrypted == plaintext)\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridge luaBridgeEngine;
                    luaBridgeEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaBridgeEngine.RunString(encryptDecryptLuaBridgeScript);
                    std::cout << "DLL-hosted scripting EncryptDecrypt (LuaBridge3): " << (luaBridgeEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting EncryptDecrypt (LuaBridge3): FAILED exception " << ex.what() << std::endl;
                }

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridgeLegacy luaBridgeLegacyEngine;
                    luaBridgeLegacyEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaBridgeLegacyEngine.RunString(encryptDecryptLuaBridgeScript);
                    std::cout << "DLL-hosted scripting EncryptDecrypt (LuaBridge 2.10): " << (luaBridgeLegacyEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting EncryptDecrypt (LuaBridge 2.10): FAILED exception " << ex.what() << std::endl;
                }

                const char* encryptDecryptChaiScript =
                    "var password = \"s3cr3t-dllrunner-chaiscript-password\";\n"
                    "var plaintext = \"Hello from DLL ChaiScript!\";\n"
                    "var ciphertext = cryptoApi.EncryptString(password, plaintext);\n"
                    "var decrypted = cryptoApi.DecryptString(password, ciphertext);\n"
                    "global ok = (decrypted == plaintext);\n";

                try
                {
                    CryptoApiNS::CChaiScriptEngine chaiEngine;
                    chaiEngine.SetDllCryptoApi(&scriptCryptoApi);
                    chaiEngine.RunString(encryptDecryptChaiScript);
                    std::cout << "DLL-hosted scripting EncryptDecrypt (ChaiScript): " << (chaiEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting EncryptDecrypt (ChaiScript): FAILED exception " << ex.what() << std::endl;
                }

                const char* encryptDecryptPythonScript =
                    "password = \"s3cr3t-dllrunner-python-password\"\n"
                    "plaintext = \"Hello from DLL Python!\"\n"
                    "ciphertext = cryptoApi.EncryptString(password, plaintext)\n"
                    "decrypted = cryptoApi.DecryptString(password, ciphertext)\n"
                    "ok = (decrypted == plaintext)\n";

                try
                {
                    CryptoApiNS::CPythonScriptEngine pythonEngine;
                    pythonEngine.SetDllCryptoApi(&scriptCryptoApi);
                    pythonEngine.RunString(encryptDecryptPythonScript);
                    std::cout << "DLL-hosted scripting EncryptDecrypt (Python): " << (pythonEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting EncryptDecrypt (Python): FAILED exception " << ex.what() << std::endl;
                }

                const char* asymmetricLuaScript =
                    "cryptoApi:GenerateAsymmetricKeyPair()\n"
                    "local plaintext = \"RSA round trip via DLL Lua\"\n"
                    "local inputBytes = ToBytes(plaintext)\n"
                    "local ciphertext = cryptoApi:EncryptWithPublicKey(inputBytes)\n"
                    "local decryptedBytes = cryptoApi:DecryptWithPrivateKey(ciphertext)\n"
                    "local chars = {}\n"
                    "for i = 1, #decryptedBytes do chars[i] = string.char(decryptedBytes[i]) end\n"
                    "ok = (table.concat(chars) == plaintext) and (#ciphertext == cryptoApi:GetAsymmetricCiphertextSize())\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineSol luaEngine;
                    luaEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaEngine.RunString(asymmetricLuaScript);
                    std::cout << "DLL-hosted scripting Asymmetric (sol2): " << (luaEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Asymmetric (sol2): FAILED exception " << ex.what() << std::endl;
                }

                const char* asymmetricLuaBridgeScript =
                    "cryptoApi:GenerateAsymmetricKeyPair()\n"
                    "local plaintext = \"RSA round trip via DLL LuaBridge\"\n"
                    "local inputBytes = {}\n"
                    "for i = 1, #plaintext do inputBytes[i] = string.byte(plaintext, i) end\n"
                    "local ciphertext = cryptoApi:EncryptWithPublicKey(inputBytes)\n"
                    "local decryptedBytes = cryptoApi:DecryptWithPrivateKey(ciphertext)\n"
                    "local chars = {}\n"
                    "for i = 1, #decryptedBytes do chars[i] = string.char(decryptedBytes[i]) end\n"
                    "ok = (table.concat(chars) == plaintext) and (#ciphertext == cryptoApi:GetAsymmetricCiphertextSize())\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridge luaBridgeEngine;
                    luaBridgeEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaBridgeEngine.RunString(asymmetricLuaBridgeScript);
                    std::cout << "DLL-hosted scripting Asymmetric (LuaBridge3): " << (luaBridgeEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Asymmetric (LuaBridge3): FAILED exception " << ex.what() << std::endl;
                }

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridgeLegacy luaBridgeLegacyEngine;
                    luaBridgeLegacyEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaBridgeLegacyEngine.RunString(asymmetricLuaBridgeScript);
                    std::cout << "DLL-hosted scripting Asymmetric (LuaBridge 2.10): " << (luaBridgeLegacyEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Asymmetric (LuaBridge 2.10): FAILED exception " << ex.what() << std::endl;
                }

                const char* asymmetricChaiScript =
                    "cryptoApi.GenerateAsymmetricKeyPair();\n"
                    "var plaintext = \"RSA round trip via DLL ChaiScript\";\n"
                    "var inputBytes = ToBytes(plaintext);\n"
                    "var ciphertext = cryptoApi.EncryptWithPublicKey(inputBytes);\n"
                    "var decryptedBytes = cryptoApi.DecryptWithPrivateKey(ciphertext);\n"
                    "var decryptedText = ToStringFromBytes(decryptedBytes);\n"
                    "global ok = (decryptedText == plaintext) && (ciphertext.size() == cryptoApi.GetAsymmetricCiphertextSize());\n";

                try
                {
                    CryptoApiNS::CChaiScriptEngine chaiEngine;
                    chaiEngine.SetDllCryptoApi(&scriptCryptoApi);
                    chaiEngine.RunString(asymmetricChaiScript);
                    std::cout << "DLL-hosted scripting Asymmetric (ChaiScript): " << (chaiEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Asymmetric (ChaiScript): FAILED exception " << ex.what() << std::endl;
                }

                const char* asymmetricPythonScript =
                    "cryptoApi.GenerateAsymmetricKeyPair()\n"
                    "plaintext = \"RSA round trip via DLL Python\"\n"
                    "inputBytes = ToBytes(plaintext)\n"
                    "ciphertext = cryptoApi.EncryptWithPublicKey(inputBytes)\n"
                    "decryptedBytes = cryptoApi.DecryptWithPrivateKey(ciphertext)\n"
                    "decryptedText = ToStringFromBytes(decryptedBytes)\n"
                    "ok = (decryptedText == plaintext) and (len(ciphertext) == cryptoApi.GetAsymmetricCiphertextSize())\n";

                try
                {
                    CryptoApiNS::CPythonScriptEngine pythonEngine;
                    pythonEngine.SetDllCryptoApi(&scriptCryptoApi);
                    pythonEngine.RunString(asymmetricPythonScript);
                    std::cout << "DLL-hosted scripting Asymmetric (Python): " << (pythonEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Asymmetric (Python): FAILED exception " << ex.what() << std::endl;
                }

                const char* signatureLuaScript =
                    "cryptoApi:GenerateSignatureKeyPair()\n"
                    "local message = \"Sign this message from DLL Lua\"\n"
                    "local inputBytes = ToBytes(message)\n"
                    "local signature = cryptoApi:SignBuffer(inputBytes)\n"
                    "ok = cryptoApi:VerifyBuffer(inputBytes, signature) and (#signature == cryptoApi:GetSignatureSize())\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineSol luaEngine;
                    luaEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaEngine.RunString(signatureLuaScript);
                    std::cout << "DLL-hosted scripting Signature (sol2): " << (luaEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Signature (sol2): FAILED exception " << ex.what() << std::endl;
                }

                const char* signatureLuaBridgeScript =
                    "cryptoApi:GenerateSignatureKeyPair()\n"
                    "local message = \"Sign this message from DLL LuaBridge\"\n"
                    "local inputBytes = {}\n"
                    "for i = 1, #message do inputBytes[i] = string.byte(message, i) end\n"
                    "local signature = cryptoApi:SignBuffer(inputBytes)\n"
                    "ok = cryptoApi:VerifyBuffer(inputBytes, signature) and (#signature == cryptoApi:GetSignatureSize())\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridge luaBridgeEngine;
                    luaBridgeEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaBridgeEngine.RunString(signatureLuaBridgeScript);
                    std::cout << "DLL-hosted scripting Signature (LuaBridge3): " << (luaBridgeEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Signature (LuaBridge3): FAILED exception " << ex.what() << std::endl;
                }

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridgeLegacy luaBridgeLegacyEngine;
                    luaBridgeLegacyEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaBridgeLegacyEngine.RunString(signatureLuaBridgeScript);
                    std::cout << "DLL-hosted scripting Signature (LuaBridge 2.10): " << (luaBridgeLegacyEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Signature (LuaBridge 2.10): FAILED exception " << ex.what() << std::endl;
                }

                const char* signatureChaiScript =
                    "cryptoApi.GenerateSignatureKeyPair();\n"
                    "var message = \"Sign this message from DLL ChaiScript\";\n"
                    "var inputBytes = ToBytes(message);\n"
                    "var signature = cryptoApi.SignBuffer(inputBytes);\n"
                    "global ok = cryptoApi.VerifyBuffer(inputBytes, signature) && (signature.size() == cryptoApi.GetSignatureSize());\n";

                try
                {
                    CryptoApiNS::CChaiScriptEngine chaiEngine;
                    chaiEngine.SetDllCryptoApi(&scriptCryptoApi);
                    chaiEngine.RunString(signatureChaiScript);
                    std::cout << "DLL-hosted scripting Signature (ChaiScript): " << (chaiEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Signature (ChaiScript): FAILED exception " << ex.what() << std::endl;
                }

                const char* signaturePythonScript =
                    "cryptoApi.GenerateSignatureKeyPair()\n"
                    "message = \"Sign this message from DLL Python\"\n"
                    "inputBytes = ToBytes(message)\n"
                    "signature = cryptoApi.SignBuffer(inputBytes)\n"
                    "ok = cryptoApi.VerifyBuffer(inputBytes, signature) and (len(signature) == cryptoApi.GetSignatureSize())\n";

                try
                {
                    CryptoApiNS::CPythonScriptEngine pythonEngine;
                    pythonEngine.SetDllCryptoApi(&scriptCryptoApi);
                    pythonEngine.RunString(signaturePythonScript);
                    std::cout << "DLL-hosted scripting Signature (Python): " << (pythonEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Signature (Python): FAILED exception " << ex.what() << std::endl;
                }

                // KeyAgreement: now a real two-party exchange (previously SKIPPED here, unlike
                // LibRunner's equivalent block, for exactly the reason this comment used to give --
                // SetDllCryptoApi alone only ever injects one fixed global named "cryptoApi" per
                // engine). scriptCryptoApiBob wraps the SEPARATE pScriptCryptoApiBob instance
                // obtained above (a second, genuinely independent CreateCryptoApi() call inside the
                // DLL, not a second handle to the same object) and is injected via the new
                // SetDllCryptoApiBob setter as a second global, "cryptoApiBob" -- so "cryptoApi" and
                // "cryptoApiBob" play alice/bob exactly like LibRunner's two CryptoApi.new()/
                // CryptoApi() instances do.
                if (pScriptCryptoApiBob != nullptr)
                {
                    CryptoApiNS::CScriptCryptoApiDll scriptCryptoApiBob(pScriptCryptoApiBob);

                    const char* keyAgreementLuaScript =
                        "cryptoApi:GenerateKeyAgreementKeyPair()\n"
                        "cryptoApiBob:GenerateKeyAgreementKeyPair()\n"
                        "local alicePublic = cryptoApi:ExportKeyAgreementPublicKey()\n"
                        "local bobPublic = cryptoApiBob:ExportKeyAgreementPublicKey()\n"
                        "local aliceSecret = cryptoApi:DeriveSharedSecret(bobPublic)\n"
                        "local bobSecret = cryptoApiBob:DeriveSharedSecret(alicePublic)\n"
                        "ok = (#aliceSecret == #bobSecret) and (#aliceSecret == cryptoApi:GetSharedSecretSize())\n"
                        "for i = 1, #aliceSecret do\n"
                        "    if aliceSecret[i] ~= bobSecret[i] then ok = false end\n"
                        "end\n";

                    try
                    {
                        CryptoApiNS::CLuaScriptEngineSol luaEngine;
                        luaEngine.SetDllCryptoApi(&scriptCryptoApi);
                        luaEngine.SetDllCryptoApiBob(&scriptCryptoApiBob);
                        luaEngine.RunString(keyAgreementLuaScript);
                        std::cout << "DLL-hosted scripting KeyAgreement (sol2): " << (luaEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                    }
                    catch (const std::exception& ex)
                    {
                        std::cout << "DLL-hosted scripting KeyAgreement (sol2): FAILED exception " << ex.what() << std::endl;
                    }

                    try
                    {
                        CryptoApiNS::CLuaScriptEngineLuaBridge luaBridgeEngine;
                        luaBridgeEngine.SetDllCryptoApi(&scriptCryptoApi);
                        luaBridgeEngine.SetDllCryptoApiBob(&scriptCryptoApiBob);
                        luaBridgeEngine.RunString(keyAgreementLuaScript);
                        std::cout << "DLL-hosted scripting KeyAgreement (LuaBridge3): " << (luaBridgeEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                    }
                    catch (const std::exception& ex)
                    {
                        std::cout << "DLL-hosted scripting KeyAgreement (LuaBridge3): FAILED exception " << ex.what() << std::endl;
                    }

                    try
                    {
                        CryptoApiNS::CLuaScriptEngineLuaBridgeLegacy luaBridgeLegacyEngine;
                        luaBridgeLegacyEngine.SetDllCryptoApi(&scriptCryptoApi);
                        luaBridgeLegacyEngine.SetDllCryptoApiBob(&scriptCryptoApiBob);
                        luaBridgeLegacyEngine.RunString(keyAgreementLuaScript);
                        std::cout << "DLL-hosted scripting KeyAgreement (LuaBridge 2.10): " << (luaBridgeLegacyEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                    }
                    catch (const std::exception& ex)
                    {
                        std::cout << "DLL-hosted scripting KeyAgreement (LuaBridge 2.10): FAILED exception " << ex.what() << std::endl;
                    }

                    const char* keyAgreementChaiScript =
                        "cryptoApi.GenerateKeyAgreementKeyPair();\n"
                        "cryptoApiBob.GenerateKeyAgreementKeyPair();\n"
                        "var alicePublic = cryptoApi.ExportKeyAgreementPublicKey();\n"
                        "var bobPublic = cryptoApiBob.ExportKeyAgreementPublicKey();\n"
                        "var aliceSecret = cryptoApi.DeriveSharedSecret(bobPublic);\n"
                        "var bobSecret = cryptoApiBob.DeriveSharedSecret(alicePublic);\n"
                        "global ok = (aliceSecret.size() == bobSecret.size()) && (aliceSecret.size() == cryptoApi.GetSharedSecretSize());\n"
                        "for (auto i = 0; i < aliceSecret.size(); ++i) {\n"
                        "    if (aliceSecret[i] != bobSecret[i]) { ok = false; }\n"
                        "}\n";

                    try
                    {
                        CryptoApiNS::CChaiScriptEngine chaiEngine;
                        chaiEngine.SetDllCryptoApi(&scriptCryptoApi);
                        chaiEngine.SetDllCryptoApiBob(&scriptCryptoApiBob);
                        chaiEngine.RunString(keyAgreementChaiScript);
                        std::cout << "DLL-hosted scripting KeyAgreement (ChaiScript): " << (chaiEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                    }
                    catch (const std::exception& ex)
                    {
                        std::cout << "DLL-hosted scripting KeyAgreement (ChaiScript): FAILED exception " << ex.what() << std::endl;
                    }

                    const char* keyAgreementPythonScript =
                        "cryptoApi.GenerateKeyAgreementKeyPair()\n"
                        "cryptoApiBob.GenerateKeyAgreementKeyPair()\n"
                        "alicePublic = cryptoApi.ExportKeyAgreementPublicKey()\n"
                        "bobPublic = cryptoApiBob.ExportKeyAgreementPublicKey()\n"
                        "aliceSecret = cryptoApi.DeriveSharedSecret(bobPublic)\n"
                        "bobSecret = cryptoApiBob.DeriveSharedSecret(alicePublic)\n"
                        "ok = (len(aliceSecret) == len(bobSecret)) and (len(aliceSecret) == cryptoApi.GetSharedSecretSize())\n"
                        "for i in range(len(aliceSecret)):\n"
                        "    if aliceSecret[i] != bobSecret[i]:\n"
                        "        ok = False\n";

                    try
                    {
                        CryptoApiNS::CPythonScriptEngine pythonEngine;
                        pythonEngine.SetDllCryptoApi(&scriptCryptoApi);
                        pythonEngine.SetDllCryptoApiBob(&scriptCryptoApiBob);
                        pythonEngine.RunString(keyAgreementPythonScript);
                        std::cout << "DLL-hosted scripting KeyAgreement (Python): " << (pythonEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                    }
                    catch (const std::exception& ex)
                    {
                        std::cout << "DLL-hosted scripting KeyAgreement (Python): FAILED exception " << ex.what() << std::endl;
                    }
                }
                else
                {
                    std::cout << "DLL-hosted scripting KeyAgreement: SKIPPED for all 5 engines (could not obtain a second ICryptoApi instance from the DLL)" << std::endl;
                }

                const char* randomLuaScript =
                    "local randomBytes = cryptoApi:GenerateRandomBytes(32)\n"
                    "ok = (#randomBytes == 32)\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineSol luaEngine;
                    luaEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaEngine.RunString(randomLuaScript);
                    std::cout << "DLL-hosted scripting Random (sol2): " << (luaEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Random (sol2): FAILED exception " << ex.what() << std::endl;
                }

                const char* randomLuaBridgeScript =
                    "local randomBytes = cryptoApi:GenerateRandomBytes(32)\n"
                    "ok = (#randomBytes == 32)\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridge luaBridgeEngine;
                    luaBridgeEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaBridgeEngine.RunString(randomLuaBridgeScript);
                    std::cout << "DLL-hosted scripting Random (LuaBridge3): " << (luaBridgeEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Random (LuaBridge3): FAILED exception " << ex.what() << std::endl;
                }

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridgeLegacy luaBridgeLegacyEngine;
                    luaBridgeLegacyEngine.SetDllCryptoApi(&scriptCryptoApi);
                    luaBridgeLegacyEngine.RunString(randomLuaBridgeScript);
                    std::cout << "DLL-hosted scripting Random (LuaBridge 2.10): " << (luaBridgeLegacyEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Random (LuaBridge 2.10): FAILED exception " << ex.what() << std::endl;
                }

                const char* randomChaiScript =
                    "var randomBytes = cryptoApi.GenerateRandomBytes(32);\n"
                    "global ok = (randomBytes.size() == 32);\n";

                try
                {
                    CryptoApiNS::CChaiScriptEngine chaiEngine;
                    chaiEngine.SetDllCryptoApi(&scriptCryptoApi);
                    chaiEngine.RunString(randomChaiScript);
                    std::cout << "DLL-hosted scripting Random (ChaiScript): " << (chaiEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Random (ChaiScript): FAILED exception " << ex.what() << std::endl;
                }

                const char* randomPythonScript =
                    "randomBytes = cryptoApi.GenerateRandomBytes(32)\n"
                    "ok = (len(randomBytes) == 32)\n";

                try
                {
                    CryptoApiNS::CPythonScriptEngine pythonEngine;
                    pythonEngine.SetDllCryptoApi(&scriptCryptoApi);
                    pythonEngine.RunString(randomPythonScript);
                    std::cout << "DLL-hosted scripting Random (Python): " << (pythonEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Random (Python): FAILED exception " << ex.what() << std::endl;
                }

                const char* pgpSignVerifyLuaScript =
                    "local message = \"This clear-signed message comes from DLL Lua.\"\n"
                    "local signed = pgpEngine:ClearSignString(\"ScriptTestPassword123\", message)\n"
                    "ok = pgpEngine:VerifyClearSignedString(signed)\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineSol luaEngine;
                    luaEngine.SetDllPgpEngine(&scriptPgpEngine);
                    luaEngine.RunString(pgpSignVerifyLuaScript);
                    std::cout << "DLL-hosted scripting PgpSignVerify (sol2): " << (luaEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting PgpSignVerify (sol2): FAILED exception " << ex.what() << std::endl;
                }

                const char* pgpSignVerifyLuaBridgeScript =
                    "local message = \"This clear-signed message comes from DLL LuaBridge.\"\n"
                    "local signed = pgpEngine:ClearSignString(\"ScriptTestPassword123\", message)\n"
                    "ok = pgpEngine:VerifyClearSignedString(signed)\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridge luaBridgeEngine;
                    luaBridgeEngine.SetDllPgpEngine(&scriptPgpEngine);
                    luaBridgeEngine.RunString(pgpSignVerifyLuaBridgeScript);
                    std::cout << "DLL-hosted scripting PgpSignVerify (LuaBridge3): " << (luaBridgeEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting PgpSignVerify (LuaBridge3): FAILED exception " << ex.what() << std::endl;
                }

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridgeLegacy luaBridgeLegacyEngine;
                    luaBridgeLegacyEngine.SetDllPgpEngine(&scriptPgpEngine);
                    luaBridgeLegacyEngine.RunString(pgpSignVerifyLuaBridgeScript);
                    std::cout << "DLL-hosted scripting PgpSignVerify (LuaBridge 2.10): " << (luaBridgeLegacyEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting PgpSignVerify (LuaBridge 2.10): FAILED exception " << ex.what() << std::endl;
                }

                const char* pgpSignVerifyChaiScript =
                    "var message = \"This clear-signed message comes from DLL ChaiScript.\";\n"
                    "var signedMessage = pgpEngine.ClearSignString(\"ScriptTestPassword123\", message);\n"
                    "global ok = pgpEngine.VerifyClearSignedString(signedMessage);\n";

                try
                {
                    CryptoApiNS::CChaiScriptEngine chaiEngine;
                    chaiEngine.SetDllPgpEngine(&scriptPgpEngine);
                    chaiEngine.RunString(pgpSignVerifyChaiScript);
                    std::cout << "DLL-hosted scripting PgpSignVerify (ChaiScript): " << (chaiEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting PgpSignVerify (ChaiScript): FAILED exception " << ex.what() << std::endl;
                }

                const char* pgpSignVerifyPythonScript =
                    "message = \"This clear-signed message comes from DLL Python.\"\n"
                    "signedMessage = pgpEngine.ClearSignString(\"ScriptTestPassword123\", message)\n"
                    "ok = pgpEngine.VerifyClearSignedString(signedMessage)\n";

                try
                {
                    CryptoApiNS::CPythonScriptEngine pythonEngine;
                    pythonEngine.SetDllPgpEngine(&scriptPgpEngine);
                    pythonEngine.RunString(pgpSignVerifyPythonScript);
                    std::cout << "DLL-hosted scripting PgpSignVerify (Python): " << (pythonEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting PgpSignVerify (Python): FAILED exception " << ex.what() << std::endl;
                }

                const char* pgpWrapperAvailabilityLuaScript =
                    "gnupgAvailable = pgpEngineWrapper:IsGnuPgAvailable()\n"
                    "ok = true\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineSol luaEngine;
                    luaEngine.SetDllPgpEngineWrapper(&scriptPgpEngineWrapper);
                    luaEngine.RunString(pgpWrapperAvailabilityLuaScript);
                    std::cout << "DLL-hosted scripting PgpWrapperAvailability (sol2): PASSED (GnuPG available=" << (luaEngine.GetGlobalBool("gnupgAvailable") ? "true" : "false") << ")" << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting PgpWrapperAvailability (sol2): FAILED exception " << ex.what() << std::endl;
                }

                const char* pgpWrapperAvailabilityLuaBridgeScript =
                    "gnupgAvailable = pgpEngineWrapper:IsGnuPgAvailable()\n"
                    "ok = true\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridge luaBridgeEngine;
                    luaBridgeEngine.SetDllPgpEngineWrapper(&scriptPgpEngineWrapper);
                    luaBridgeEngine.RunString(pgpWrapperAvailabilityLuaBridgeScript);
                    std::cout << "DLL-hosted scripting PgpWrapperAvailability (LuaBridge3): PASSED (GnuPG available=" << (luaBridgeEngine.GetGlobalBool("gnupgAvailable") ? "true" : "false") << ")" << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting PgpWrapperAvailability (LuaBridge3): FAILED exception " << ex.what() << std::endl;
                }

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridgeLegacy luaBridgeLegacyEngine;
                    luaBridgeLegacyEngine.SetDllPgpEngineWrapper(&scriptPgpEngineWrapper);
                    luaBridgeLegacyEngine.RunString(pgpWrapperAvailabilityLuaBridgeScript);
                    std::cout << "DLL-hosted scripting PgpWrapperAvailability (LuaBridge 2.10): PASSED (GnuPG available=" << (luaBridgeLegacyEngine.GetGlobalBool("gnupgAvailable") ? "true" : "false") << ")" << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting PgpWrapperAvailability (LuaBridge 2.10): FAILED exception " << ex.what() << std::endl;
                }

                const char* pgpWrapperAvailabilityChaiScript =
                    "global gnupgAvailable = pgpEngineWrapper.IsGnuPgAvailable();\n"
                    "global ok = true;\n";

                try
                {
                    CryptoApiNS::CChaiScriptEngine chaiEngine;
                    chaiEngine.SetDllPgpEngineWrapper(&scriptPgpEngineWrapper);
                    chaiEngine.RunString(pgpWrapperAvailabilityChaiScript);
                    std::cout << "DLL-hosted scripting PgpWrapperAvailability (ChaiScript): PASSED (GnuPG available=" << (chaiEngine.GetGlobalBool("gnupgAvailable") ? "true" : "false") << ")" << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting PgpWrapperAvailability (ChaiScript): FAILED exception " << ex.what() << std::endl;
                }

                const char* pgpWrapperAvailabilityPythonScript =
                    "gnupgAvailable = pgpEngineWrapper.IsGnuPgAvailable()\n"
                    "ok = True\n";

                try
                {
                    CryptoApiNS::CPythonScriptEngine pythonEngine;
                    pythonEngine.SetDllPgpEngineWrapper(&scriptPgpEngineWrapper);
                    pythonEngine.RunString(pgpWrapperAvailabilityPythonScript);
                    std::cout << "DLL-hosted scripting PgpWrapperAvailability (Python): PASSED (GnuPG available=" << (pythonEngine.GetGlobalBool("gnupgAvailable") ? "true" : "false") << ")" << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting PgpWrapperAvailability (Python): FAILED exception " << ex.what() << std::endl;
                }
            }

            if (pScriptCryptoApi)
            {
                pCryptoApiDllLoader->DestroyCryptoApiObject(pScriptCryptoApi);
            }
            if (pScriptCryptoApiBob)
            {
                pCryptoApiDllLoader->DestroyCryptoApiObject(pScriptCryptoApiBob);
            }
            if (pScriptPgpEngine)
            {
                pCryptoApiDllLoader->DestroyPgpEngineObject(pScriptPgpEngine);
            }
            if (pScriptPgpEngineWrapper)
            {
                pCryptoApiDllLoader->DestroyPgpEngineWrapperObject(pScriptPgpEngineWrapper);
            }

            // Scripting via the DLL, continued: Certificate/CMS/Timestamp facades over the SAME
            // loaded CryptoAPI.dll, same reduced-surface *Dll classes CScriptCertificateManagerDll.h
            // etc. document (GetLastPrivateKeyPem's own "stash secondary output" pattern, plain-int
            // algorithm parameters, VerifyDetached with no trust-root parameter at all here). Same
            // pre-injected-global convention as cryptoApi/pgpEngine above (SetDllCertificateManager/
            // SetDllCmsService/SetDllTimestampService -> "certificateManager"/"cmsService"/
            // "timestampService"), so the scripts below match ScriptEngineTester.cpp's own
            // RunLuaScriptCertificateTest family almost exactly, just without the
            // "CertificateManager.new()"/"CertificateManager()" constructor call.
            CryptoApiNS::ICertificateManager* pScriptCertificateManager = pCryptoApiDllLoader->GetCertificateManagerObject();
            CryptoApiNS::ICmsService* pScriptCmsService = pCryptoApiDllLoader->GetCmsServiceObject();
            CryptoApiNS::ITimestampService* pScriptTimestampService = pCryptoApiDllLoader->GetTimestampServiceObject();

            if (pScriptCertificateManager && pScriptCmsService && pScriptTimestampService)
            {
                std::cout << std::endl;

                CryptoApiNS::CScriptCertificateManagerDll scriptCertificateManager(pScriptCertificateManager);
                CryptoApiNS::CScriptCmsServiceDll scriptCmsService(pScriptCmsService);
                CryptoApiNS::CScriptTimestampServiceDll scriptTimestampService(pScriptTimestampService);

                const char* luaCertScript =
                    "local certDer = certificateManager:CreateSelfSignedCertificate(\"dllscripttest-lua.example.com\", 0, 30, 0)\n"
                    "local info = certificateManager:GetCertificateInfoText(certDer)\n"
                    "local certOk = (#certDer > 0) and (#info > 0)\n"
                    "local privateKeyPem = certificateManager:GetLastPrivateKeyPem()\n"
                    "local data = ToBytes(\"CMS test data from DLL Lua\")\n"
                    "local cmsDer = cmsService:SignDetached(data, certDer, privateKeyPem, 0)\n"
                    "local verifyResult = cmsService:VerifyDetached(data, cmsDer)\n"
                    "local cmsOk = (verifyResult == 0)\n"
                    "local digest = ToBytes(\"0123456789012345678901234567890a\")\n"
                    "local requestDer = timestampService:CreateTimestampRequest(digest, 0)\n"
                    "local tsOk = (#requestDer > 0)\n"
                    "ok = certOk and cmsOk and tsOk\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineSol luaEngine;
                    luaEngine.SetDllCertificateManager(&scriptCertificateManager);
                    luaEngine.SetDllCmsService(&scriptCmsService);
                    luaEngine.SetDllTimestampService(&scriptTimestampService);
                    luaEngine.RunString(luaCertScript);
                    std::cout << "DLL-hosted scripting Certificate/CMS/Timestamp (sol2): " << (luaEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Certificate/CMS/Timestamp (sol2): FAILED exception " << ex.what() << std::endl;
                }

                const char* luaBridgeCertScript =
                    "local certDer = certificateManager:CreateSelfSignedCertificate(\"dllscripttest-luabridge.example.com\", 0, 30, 0)\n"
                    "local info = certificateManager:GetCertificateInfoText(certDer)\n"
                    "local certOk = (#certDer > 0) and (#info > 0)\n"
                    "local privateKeyPem = certificateManager:GetLastPrivateKeyPem()\n"
                    "local message = \"CMS test data from DLL LuaBridge3\"\n"
                    "local data = {}\n"
                    "for i = 1, #message do data[i] = string.byte(message, i) end\n"
                    "local cmsDer = cmsService:SignDetached(data, certDer, privateKeyPem, 0)\n"
                    "local verifyResult = cmsService:VerifyDetached(data, cmsDer)\n"
                    "local cmsOk = (verifyResult == 0)\n"
                    "local digestMsg = \"0123456789012345678901234567890a\"\n"
                    "local digest = {}\n"
                    "for i = 1, #digestMsg do digest[i] = string.byte(digestMsg, i) end\n"
                    "local requestDer = timestampService:CreateTimestampRequest(digest, 0)\n"
                    "local tsOk = (#requestDer > 0)\n"
                    "ok = certOk and cmsOk and tsOk\n";

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridge luaBridgeEngine;
                    luaBridgeEngine.SetDllCertificateManager(&scriptCertificateManager);
                    luaBridgeEngine.SetDllCmsService(&scriptCmsService);
                    luaBridgeEngine.SetDllTimestampService(&scriptTimestampService);
                    luaBridgeEngine.RunString(luaBridgeCertScript);
                    std::cout << "DLL-hosted scripting Certificate/CMS/Timestamp (LuaBridge3): " << (luaBridgeEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Certificate/CMS/Timestamp (LuaBridge3): FAILED exception " << ex.what() << std::endl;
                }

                try
                {
                    CryptoApiNS::CLuaScriptEngineLuaBridgeLegacy luaBridgeLegacyEngine;
                    luaBridgeLegacyEngine.SetDllCertificateManager(&scriptCertificateManager);
                    luaBridgeLegacyEngine.SetDllCmsService(&scriptCmsService);
                    luaBridgeLegacyEngine.SetDllTimestampService(&scriptTimestampService);
                    luaBridgeLegacyEngine.RunString(luaBridgeCertScript);
                    std::cout << "DLL-hosted scripting Certificate/CMS/Timestamp (LuaBridge 2.10): " << (luaBridgeLegacyEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Certificate/CMS/Timestamp (LuaBridge 2.10): FAILED exception " << ex.what() << std::endl;
                }

                const char* chaiCertScript =
                    "var certDer = certificateManager.CreateSelfSignedCertificate(\"dllscripttest-chai.example.com\", 0, 30, 0);\n"
                    "var info = certificateManager.GetCertificateInfoText(certDer);\n"
                    "var certOk = (certDer.size() > 0) && (info.size() > 0);\n"
                    "var privateKeyPem = certificateManager.GetLastPrivateKeyPem();\n"
                    "var data = ToBytes(\"CMS test data from DLL ChaiScript\");\n"
                    "var cmsDer = cmsService.SignDetached(data, certDer, privateKeyPem, 0);\n"
                    "var verifyResult = cmsService.VerifyDetached(data, cmsDer);\n"
                    "var cmsOk = (verifyResult == 0);\n"
                    "var digest = ToBytes(\"0123456789012345678901234567890a\");\n"
                    "var requestDer = timestampService.CreateTimestampRequest(digest, 0);\n"
                    "var tsOk = (requestDer.size() > 0);\n"
                    "global ok = certOk && cmsOk && tsOk;\n";

                try
                {
                    CryptoApiNS::CChaiScriptEngine chaiEngine;
                    chaiEngine.SetDllCertificateManager(&scriptCertificateManager);
                    chaiEngine.SetDllCmsService(&scriptCmsService);
                    chaiEngine.SetDllTimestampService(&scriptTimestampService);
                    chaiEngine.RunString(chaiCertScript);
                    std::cout << "DLL-hosted scripting Certificate/CMS/Timestamp (ChaiScript): " << (chaiEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Certificate/CMS/Timestamp (ChaiScript): FAILED exception " << ex.what() << std::endl;
                }

                const char* pythonCertScript =
                    "certDer = certificateManager.CreateSelfSignedCertificate(\"dllscripttest-python.example.com\", 0, 30, 0)\n"
                    "info = certificateManager.GetCertificateInfoText(certDer)\n"
                    "certOk = (len(certDer) > 0) and (len(info) > 0)\n"
                    "privateKeyPem = certificateManager.GetLastPrivateKeyPem()\n"
                    "data = ToBytes(\"CMS test data from DLL Python\")\n"
                    "cmsDer = cmsService.SignDetached(data, certDer, privateKeyPem, 0)\n"
                    "verifyResult = cmsService.VerifyDetached(data, cmsDer)\n"
                    "cmsOk = (verifyResult == 0)\n"
                    "digest = ToBytes(\"0123456789012345678901234567890a\")\n"
                    "requestDer = timestampService.CreateTimestampRequest(digest, 0)\n"
                    "tsOk = (len(requestDer) > 0)\n"
                    "ok = certOk and cmsOk and tsOk\n";

                try
                {
                    CryptoApiNS::CPythonScriptEngine pythonEngine;
                    pythonEngine.SetDllCertificateManager(&scriptCertificateManager);
                    pythonEngine.SetDllCmsService(&scriptCmsService);
                    pythonEngine.SetDllTimestampService(&scriptTimestampService);
                    pythonEngine.RunString(pythonCertScript);
                    std::cout << "DLL-hosted scripting Certificate/CMS/Timestamp (Python): " << (pythonEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                }
                catch (const std::exception& ex)
                {
                    std::cout << "DLL-hosted scripting Certificate/CMS/Timestamp (Python): FAILED exception " << ex.what() << std::endl;
                }
            }

            if (pScriptCertificateManager)
            {
                pCryptoApiDllLoader->DestroyCertificateManagerObject(pScriptCertificateManager);
            }
            if (pScriptCmsService)
            {
                pCryptoApiDllLoader->DestroyCmsServiceObject(pScriptCmsService);
            }
            if (pScriptTimestampService)
            {
                pCryptoApiDllLoader->DestroyTimestampServiceObject(pScriptTimestampService);
            }

            // Scripting via the DLL, continued: SSH facade (CScriptSshManagerDll) over the SAME
            // loaded CryptoAPI.dll, same reduced-surface pattern CScriptSshManagerDll.h documents
            // (8 of CScriptSshManager's 15 methods -- no SFTP, no public-key auth, no host-key
            // pinning, "minimum needed for a meaningful demo"). Same pre-injected-global convention
            // as certificateManager/cmsService/timestampService above (SetDllSshManager ->
            // "sshManager"). Unlike those three, this demo needs a REAL SSH server to do anything
            // meaningful, so it probes 127.0.0.1:22 first and reads CRYPTOAPI_SSH_TEST_USER/
            // CRYPTOAPI_SSH_TEST_PASSWORD from the environment -- same SKIPPED-not-FAILED philosophy
            // as RunSshLocalhostInteropTest (see CryptoApiTester.cpp) when neither is available.
            CryptoApiNS::ISshManager* pScriptSshManager = pCryptoApiDllLoader->GetSshManagerObject();

            if (pScriptSshManager)
            {
                std::cout << std::endl;

                CryptoApiNS::CScriptSshManagerDll scriptSshManager(pScriptSshManager);

                bool probeConnected = false;
                try
                {
                    probeConnected = scriptSshManager.Connect("127.0.0.1", 22, 1500);
                }
                catch (...)
                {
                    probeConnected = false;
                }
                if (probeConnected)
                {
                    scriptSshManager.Disconnect();
                }

                // Bu dosya Borland-only (MSVC'nin kendi DllRunner/Main.cpp'si ayri, oradaki
                // _dupenv_s'i degistirmiyoruz), bu yuzden std::getenv'i kosulsuz kullanmak
                // guvenli -- CryptoApiTester.cpp'nin kendi _dupenv_s fix'inin AYNI gerekcesi
                // (Borland'in CRT'sinde _dupenv_s hic tanimli degil).
                const char* envUserRaw = std::getenv("CRYPTOAPI_SSH_TEST_USER");
                const char* envPasswordRaw = std::getenv("CRYPTOAPI_SSH_TEST_PASSWORD");
                const std::string envUser = (envUserRaw != nullptr) ? envUserRaw : std::string();
                const std::string envPassword = (envPasswordRaw != nullptr) ? envPasswordRaw : std::string();

                if (!probeConnected)
                {
                    std::cout << "DLL-hosted scripting SSH: SKIPPED (NOT a pass -- real SSH interop not exercised) no local SSH server on 127.0.0.1:22" << std::endl;
                }
                else if (envUser.empty() || envPassword.empty())
                {
                    std::cout << "DLL-hosted scripting SSH: SKIPPED (NOT a pass -- real SSH interop not exercised) local sshd found on 127.0.0.1:22 "
                                  "but CRYPTOAPI_SSH_TEST_USER/CRYPTOAPI_SSH_TEST_PASSWORD not set" << std::endl;
                }
                else
                {
                    const std::string luaSshScript =
                        "local connected = sshManager:Connect(\"127.0.0.1\", 22, 1500)\n"
                        "local output = \"\"\n"
                        "if connected then\n"
                        "    sshManager:AuthenticatePassword(\"" + envUser + "\", \"" + envPassword + "\")\n"
                        "    output = sshManager:ExecuteCommand(\"echo cryptoapi-dllscript-ssh-test\")\n"
                        "    sshManager:Disconnect()\n"
                        "end\n"
                        "ok = connected and (#output > 0)\n";

                    try
                    {
                        CryptoApiNS::CLuaScriptEngineSol luaEngine;
                        luaEngine.SetDllSshManager(&scriptSshManager);
                        luaEngine.RunString(luaSshScript);
                        std::cout << "DLL-hosted scripting SSH (sol2): " << (luaEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                    }
                    catch (const std::exception& ex)
                    {
                        std::cout << "DLL-hosted scripting SSH (sol2): FAILED exception " << ex.what() << std::endl;
                    }

                    try
                    {
                        CryptoApiNS::CLuaScriptEngineLuaBridge luaBridgeEngine;
                        luaBridgeEngine.SetDllSshManager(&scriptSshManager);
                        luaBridgeEngine.RunString(luaSshScript);
                        std::cout << "DLL-hosted scripting SSH (LuaBridge3): " << (luaBridgeEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                    }
                    catch (const std::exception& ex)
                    {
                        std::cout << "DLL-hosted scripting SSH (LuaBridge3): FAILED exception " << ex.what() << std::endl;
                    }

                    try
                    {
                        CryptoApiNS::CLuaScriptEngineLuaBridgeLegacy luaBridgeLegacyEngine;
                        luaBridgeLegacyEngine.SetDllSshManager(&scriptSshManager);
                        luaBridgeLegacyEngine.RunString(luaSshScript);
                        std::cout << "DLL-hosted scripting SSH (LuaBridge 2.10): " << (luaBridgeLegacyEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                    }
                    catch (const std::exception& ex)
                    {
                        std::cout << "DLL-hosted scripting SSH (LuaBridge 2.10): FAILED exception " << ex.what() << std::endl;
                    }

                    const std::string chaiSshScript =
                        "var connected = sshManager.Connect(\"127.0.0.1\", 22, 1500);\n"
                        "var output = \"\";\n"
                        "if (connected) {\n"
                        "    sshManager.AuthenticatePassword(\"" + envUser + "\", \"" + envPassword + "\");\n"
                        "    output = sshManager.ExecuteCommand(\"echo cryptoapi-dllscript-ssh-test\");\n"
                        "    sshManager.Disconnect();\n"
                        "}\n"
                        "global ok = connected && (output.size() > 0);\n";

                    try
                    {
                        CryptoApiNS::CChaiScriptEngine chaiEngine;
                        chaiEngine.SetDllSshManager(&scriptSshManager);
                        chaiEngine.RunString(chaiSshScript);
                        std::cout << "DLL-hosted scripting SSH (ChaiScript): " << (chaiEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                    }
                    catch (const std::exception& ex)
                    {
                        std::cout << "DLL-hosted scripting SSH (ChaiScript): FAILED exception " << ex.what() << std::endl;
                    }

                    const std::string pythonSshScript =
                        "connected = sshManager.Connect(\"127.0.0.1\", 22, 1500)\n"
                        "output = \"\"\n"
                        "if connected:\n"
                        "    sshManager.AuthenticatePassword(\"" + envUser + "\", \"" + envPassword + "\")\n"
                        "    output = sshManager.ExecuteCommand(\"echo cryptoapi-dllscript-ssh-test\")\n"
                        "    sshManager.Disconnect()\n"
                        "ok = connected and (len(output) > 0)\n";

                    try
                    {
                        CryptoApiNS::CPythonScriptEngine pythonEngine;
                        pythonEngine.SetDllSshManager(&scriptSshManager);
                        pythonEngine.RunString(pythonSshScript);
                        std::cout << "DLL-hosted scripting SSH (Python): " << (pythonEngine.GetGlobalBool("ok") ? "PASSED" : "FAILED") << std::endl;
                    }
                    catch (const std::exception& ex)
                    {
                        std::cout << "DLL-hosted scripting SSH (Python): FAILED exception " << ex.what() << std::endl;
                    }
                }
            }

            if (pScriptSshManager)
            {
                pCryptoApiDllLoader->DestroySshManagerObject(pScriptSshManager);
            }
        }

        delete pCryptoApiDllLoader;
    }
    catch (...)
    {

    }

    return 0;
}


// Real Unicode command-line args (excludes argv[0]), converted to UTF-8 -- same reasoning as
// AppBuilder/Main.cpp's own identical helper.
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

int runCliActionHash(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::ICryptoApi* pCryptoApi)
{
    const std::string input = parser.GetString("input", "");

    unsigned char digest[64];
    int digestSize = 0;
    const int status = pCryptoApi->ComputeHashString( input.c_str(), static_cast<int>(input.size()),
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

int runCliActionEncryptString(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::ICryptoApi* pCryptoApi)
{
    const std::string password = parser.GetString("password", "");
    const std::string input = parser.GetString("input", "");

    unsigned char cipherBuffer[8192];
    int cipherSize = 0;
    const int status = pCryptoApi->EncryptString( password.c_str(), static_cast<int>(password.size()),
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

int runCliActionDecryptString(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::ICryptoApi* pCryptoApi)
{
    const std::string password = parser.GetString("password", "");
    const std::string input = parser.GetString("input", "");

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
    const int status = pCryptoApi->DecryptString( password.c_str(), static_cast<int>(password.size()),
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

int runCliActionPgpRoundtrip(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngine* pPgpEngine)
{
    const std::string userId = parser.GetString("userid", "CLI Test <cli-test@example.com>");
    const std::string password = parser.GetString("password", "");
    const std::string message = parser.GetString("message", "");

    int status = pPgpEngine->GenerateKeyPair( userId.c_str(), static_cast<int>(userId.size()),
                                              password.c_str(), static_cast<int>(password.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "GenerateKeyPair failed, status=" << status << std::endl;
        return 1;
    }

    char pubKeyArmored[16384];
    int pubKeySize = 0;
    status = pPgpEngine->ExportPublicKeyArmored(sizeof(pubKeyArmored), pubKeyArmored, &pubKeySize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExportPublicKeyArmored failed, status=" << status << std::endl;
        return 1;
    }

    status = pPgpEngine->ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(pubKeyArmored), pubKeySize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ImportPeerPublicKey failed, status=" << status << std::endl;
        return 1;
    }

    char encryptedArmored[16384];
    int encryptedSize = 0;
    status = pPgpEngine->EncryptStringArmored( message.c_str(), static_cast<int>(message.size()),
                                               sizeof(encryptedArmored), encryptedArmored, &encryptedSize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "EncryptStringArmored failed, status=" << status << std::endl;
        return 1;
    }

    unsigned char decryptedBuffer[16384];
    int decryptedSize = 0;
    status = pPgpEngine->DecryptStringArmored( password.c_str(), static_cast<int>(password.size()),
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

// gpg.exe-style discrete PGP commands, DLL-hosted variant -- same action set/semantics as
// AppBuilder/Main.cpp's own copy of these 8 functions (see its own header comment for the full
// rationale), dispatching through IPgpEngineWrapper* obtained via CCryptoApiDllLoader instead of an
// in-process CPgpEngineWrapper. pgpKeyHomeDefault/setUpPgpWrapper below mirror AppBuilder's exactly.
const char* pgpKeyHomeDefault = ".\\pgp-keyhome";

bool setUpPgpWrapper(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper, std::string& keyHomeOut)
{
    keyHomeOut = parser.GetString("keyhome", pgpKeyHomeDefault);
    if (pWrapper->SetHomeDir(keyHomeOut.c_str(), static_cast<int>(keyHomeOut.size())) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SetHomeDir(" << keyHomeOut << ") failed" << std::endl;
        return false;
    }
    if (!pWrapper->IsGnuPgAvailable())
    {
        std::cerr << "GnuPG (gpg.exe) not found on this machine -- pgp-* actions need a real, "
                     "locally installed GnuPG/Gpg4win" << std::endl;
        return false;
    }
    const std::string cipher = parser.GetString("cipher", "");
    if (!cipher.empty() && pWrapper->SetCipherPreference(cipher.c_str(), static_cast<int>(cipher.size())) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SetCipherPreference(" << cipher << ") failed" << std::endl;
        return false;
    }
    return true;
}
// -----------------------------------------------------------------------------

int runCliActionPgpCheck(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    const std::string keyHome = parser.GetString("keyhome", pgpKeyHomeDefault);
    if (pWrapper->SetHomeDir(keyHome.c_str(), static_cast<int>(keyHome.size())) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SetHomeDir(" << keyHome << ") failed" << std::endl;
        return 1;
    }
    const bool available = pWrapper->IsGnuPgAvailable();
    std::cout << (available ? "GnuPG available: yes" : "GnuPG available: no") << std::endl;
    return available ? 0 : 6;
}
// -----------------------------------------------------------------------------

int runCliActionPgpGenKey(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }

    const std::string userId = parser.GetString("userid", "CLI Test <cli-test@example.com>");
    const std::string password = parser.GetString("password", "");
    const int status = pWrapper->GenerateKeyPair( userId.c_str(), static_cast<int>(userId.size()),
                                                  password.c_str(), static_cast<int>(password.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "GenerateKeyPair failed, status=" << status << std::endl;
        return 1;
    }

    char keyId[32];
    pWrapper->GetKeyId(keyId, sizeof(keyId));
    std::cout << "OK, key id: " << keyId << " (keyhome: " << keyHome << ")" << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpListKeys(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }

    char listing[16384];
    int listingSize = 0;
    const int status = pWrapper->GetKeyringListing(sizeof(listing), listing, &listingSize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "GetKeyringListing failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(listing, static_cast<std::size_t>(listingSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpExportKey(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }

    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- no (or more than one) identity in keyhome " << keyHome << std::endl;
        return 1;
    }

    char armored[16384];
    int armoredSize = 0;
    const int status = pWrapper->ExportPublicKeyArmored(sizeof(armored), armored, &armoredSize);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExportPublicKeyArmored failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(armored, static_cast<std::size_t>(armoredSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpFingerprint(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }

    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- no (or more than one) identity in keyhome " << keyHome << std::endl;
        return 1;
    }

    char fingerprint[64];
    const int status = pWrapper->GetKeyFingerprint(fingerprint, sizeof(fingerprint));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "GetKeyFingerprint failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << fingerprint << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpListPackets(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }

    const std::string input = parser.GetString("input", "");
    char listing[16384];
    int listingSize = 0;
    const int status = pWrapper->GetPacketListing( reinterpret_cast<const unsigned char*>(input.c_str()), static_cast<int>(input.size()),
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

int runCliActionPgpSendKey(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }
    const std::string keyserver = parser.GetString("keyserver", "hkps://keys.openpgp.org");
    const int status = pWrapper->SendKey(keyserver.c_str(), static_cast<int>(keyserver.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SendKey failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, sent to " << keyserver << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpReceiveKey(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    const std::string keyserver = parser.GetString("keyserver", "hkps://keys.openpgp.org");
    const std::string keyId = parser.GetString("keyid", "");
    const int status = pWrapper->ReceiveKey( keyserver.c_str(), static_cast<int>(keyserver.size()),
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

int runCliActionPgpSearchKey(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    const std::string query = parser.GetString("query", "");
    if (query.empty())
    {
        std::cerr << "pgp-search-key requires -query TEXT" << std::endl;
        return 1;
    }
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    const std::string keyserver = parser.GetString("keyserver", "hkps://keys.openpgp.org");
    std::vector<char> results(4096);
    int length = 0;
    auto search = [&]()
    {
        return pWrapper->SearchKeys(keyserver.c_str(), static_cast<int>(keyserver.size()),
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

int runCliActionPgpRefreshKeys(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    const std::string keyserver = parser.GetString("keyserver", "hkps://keys.openpgp.org");
    const int status = pWrapper->RefreshKeys(keyserver.c_str(), static_cast<int>(keyserver.size()));
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "RefreshKeys failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, refreshed from " << keyserver << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionPgpEncrypt(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    char armoredPub[16384];
    int armoredPubSize = 0;
    if (pWrapper->ExportPublicKeyArmored(sizeof(armoredPub), armoredPub, &armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExportPublicKeyArmored failed" << std::endl;
        return 1;
    }
    if (pWrapper->ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(armoredPub), armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ImportPeerPublicKey(self) failed" << std::endl;
        return 1;
    }

    const std::string input = parser.GetString("input", "");
    char encrypted[16384];
    int encryptedSize = 0;
    const int status = pWrapper->EncryptStringArmored( input.c_str(), static_cast<int>(input.size()),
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

int runCliActionPgpSignEncrypt(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    char armoredPub[16384];
    int armoredPubSize = 0;
    if (pWrapper->ExportPublicKeyArmored(sizeof(armoredPub), armoredPub, &armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExportPublicKeyArmored failed" << std::endl;
        return 1;
    }
    if (pWrapper->ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(armoredPub), armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ImportPeerPublicKey(self) failed" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string input = parser.GetString("input", "");
    char encrypted[16384];
    int encryptedSize = 0;
    const int status = pWrapper->EncryptAndSignStringArmored( password.c_str(), static_cast<int>(password.size()),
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

int runCliActionPgpDecrypt(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string input = parser.GetString("input", "");
    unsigned char plainBuffer[16384];
    int plainSize = 0;
    const int status = pWrapper->DecryptStringArmored( password.c_str(), static_cast<int>(password.size()),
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

int runCliActionPgpDecryptVerify(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    char armoredPub[16384];
    int armoredPubSize = 0;
    if (pWrapper->ExportPublicKeyArmored(sizeof(armoredPub), armoredPub, &armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExportPublicKeyArmored failed" << std::endl;
        return 1;
    }
    if (pWrapper->ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(armoredPub), armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ImportPeerPublicKey(self) failed" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string input = parser.GetString("input", "");
    unsigned char plainBuffer[16384];
    int plainSize = 0;
    bool isSignatureValid = false;
    const int status = pWrapper->DecryptAndVerifyStringArmored( password.c_str(), static_cast<int>(password.size()),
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

int runCliActionPgpSign(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string input = parser.GetString("input", "");
    char clearSigned[16384];
    int clearSignedSize = 0;
    const int status = pWrapper->ClearSignString( password.c_str(), static_cast<int>(password.size()),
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

int runCliActionPgpVerify(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    char armoredPub[16384];
    int armoredPubSize = 0;
    if (pWrapper->ExportPublicKeyArmored(sizeof(armoredPub), armoredPub, &armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ExportPublicKeyArmored failed" << std::endl;
        return 1;
    }
    if (pWrapper->ImportPeerPublicKey(reinterpret_cast<const unsigned char*>(armoredPub), armoredPubSize) != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "ImportPeerPublicKey(self) failed" << std::endl;
        return 1;
    }

    const std::string input = parser.GetString("input", "");
    bool isValid = false;
    const int status = pWrapper->VerifyClearSignedString(input.c_str(), static_cast<int>(input.size()), &isValid);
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
// DLL-hosted variant -- same action set/semantics as AppBuilder/Main.cpp's own copy of these 7
// functions, dispatching through IPgpEngineWrapper* instead of an in-process CPgpEngineWrapper.

int runCliActionPgpAddUid(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string userId = parser.GetString("userid", "");
    const bool makePrimary = parser.HasFlag("makeprimary");
    const int status = pWrapper->AddUserId( password.c_str(), static_cast<int>(password.size()),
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

int runCliActionPgpRevokeUid(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string userId = parser.GetString("userid", "");
    const int status = pWrapper->RevokeUserId( password.c_str(), static_cast<int>(password.size()),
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

int runCliActionPgpSetPrimaryUid(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string userId = parser.GetString("userid", "");
    const int status = pWrapper->SetPrimaryUserId( password.c_str(), static_cast<int>(password.size()),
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

int runCliActionPgpAddKey(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const std::string usage = parser.GetString("usage", "encrypt");
    const unsigned int expirationSeconds = static_cast<unsigned int>(parser.GetInt("expire", 0));
    const int status = pWrapper->AddSubkey( password.c_str(), static_cast<int>(password.size()),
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

int runCliActionPgpSetExpire(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string password = parser.GetString("password", "");
    const unsigned int expirationSeconds = static_cast<unsigned int>(parser.GetInt("expire", 0));
    const std::string subkeyFpr = parser.GetString("subkeyfpr", "");
    const int status = pWrapper->SetKeyExpiration( password.c_str(), static_cast<int>(password.size()), expirationSeconds,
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

int runCliActionPgpChangePassword(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string oldPassword = parser.GetString("password", "");
    const std::string newPassword = parser.GetString("newpassword", "");
    const int status = pWrapper->ChangePassword( oldPassword.c_str(), static_cast<int>(oldPassword.size()),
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

int runCliActionPgpSetKeyDisabled(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::IPgpEngineWrapper* pWrapper)
{
    std::string keyHome;
    if (!setUpPgpWrapper(parser, pWrapper, keyHome))
    {
        return 6;
    }
    if (pWrapper->LoadOwnIdentity() != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "LoadOwnIdentity failed -- run pgp-gen-key on this keyhome first" << std::endl;
        return 1;
    }

    const std::string disabledStr = parser.GetString("disabled", "true");
    const bool disabled = (disabledStr == "true" || disabledStr == "1" || disabledStr == "yes");
    const int status = pWrapper->SetKeyDisabled(disabled);
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SetKeyDisabled failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, key disabled=" << (disabled ? "true" : "false") << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

// SSH (CSshManager, libssh2-backed, Plan.md §27 v1 scope), DLL-hosted variant -- same shape as
// AppBuilder/Main.cpp's own copy of these functions, dispatching through ISshManager* obtained via
// CCryptoApiDllLoader instead of an in-process CSshManager. Each action is a single bundled
// connect -> (optional authenticate) -> operate -> disconnect call, since a session cannot persist
// across separate CLI invocations the way a pgp-* keyhome does.

bool setUpSshConnection(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::ISshManager* pSshManager, const bool authenticate)
{
    const std::string host = parser.GetString("host", "");
    if (host.empty())
    {
        std::cerr << "-host is required" << std::endl;
        return false;
    }
    const unsigned short port = static_cast<unsigned short>(parser.GetInt("port", 22));
    const unsigned int timeoutMs = static_cast<unsigned int>(parser.GetInt("timeout", 10000));
    const int connectStatus = pSshManager->Connect(host.c_str(), static_cast<int>(host.size()), port, timeoutMs);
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
        authStatus = pSshManager->AuthenticatePublicKey( user.c_str(), static_cast<int>(user.size()),
                                                        pubKeyFile.empty() ? nullptr : pubKeyFile.c_str(), static_cast<int>(pubKeyFile.size()),
                                                        keyFile.c_str(), static_cast<int>(keyFile.size()),
                                                        passphrase.empty() ? nullptr : passphrase.c_str(), static_cast<int>(passphrase.size()));
    }
    else if (!password.empty())
    {
        authStatus = pSshManager->AuthenticatePassword(user.c_str(), static_cast<int>(user.size()), password.c_str(), static_cast<int>(password.size()));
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

int runCliActionSshFingerprint(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::ISshManager* pSshManager)
{
    if (!setUpSshConnection(parser, pSshManager, false))
    {
        return 6;
    }
    char fingerprintBuffer[128];
    int fingerprintSize = 0;
    const int status = pSshManager->GetHostKeyFingerprint(sizeof(fingerprintBuffer), fingerprintBuffer, &fingerprintSize);
    pSshManager->Disconnect();
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "GetHostKeyFingerprint failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << std::string(fingerprintBuffer, static_cast<std::size_t>(fingerprintSize)) << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionSshExec(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::ISshManager* pSshManager)
{
    if (!setUpSshConnection(parser, pSshManager, true))
    {
        return 6;
    }
    const std::string command = parser.GetString("command", "");
    char stdoutBuffer[16384];
    int stdoutSize = 0;
    char stderrBuffer[16384];
    int stderrSize = 0;
    int exitStatus = -1;
    const int status = pSshManager->ExecuteCommand( command.c_str(), static_cast<int>(command.size()),
                                                   sizeof(stdoutBuffer), stdoutBuffer, &stdoutSize,
                                                   sizeof(stderrBuffer), stderrBuffer, &stderrSize, &exitStatus);
    pSshManager->Disconnect();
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

int runCliActionSshUpload(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::ISshManager* pSshManager)
{
    if (!setUpSshConnection(parser, pSshManager, true))
    {
        return 6;
    }
    const std::string localPath = parser.GetString("local", "");
    const std::string remotePath = parser.GetString("remote", "");
    const int status = pSshManager->SftpUploadFile( localPath.c_str(), static_cast<int>(localPath.size()),
                                                   remotePath.c_str(), static_cast<int>(remotePath.size()));
    pSshManager->Disconnect();
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SftpUploadFile failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, uploaded " << localPath << " -> " << remotePath << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

int runCliActionSshDownload(const CryptoApiNS::CCommandLineParser& parser, CryptoApiNS::ISshManager* pSshManager)
{
    if (!setUpSshConnection(parser, pSshManager, true))
    {
        return 6;
    }
    const std::string remotePath = parser.GetString("remote", "");
    const std::string localPath = parser.GetString("local", "");
    const int status = pSshManager->SftpDownloadFile( remotePath.c_str(), static_cast<int>(remotePath.size()),
                                                     localPath.c_str(), static_cast<int>(localPath.size()));
    pSshManager->Disconnect();
    if (status != CryptoApiNS::NO_ERROR)
    {
        std::cerr << "SftpDownloadFile failed, status=" << status << std::endl;
        return 1;
    }
    std::cout << "OK, downloaded " << remotePath << " -> " << localPath << std::endl;
    return 0;
}
// -----------------------------------------------------------------------------

// Defined at the bottom of this file (it's the exact sequence main() always ran unconditionally
// before the CLI existed -- DLL load, native ICryptoApiTester suite, all 5 script engines' own
// demo/test suites). Forward-declared here so runCliMode's "run-tests" action can reach it without
// reordering that huge block.
int runAllTests();
// -----------------------------------------------------------------------------

// gpg.exe-style self-documentation ("gpg --dump-options"/"gpg --help") -- unlike the error path
// below (which only lists bare action NAMES), this also shows each action's expected arguments, so
// it doubles as this CLI's own usage reference. No DLL needed, same reasoning as "run-tests" below.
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
        "PGP (IPgpEngine, DLL uzerinden, tek process icinde bundled demo):\n"
        "  pgp-roundtrip           [-userid ID] -password X -message TEXT\n"
        "\n"
        "PGP (IPgpEngineWrapper, DLL uzerinden, gpg.exe benzeri, kalici -keyhome ile ayri invocation'lar arasi):\n"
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
        "PGP 4a -- multi-UID/multi-subkey (gpg --edit-key adduid/deluid/addkey/expire/primary/passwd parity, IPgpEngineWrapper):\n"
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
        "SSH (ISshManager, DLL uzerinden, libssh2 tabanli, Plan.md §27 v1 kapsami -- her aksiyon kendi icinde connect+auth+islem+disconnect yapan tek bir bagli cagri, kalici bir keyhome kavrami yok):\n"
        "  ssh-fingerprint         -host HOST [-port PORT=22] [-timeout MS=10000]\n"
        "  ssh-exec                -host HOST [-port PORT=22] -user USER (-password X | -keyfile YOL [-pubkeyfile YOL] [-passphrase X]) -command \"komut\" [-timeout MS]\n"
        "  ssh-upload               -host HOST [-port PORT=22] -user USER (-password X | -keyfile YOL [...]) -local YOL -remote YOL [-timeout MS]\n"
        "  ssh-download             -host HOST [-port PORT=22] -user USER (-password X | -keyfile YOL [...]) -remote YOL -local YOL [-timeout MS]\n";
    return 0;
}
// -----------------------------------------------------------------------------

// Loads CryptoAPI.dll just long enough to dispatch one CLI action, then unloads -- entirely
// separate from the huge script-engine/test-suite flow below, gated purely on argc (see main()).
int runCliMode(const CryptoApiNS::CCommandLineParser& parser)
{
    const std::string action = parser.GetString("action", "");
    if (action == "run-tests")
    {
        return runAllTests();
    }
    if (action == "list-actions")
    {
        return runCliActionListActions();
    }

    CryptoApiNS::CCryptoApiDllLoader dllLoader;
    dllLoader.SetFileName("DllBuilder.dll");
    if (!dllLoader.LoadLibrary() || !dllLoader.IsLoaded())
    {
        std::cerr << "Failed to load DllBuilder.dll" << std::endl;
        return 3;
    }

    int result = 2;

    if (action == "version")
    {
        CryptoApiNS::ICryptoApi* pCryptoApi = dllLoader.GetCryptoApiObject();
        if (pCryptoApi != nullptr)
        {
            std::cout << pCryptoApi->GetVersion() << std::endl;
            dllLoader.DestroyCryptoApiObject(pCryptoApi);
            result = 0;
        }
    }
    else if (action == "hash" || action == "encrypt-string" || action == "decrypt-string")
    {
        CryptoApiNS::ICryptoApi* pCryptoApi = dllLoader.GetCryptoApiObject();
        if (pCryptoApi != nullptr)
        {
            if (action == "hash") { result = runCliActionHash(parser, pCryptoApi); }
            else if (action == "encrypt-string") { result = runCliActionEncryptString(parser, pCryptoApi); }
            else { result = runCliActionDecryptString(parser, pCryptoApi); }
            dllLoader.DestroyCryptoApiObject(pCryptoApi);
        }
    }
    else if (action == "pgp-roundtrip")
    {
        CryptoApiNS::IPgpEngine* pPgpEngine = dllLoader.GetPgpEngineObject();
        if (pPgpEngine != nullptr)
        {
            result = runCliActionPgpRoundtrip(parser, pPgpEngine);
            dllLoader.DestroyPgpEngineObject(pPgpEngine);
        }
    }
    else if (action == "pgp-check" || action == "pgp-gen-key" || action == "pgp-list-keys" ||
             action == "pgp-export-key" || action == "pgp-fingerprint" || action == "pgp-list-packets" ||
             action == "pgp-send-key" || action == "pgp-search-key" || action == "pgp-recv-key" || action == "pgp-refresh-keys" ||
             action == "pgp-encrypt" || action == "pgp-decrypt" || action == "pgp-sign" ||
             action == "pgp-verify" || action == "pgp-sign-encrypt" || action == "pgp-decrypt-verify" ||
             action == "pgp-add-uid" || action == "pgp-revoke-uid" || action == "pgp-set-primary-uid" ||
             action == "pgp-add-key" || action == "pgp-set-expire" || action == "pgp-change-password" ||
             action == "pgp-set-key-disabled")
    {
        CryptoApiNS::IPgpEngineWrapper* pWrapper = dllLoader.GetPgpEngineWrapperObject();
        if (pWrapper != nullptr)
        {
            if (action == "pgp-check") { result = runCliActionPgpCheck(parser, pWrapper); }
            else if (action == "pgp-gen-key") { result = runCliActionPgpGenKey(parser, pWrapper); }
            else if (action == "pgp-list-keys") { result = runCliActionPgpListKeys(parser, pWrapper); }
            else if (action == "pgp-export-key") { result = runCliActionPgpExportKey(parser, pWrapper); }
            else if (action == "pgp-fingerprint") { result = runCliActionPgpFingerprint(parser, pWrapper); }
            else if (action == "pgp-list-packets") { result = runCliActionPgpListPackets(parser, pWrapper); }
            else if (action == "pgp-send-key") { result = runCliActionPgpSendKey(parser, pWrapper); }
            else if (action == "pgp-search-key") { result = runCliActionPgpSearchKey(parser, pWrapper); }
            else if (action == "pgp-recv-key") { result = runCliActionPgpReceiveKey(parser, pWrapper); }
            else if (action == "pgp-refresh-keys") { result = runCliActionPgpRefreshKeys(parser, pWrapper); }
            else if (action == "pgp-encrypt") { result = runCliActionPgpEncrypt(parser, pWrapper); }
            else if (action == "pgp-decrypt") { result = runCliActionPgpDecrypt(parser, pWrapper); }
            else if (action == "pgp-sign") { result = runCliActionPgpSign(parser, pWrapper); }
            else if (action == "pgp-verify") { result = runCliActionPgpVerify(parser, pWrapper); }
            else if (action == "pgp-sign-encrypt") { result = runCliActionPgpSignEncrypt(parser, pWrapper); }
            else if (action == "pgp-decrypt-verify") { result = runCliActionPgpDecryptVerify(parser, pWrapper); }
            else if (action == "pgp-add-uid") { result = runCliActionPgpAddUid(parser, pWrapper); }
            else if (action == "pgp-revoke-uid") { result = runCliActionPgpRevokeUid(parser, pWrapper); }
            else if (action == "pgp-set-primary-uid") { result = runCliActionPgpSetPrimaryUid(parser, pWrapper); }
            else if (action == "pgp-add-key") { result = runCliActionPgpAddKey(parser, pWrapper); }
            else if (action == "pgp-set-expire") { result = runCliActionPgpSetExpire(parser, pWrapper); }
            else if (action == "pgp-change-password") { result = runCliActionPgpChangePassword(parser, pWrapper); }
            else { result = runCliActionPgpSetKeyDisabled(parser, pWrapper); }
            dllLoader.DestroyPgpEngineWrapperObject(pWrapper);
        }
    }
    else if (action == "ssh-fingerprint" || action == "ssh-exec" || action == "ssh-upload" || action == "ssh-download")
    {
        CryptoApiNS::ISshManager* pSshManager = dllLoader.GetSshManagerObject();
        if (pSshManager != nullptr)
        {
            if (action == "ssh-fingerprint") { result = runCliActionSshFingerprint(parser, pSshManager); }
            else if (action == "ssh-exec") { result = runCliActionSshExec(parser, pSshManager); }
            else if (action == "ssh-upload") { result = runCliActionSshUpload(parser, pSshManager); }
            else { result = runCliActionSshDownload(parser, pSshManager); }
            dllLoader.DestroySshManagerObject(pSshManager);
        }
    }
    else
    {
        std::cerr << "Unknown or missing -action. Supported actions: version, hash, encrypt-string, "
                     "decrypt-string, pgp-roundtrip, pgp-check, pgp-gen-key, pgp-list-keys, "
                     "pgp-export-key, pgp-fingerprint, pgp-list-packets, pgp-send-key, pgp-search-key, pgp-recv-key, "
                     "pgp-refresh-keys, pgp-encrypt, pgp-decrypt, pgp-sign, pgp-verify, "
                     "pgp-sign-encrypt, pgp-decrypt-verify, pgp-add-uid, pgp-revoke-uid, "
                     "pgp-set-primary-uid, pgp-add-key, pgp-set-expire, pgp-change-password, "
                     "pgp-set-key-disabled, ssh-fingerprint, ssh-exec, ssh-upload, ssh-download, "
                     "run-tests, list-actions (run -action "
                     "list-actions for full usage)" << std::endl;
    }

    dllLoader.UnloadLibrary();
    return result;
}
// -----------------------------------------------------------------------------


int main()
{
    const std::vector<std::string> cliArgs = getUtf8CommandLineArgs();
    if (!cliArgs.empty())
    {
        CryptoApiNS::CCommandLineParser parser;
        parser.Parse(cliArgs);
        return runCliMode(parser);
    }

    return runAllTests();
}
