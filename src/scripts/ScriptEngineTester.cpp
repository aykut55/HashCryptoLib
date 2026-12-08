#include "ScriptEngineTester.h"
#include "Definitions/Definitions.h"
#include "LuaScript/LuaScriptEngineSol.h"
#include "LuaScript/LuaScriptEngineLuaBridge.h"
#include "LuaScript/LuaScriptEngineLuaBridgeLegacy.h"
// ChaiScriptEngine.h pulls in <chaiscript/chaiscript.hpp>, which transitively includes
// <Windows.h> without NOMINMAX -- same root cause as Ssh/SshManager.cpp's and
// ChaiScriptEngine.cpp's own fix. Must be defined before this is the first thing in this TU to
// touch Windows.h.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "ChaiScript/ChaiScriptEngine.h"
#ifdef NO_ERROR
#undef NO_ERROR
#endif
#include "PythonScript/PythonScriptEngine.h"
#include "ScriptSshManager.h"

#include <cstdio>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <iostream>
#include <vector>

namespace CryptoApiNS
{

namespace
{

// Shared by every RunXxxScriptProgressCallbackTest below: a fixed-size, fixed-content input file
// (kProgressCallbackTestFileSize bytes -- FILE_CHUNK_SIZE, CryptoApi.cpp, is currently 1024 bytes,
// so this guarantees several chunks/progress calls, not just one) that CScriptCryptoApi's
// EncryptFileWithProgress then encrypts, letting each engine's own script-defined onProgress
// function observe every chunk boundary.
const int kProgressCallbackTestFileSize = 5120;

bool WriteProgressCallbackTestFile(const char* path)
{
    std::ofstream fileStream(path, std::ios::binary);
    if (!fileStream)
    {
        return false;
    }

    const std::vector<unsigned char> data(static_cast<std::size_t>(kProgressCallbackTestFileSize), static_cast<unsigned char>('A'));
    fileStream.write(reinterpret_cast<const char*>(&data[0]), static_cast<std::streamsize>(data.size()));
    return static_cast<bool>(fileStream);
}
// -----------------------------------------------------------------------------

} // namespace

CScriptEngineTester::~CScriptEngineTester()
{
}
// -----------------------------------------------------------------------------

CScriptEngineTester::CScriptEngineTester()
{
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptHashTest(void)
{
    try
    {
        CLuaScriptEngineSol luaEngine;
        const char* script =
            "local api = CryptoApi.new()\n"
            "local digestA = api:ComputeHashString(\"The quick brown fox jumps over the lazy dog\")\n"
            "local digestB = api:ComputeHashString(\"The quick brown fox jumps over the lazy dog\")\n"
            "ok = (#digestA == api:GetHashSize()) and (#digestA == #digestB)\n"
            "for i = 1, #digestA do\n"
            "    if digestA[i] ~= digestB[i] then ok = false end\n"
            "end\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaScriptHashTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptHashTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaScriptHashTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaScriptHashTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptEncryptDecryptTest(void)
{
    try
    {
        CLuaScriptEngineSol luaEngine;
        const char* script =
            "local api = CryptoApi.new()\n"
            "local password = \"s3cr3t-lua-password\"\n"
            "local plaintext = \"Hello from Lua via sol2!\"\n"
            "local ciphertext = api:EncryptString(password, plaintext)\n"
            "local decrypted = api:DecryptString(password, ciphertext)\n"
            "ok = (decrypted == plaintext)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaScriptEncryptDecryptTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptEncryptDecryptTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaScriptEncryptDecryptTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaScriptEncryptDecryptTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptAsymmetricTest(void)
{
    try
    {
        CLuaScriptEngineSol luaEngine;
        const char* script =
            "local api = CryptoApi.new()\n"
            "api:GenerateAsymmetricKeyPair()\n"
            "local plaintext = \"RSA round trip via Lua\"\n"
            "local inputBytes = ToBytes(plaintext)\n"
            "local ciphertext = api:EncryptWithPublicKey(inputBytes)\n"
            "local decryptedBytes = api:DecryptWithPrivateKey(ciphertext)\n"
            "local chars = {}\n"
            "for i = 1, #decryptedBytes do chars[i] = string.char(decryptedBytes[i]) end\n"
            "ok = (table.concat(chars) == plaintext) and (#ciphertext == api:GetAsymmetricCiphertextSize())\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaScriptAsymmetricTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptAsymmetricTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaScriptAsymmetricTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaScriptAsymmetricTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptSignatureTest(void)
{
    try
    {
        CLuaScriptEngineSol luaEngine;
        const char* script =
            "local api = CryptoApi.new()\n"
            "api:GenerateSignatureKeyPair()\n"
            "local message = \"Sign this message from Lua\"\n"
            "local inputBytes = ToBytes(message)\n"
            "local signature = api:SignBuffer(inputBytes)\n"
            "ok = api:VerifyBuffer(inputBytes, signature) and (#signature == api:GetSignatureSize())\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaScriptSignatureTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptSignatureTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaScriptSignatureTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaScriptSignatureTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptKeyAgreementTest(void)
{
    try
    {
        CLuaScriptEngineSol luaEngine;
        const char* script =
            "local alice = CryptoApi.new()\n"
            "local bob = CryptoApi.new()\n"
            "alice:GenerateKeyAgreementKeyPair()\n"
            "bob:GenerateKeyAgreementKeyPair()\n"
            "local alicePublic = alice:ExportKeyAgreementPublicKey()\n"
            "local bobPublic = bob:ExportKeyAgreementPublicKey()\n"
            "local aliceSecret = alice:DeriveSharedSecret(bobPublic)\n"
            "local bobSecret = bob:DeriveSharedSecret(alicePublic)\n"
            "ok = (#aliceSecret == #bobSecret) and (#aliceSecret == alice:GetSharedSecretSize())\n"
            "for i = 1, #aliceSecret do\n"
            "    if aliceSecret[i] ~= bobSecret[i] then ok = false end\n"
            "end\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaScriptKeyAgreementTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptKeyAgreementTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaScriptKeyAgreementTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaScriptKeyAgreementTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptRandomTest(void)
{
    try
    {
        CLuaScriptEngineSol luaEngine;
        const char* script =
            "local api = CryptoApi.new()\n"
            "local randomBytes = api:GenerateRandomBytes(32)\n"
            "ok = (#randomBytes == 32)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaScriptRandomTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptRandomTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaScriptRandomTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaScriptRandomTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptPgpKeyGenerationTest(void)
{
    try
    {
        CLuaScriptEngineSol luaEngine;
        const char* script =
            "local pgp = PgpEngine.new()\n"
            "pgp:GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-lua-pw\")\n"
            "local keyId = pgp:GetKeyId()\n"
            "ok = (#keyId == 16)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaScriptPgpKeyGenerationTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptPgpKeyGenerationTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaScriptPgpKeyGenerationTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaScriptPgpKeyGenerationTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptPgpEncryptDecryptTest(void)
{
    try
    {
        CLuaScriptEngineSol luaEngine;
        const char* script =
            "local alice = PgpEngine.new()\n"
            "local bob = PgpEngine.new()\n"
            "alice:GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-lua-pw\")\n"
            "bob:GenerateKeyPair(\"Bob <bob@example.com>\", \"bob-lua-pw\")\n"
            "alice:ImportPeerPublicKey(bob:ExportPublicKeyArmored())\n"
            "bob:ImportPeerPublicKey(alice:ExportPublicKeyArmored())\n"
            "local plaintext = \"Hello Bob, this message was encrypted entirely from Lua.\"\n"
            "local ciphertext = alice:EncryptStringArmored(plaintext)\n"
            "local decryptedBytes = bob:DecryptStringArmored(\"bob-lua-pw\", ciphertext)\n"
            "local chars = {}\n"
            "for i = 1, #decryptedBytes do chars[i] = string.char(decryptedBytes[i]) end\n"
            "ok = (table.concat(chars) == plaintext)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaScriptPgpEncryptDecryptTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptPgpEncryptDecryptTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaScriptPgpEncryptDecryptTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaScriptPgpEncryptDecryptTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptPgpSignVerifyTest(void)
{
    try
    {
        CLuaScriptEngineSol luaEngine;
        const char* script =
            "local alice = PgpEngine.new()\n"
            "local bob = PgpEngine.new()\n"
            "alice:GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-lua-pw\")\n"
            "bob:GenerateKeyPair(\"Bob <bob@example.com>\", \"bob-lua-pw\")\n"
            "bob:ImportPeerPublicKey(alice:ExportPublicKeyArmored())\n"
            "local message = \"This clear-signed message comes from Lua.\"\n"
            "local signed = alice:ClearSignString(\"alice-lua-pw\", message)\n"
            "ok = bob:VerifyClearSignedString(signed)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaScriptPgpSignVerifyTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptPgpSignVerifyTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaScriptPgpSignVerifyTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaScriptPgpSignVerifyTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptPgpWrapperAvailabilityTest(void)
{
    try
    {
        CLuaScriptEngineSol luaEngine;
        const char* script =
            "local wrapper = PgpEngineWrapper.new()\n"
            "gnupgAvailable = wrapper:IsGnuPgAvailable()\n"
            "ok = true\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaScriptPgpWrapperAvailabilityTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptPgpWrapperAvailabilityTest: PASSED (GnuPG available=" << (luaEngine.GetGlobalBool("gnupgAvailable") ? "true" : "false") << ")" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaScriptPgpWrapperAvailabilityTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaScriptPgpWrapperAvailabilityTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptProgressCallbackTest(void)
{
    const char* inputFilePath = "scriptengine_progress_test_sol_in.bin";
    const char* outputFilePath = "scriptengine_progress_test_sol_enc.bin";

    try
    {
        if (!WriteProgressCallbackTestFile(inputFilePath))
        {
            std::cout << "RunLuaScriptProgressCallbackTest: FAILED could not write test file" << std::endl;
            return FILE_IO_ERROR;
        }

        CLuaScriptEngineSol luaEngine;
        const char* script =
            "local api = CryptoApi.new()\n"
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
            "api:EncryptFileWithProgress(\"progresstest\", \"scriptengine_progress_test_sol_in.bin\", \"scriptengine_progress_test_sol_enc.bin\", onProgress)\n"
            "ok = (callCount >= 3) and (lastCurrentByte == 5120) and (innerCallCount == callCount)\n";

        luaEngine.RunString(script);
        const bool ok = luaEngine.GetGlobalBool("ok");
        const int callCount = luaEngine.GetGlobalInt("callCount");
        const int innerCallCount = luaEngine.GetGlobalInt("innerCallCount");

        std::remove(inputFilePath);
        std::remove(outputFilePath);

        if (!ok)
        {
            std::cout << "RunLuaScriptProgressCallbackTest: FAILED callCount=" << callCount << " innerCallCount=" << innerCallCount << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptProgressCallbackTest: PASSED C++ -> script onProgress (" << callCount << "x) -> C++ OnProgress -> script innerCallback (" << innerCallCount << "x) full round trip during EncryptFile" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::remove(inputFilePath);
        std::remove(outputFilePath);
        std::cout << "RunLuaScriptProgressCallbackTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::remove(inputFilePath);
        std::remove(outputFilePath);
        std::cout << "RunLuaScriptProgressCallbackTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptHashTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridge luaEngine;
        const char* script =
            "local api = CryptoApi()\n"
            "local digestA = api:ComputeHashString(\"The quick brown fox jumps over the lazy dog\")\n"
            "local digestB = api:ComputeHashString(\"The quick brown fox jumps over the lazy dog\")\n"
            "ok = (#digestA == api:GetHashSize()) and (#digestA == #digestB)\n"
            "for i = 1, #digestA do\n"
            "    if digestA[i] ~= digestB[i] then ok = false end\n"
            "end\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeScriptHashTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptHashTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeScriptHashTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeScriptHashTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptEncryptDecryptTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridge luaEngine;
        const char* script =
            "local api = CryptoApi()\n"
            "local password = \"s3cr3t-luabridge-password\"\n"
            "local plaintext = \"Hello from Lua via LuaBridge3!\"\n"
            "local ciphertext = api:EncryptString(password, plaintext)\n"
            "local decrypted = api:DecryptString(password, ciphertext)\n"
            "ok = (decrypted == plaintext)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeScriptEncryptDecryptTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptEncryptDecryptTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeScriptEncryptDecryptTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeScriptEncryptDecryptTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptAsymmetricTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridge luaEngine;
        const char* script =
            "local api = CryptoApi()\n"
            "api:GenerateAsymmetricKeyPair()\n"
            "local plaintext = \"RSA round trip via LuaBridge3\"\n"
            "local inputBytes = {}\n"
            "for i = 1, #plaintext do inputBytes[i] = string.byte(plaintext, i) end\n"
            "local ciphertext = api:EncryptWithPublicKey(inputBytes)\n"
            "local decryptedBytes = api:DecryptWithPrivateKey(ciphertext)\n"
            "local chars = {}\n"
            "for i = 1, #decryptedBytes do chars[i] = string.char(decryptedBytes[i]) end\n"
            "ok = (table.concat(chars) == plaintext) and (#ciphertext == api:GetAsymmetricCiphertextSize())\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeScriptAsymmetricTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptAsymmetricTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeScriptAsymmetricTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeScriptAsymmetricTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptSignatureTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridge luaEngine;
        const char* script =
            "local api = CryptoApi()\n"
            "api:GenerateSignatureKeyPair()\n"
            "local message = \"Sign this message from LuaBridge3\"\n"
            "local inputBytes = {}\n"
            "for i = 1, #message do inputBytes[i] = string.byte(message, i) end\n"
            "local signature = api:SignBuffer(inputBytes)\n"
            "ok = api:VerifyBuffer(inputBytes, signature) and (#signature == api:GetSignatureSize())\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeScriptSignatureTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptSignatureTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeScriptSignatureTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeScriptSignatureTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptKeyAgreementTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridge luaEngine;
        const char* script =
            "local alice = CryptoApi()\n"
            "local bob = CryptoApi()\n"
            "alice:GenerateKeyAgreementKeyPair()\n"
            "bob:GenerateKeyAgreementKeyPair()\n"
            "local alicePublic = alice:ExportKeyAgreementPublicKey()\n"
            "local bobPublic = bob:ExportKeyAgreementPublicKey()\n"
            "local aliceSecret = alice:DeriveSharedSecret(bobPublic)\n"
            "local bobSecret = bob:DeriveSharedSecret(alicePublic)\n"
            "ok = (#aliceSecret == #bobSecret) and (#aliceSecret == alice:GetSharedSecretSize())\n"
            "for i = 1, #aliceSecret do\n"
            "    if aliceSecret[i] ~= bobSecret[i] then ok = false end\n"
            "end\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeScriptKeyAgreementTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptKeyAgreementTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeScriptKeyAgreementTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeScriptKeyAgreementTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptRandomTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridge luaEngine;
        const char* script =
            "local api = CryptoApi()\n"
            "local randomBytes = api:GenerateRandomBytes(32)\n"
            "ok = (#randomBytes == 32)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeScriptRandomTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptRandomTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeScriptRandomTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeScriptRandomTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptPgpKeyGenerationTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridge luaEngine;
        const char* script =
            "local pgp = PgpEngine()\n"
            "pgp:GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-luabridge-pw\")\n"
            "local keyId = pgp:GetKeyId()\n"
            "ok = (#keyId == 16)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeScriptPgpKeyGenerationTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptPgpKeyGenerationTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeScriptPgpKeyGenerationTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeScriptPgpKeyGenerationTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptPgpEncryptDecryptTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridge luaEngine;
        const char* script =
            "local alice = PgpEngine()\n"
            "local bob = PgpEngine()\n"
            "alice:GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-luabridge-pw\")\n"
            "bob:GenerateKeyPair(\"Bob <bob@example.com>\", \"bob-luabridge-pw\")\n"
            "alice:ImportPeerPublicKey(bob:ExportPublicKeyArmored())\n"
            "bob:ImportPeerPublicKey(alice:ExportPublicKeyArmored())\n"
            "local plaintext = \"Hello Bob, this message was encrypted entirely from LuaBridge3.\"\n"
            "local ciphertext = alice:EncryptStringArmored(plaintext)\n"
            "local decryptedBytes = bob:DecryptStringArmored(\"bob-luabridge-pw\", ciphertext)\n"
            "local chars = {}\n"
            "for i = 1, #decryptedBytes do chars[i] = string.char(decryptedBytes[i]) end\n"
            "ok = (table.concat(chars) == plaintext)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeScriptPgpEncryptDecryptTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptPgpEncryptDecryptTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeScriptPgpEncryptDecryptTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeScriptPgpEncryptDecryptTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptPgpSignVerifyTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridge luaEngine;
        const char* script =
            "local alice = PgpEngine()\n"
            "local bob = PgpEngine()\n"
            "alice:GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-luabridge-pw\")\n"
            "bob:GenerateKeyPair(\"Bob <bob@example.com>\", \"bob-luabridge-pw\")\n"
            "bob:ImportPeerPublicKey(alice:ExportPublicKeyArmored())\n"
            "local message = \"This clear-signed message comes from LuaBridge3.\"\n"
            "local signed = alice:ClearSignString(\"alice-luabridge-pw\", message)\n"
            "ok = bob:VerifyClearSignedString(signed)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeScriptPgpSignVerifyTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptPgpSignVerifyTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeScriptPgpSignVerifyTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeScriptPgpSignVerifyTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptPgpWrapperAvailabilityTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridge luaEngine;
        const char* script =
            "local wrapper = PgpEngineWrapper()\n"
            "gnupgAvailable = wrapper:IsGnuPgAvailable()\n"
            "ok = true\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeScriptPgpWrapperAvailabilityTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptPgpWrapperAvailabilityTest: PASSED (GnuPG available=" << (luaEngine.GetGlobalBool("gnupgAvailable") ? "true" : "false") << ")" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeScriptPgpWrapperAvailabilityTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeScriptPgpWrapperAvailabilityTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptProgressCallbackTest(void)
{
    const char* inputFilePath = "scriptengine_progress_test_lb3_in.bin";
    const char* outputFilePath = "scriptengine_progress_test_lb3_enc.bin";

    try
    {
        if (!WriteProgressCallbackTestFile(inputFilePath))
        {
            std::cout << "RunLuaBridgeScriptProgressCallbackTest: FAILED could not write test file" << std::endl;
            return FILE_IO_ERROR;
        }

        CLuaScriptEngineLuaBridge luaEngine;
        const char* script =
            "local api = CryptoApi()\n"
            "callCount = 0\n"
            "lastCurrentByte = 0\n"
            "local function onProgress(currentByte, totalByte, percentage)\n"
            "    callCount = callCount + 1\n"
            "    lastCurrentByte = currentByte\n"
            "    return true\n"
            "end\n"
            "api:EncryptFileWithProgress(\"progresstest\", \"scriptengine_progress_test_lb3_in.bin\", \"scriptengine_progress_test_lb3_enc.bin\", onProgress)\n"
            "ok = (callCount >= 3) and (lastCurrentByte == 5120)\n";

        luaEngine.RunString(script);
        const bool ok = luaEngine.GetGlobalBool("ok");
        const int callCount = luaEngine.GetGlobalInt("callCount");

        std::remove(inputFilePath);
        std::remove(outputFilePath);

        if (!ok)
        {
            std::cout << "RunLuaBridgeScriptProgressCallbackTest: FAILED callCount=" << callCount << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptProgressCallbackTest: PASSED C++ called into the script's own onProgress function " << callCount << " times during EncryptFile" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::remove(inputFilePath);
        std::remove(outputFilePath);
        std::cout << "RunLuaBridgeScriptProgressCallbackTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::remove(inputFilePath);
        std::remove(outputFilePath);
        std::cout << "RunLuaBridgeScriptProgressCallbackTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptHashTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const char* script =
            "local api = CryptoApi()\n"
            "local digestA = api:ComputeHashString(\"The quick brown fox jumps over the lazy dog\")\n"
            "local digestB = api:ComputeHashString(\"The quick brown fox jumps over the lazy dog\")\n"
            "ok = (#digestA == api:GetHashSize()) and (#digestA == #digestB)\n"
            "for i = 1, #digestA do\n"
            "    if digestA[i] ~= digestB[i] then ok = false end\n"
            "end\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeLegacyScriptHashTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptHashTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeLegacyScriptHashTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeLegacyScriptHashTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptEncryptDecryptTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const char* script =
            "local api = CryptoApi()\n"
            "local password = \"s3cr3t-luabridge-legacy-password\"\n"
            "local plaintext = \"Hello from Lua via LuaBridge 2.10!\"\n"
            "local ciphertext = api:EncryptString(password, plaintext)\n"
            "local decrypted = api:DecryptString(password, ciphertext)\n"
            "ok = (decrypted == plaintext)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeLegacyScriptEncryptDecryptTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptEncryptDecryptTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeLegacyScriptEncryptDecryptTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeLegacyScriptEncryptDecryptTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptAsymmetricTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const char* script =
            "local api = CryptoApi()\n"
            "api:GenerateAsymmetricKeyPair()\n"
            "local plaintext = \"RSA round trip via LuaBridge 2.10\"\n"
            "local inputBytes = {}\n"
            "for i = 1, #plaintext do inputBytes[i] = string.byte(plaintext, i) end\n"
            "local ciphertext = api:EncryptWithPublicKey(inputBytes)\n"
            "local decryptedBytes = api:DecryptWithPrivateKey(ciphertext)\n"
            "local chars = {}\n"
            "for i = 1, #decryptedBytes do chars[i] = string.char(decryptedBytes[i]) end\n"
            "ok = (table.concat(chars) == plaintext) and (#ciphertext == api:GetAsymmetricCiphertextSize())\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeLegacyScriptAsymmetricTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptAsymmetricTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeLegacyScriptAsymmetricTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeLegacyScriptAsymmetricTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptSignatureTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const char* script =
            "local api = CryptoApi()\n"
            "api:GenerateSignatureKeyPair()\n"
            "local message = \"Sign this message from LuaBridge 2.10\"\n"
            "local inputBytes = {}\n"
            "for i = 1, #message do inputBytes[i] = string.byte(message, i) end\n"
            "local signature = api:SignBuffer(inputBytes)\n"
            "ok = api:VerifyBuffer(inputBytes, signature) and (#signature == api:GetSignatureSize())\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeLegacyScriptSignatureTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptSignatureTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeLegacyScriptSignatureTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeLegacyScriptSignatureTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptKeyAgreementTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const char* script =
            "local alice = CryptoApi()\n"
            "local bob = CryptoApi()\n"
            "alice:GenerateKeyAgreementKeyPair()\n"
            "bob:GenerateKeyAgreementKeyPair()\n"
            "local alicePublic = alice:ExportKeyAgreementPublicKey()\n"
            "local bobPublic = bob:ExportKeyAgreementPublicKey()\n"
            "local aliceSecret = alice:DeriveSharedSecret(bobPublic)\n"
            "local bobSecret = bob:DeriveSharedSecret(alicePublic)\n"
            "ok = (#aliceSecret == #bobSecret) and (#aliceSecret == alice:GetSharedSecretSize())\n"
            "for i = 1, #aliceSecret do\n"
            "    if aliceSecret[i] ~= bobSecret[i] then ok = false end\n"
            "end\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeLegacyScriptKeyAgreementTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptKeyAgreementTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeLegacyScriptKeyAgreementTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeLegacyScriptKeyAgreementTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptRandomTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const char* script =
            "local api = CryptoApi()\n"
            "local randomBytes = api:GenerateRandomBytes(32)\n"
            "ok = (#randomBytes == 32)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeLegacyScriptRandomTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptRandomTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeLegacyScriptRandomTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeLegacyScriptRandomTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptPgpKeyGenerationTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const char* script =
            "local pgp = PgpEngine()\n"
            "pgp:GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-luabridge-legacy-pw\")\n"
            "local keyId = pgp:GetKeyId()\n"
            "ok = (#keyId == 16)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeLegacyScriptPgpKeyGenerationTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptPgpKeyGenerationTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeLegacyScriptPgpKeyGenerationTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeLegacyScriptPgpKeyGenerationTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptPgpEncryptDecryptTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const char* script =
            "local alice = PgpEngine()\n"
            "local bob = PgpEngine()\n"
            "alice:GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-luabridge-legacy-pw\")\n"
            "bob:GenerateKeyPair(\"Bob <bob@example.com>\", \"bob-luabridge-legacy-pw\")\n"
            "alice:ImportPeerPublicKey(bob:ExportPublicKeyArmored())\n"
            "bob:ImportPeerPublicKey(alice:ExportPublicKeyArmored())\n"
            "local plaintext = \"Hello Bob, this message was encrypted entirely from LuaBridge 2.10.\"\n"
            "local ciphertext = alice:EncryptStringArmored(plaintext)\n"
            "local decryptedBytes = bob:DecryptStringArmored(\"bob-luabridge-legacy-pw\", ciphertext)\n"
            "local chars = {}\n"
            "for i = 1, #decryptedBytes do chars[i] = string.char(decryptedBytes[i]) end\n"
            "ok = (table.concat(chars) == plaintext)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeLegacyScriptPgpEncryptDecryptTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptPgpEncryptDecryptTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeLegacyScriptPgpEncryptDecryptTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeLegacyScriptPgpEncryptDecryptTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptPgpSignVerifyTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const char* script =
            "local alice = PgpEngine()\n"
            "local bob = PgpEngine()\n"
            "alice:GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-luabridge-legacy-pw\")\n"
            "bob:GenerateKeyPair(\"Bob <bob@example.com>\", \"bob-luabridge-legacy-pw\")\n"
            "bob:ImportPeerPublicKey(alice:ExportPublicKeyArmored())\n"
            "local message = \"This clear-signed message comes from LuaBridge 2.10.\"\n"
            "local signed = alice:ClearSignString(\"alice-luabridge-legacy-pw\", message)\n"
            "ok = bob:VerifyClearSignedString(signed)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeLegacyScriptPgpSignVerifyTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptPgpSignVerifyTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeLegacyScriptPgpSignVerifyTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeLegacyScriptPgpSignVerifyTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptPgpWrapperAvailabilityTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const char* script =
            "local wrapper = PgpEngineWrapper()\n"
            "gnupgAvailable = wrapper:IsGnuPgAvailable()\n"
            "ok = true\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeLegacyScriptPgpWrapperAvailabilityTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptPgpWrapperAvailabilityTest: PASSED (GnuPG available=" << (luaEngine.GetGlobalBool("gnupgAvailable") ? "true" : "false") << ")" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeLegacyScriptPgpWrapperAvailabilityTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeLegacyScriptPgpWrapperAvailabilityTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptProgressCallbackTest(void)
{
    const char* inputFilePath = "scriptengine_progress_test_lb210_in.bin";
    const char* outputFilePath = "scriptengine_progress_test_lb210_enc.bin";

    try
    {
        if (!WriteProgressCallbackTestFile(inputFilePath))
        {
            std::cout << "RunLuaBridgeLegacyScriptProgressCallbackTest: FAILED could not write test file" << std::endl;
            return FILE_IO_ERROR;
        }

        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const char* script =
            "local api = CryptoApi()\n"
            "callCount = 0\n"
            "lastCurrentByte = 0\n"
            "local function onProgress(currentByte, totalByte, percentage)\n"
            "    callCount = callCount + 1\n"
            "    lastCurrentByte = currentByte\n"
            "    return true\n"
            "end\n"
            "api:EncryptFileWithProgress(\"progresstest\", \"scriptengine_progress_test_lb210_in.bin\", \"scriptengine_progress_test_lb210_enc.bin\", onProgress)\n"
            "ok = (callCount >= 3) and (lastCurrentByte == 5120)\n";

        luaEngine.RunString(script);
        const bool ok = luaEngine.GetGlobalBool("ok");
        const int callCount = luaEngine.GetGlobalInt("callCount");

        std::remove(inputFilePath);
        std::remove(outputFilePath);

        if (!ok)
        {
            std::cout << "RunLuaBridgeLegacyScriptProgressCallbackTest: FAILED callCount=" << callCount << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptProgressCallbackTest: PASSED C++ called into the script's own onProgress function " << callCount << " times during EncryptFile" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::remove(inputFilePath);
        std::remove(outputFilePath);
        std::cout << "RunLuaBridgeLegacyScriptProgressCallbackTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::remove(inputFilePath);
        std::remove(outputFilePath);
        std::cout << "RunLuaBridgeLegacyScriptProgressCallbackTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptHashTest(void)
{
    try
    {
        CChaiScriptEngine chaiEngine;
        const char* script =
            "var api = CryptoApi();\n"
            "var digestA = api.ComputeHashString(\"The quick brown fox jumps over the lazy dog\");\n"
            "var digestB = api.ComputeHashString(\"The quick brown fox jumps over the lazy dog\");\n"
            "global ok = (digestA.size() == api.GetHashSize()) && (digestA.size() == digestB.size());\n"
            "for (auto i = 0; i < digestA.size(); ++i) {\n"
            "    if (digestA[i] != digestB[i]) { ok = false; }\n"
            "}\n";

        chaiEngine.RunString(script);
        if (!chaiEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunChaiScriptHashTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptHashTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunChaiScriptHashTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunChaiScriptHashTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptEncryptDecryptTest(void)
{
    try
    {
        CChaiScriptEngine chaiEngine;
        const char* script =
            "var api = CryptoApi();\n"
            "var password = \"s3cr3t-chaiscript-password\";\n"
            "var plaintext = \"Hello from ChaiScript!\";\n"
            "var ciphertext = api.EncryptString(password, plaintext);\n"
            "var decrypted = api.DecryptString(password, ciphertext);\n"
            "global ok = (decrypted == plaintext);\n";

        chaiEngine.RunString(script);
        if (!chaiEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunChaiScriptEncryptDecryptTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptEncryptDecryptTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunChaiScriptEncryptDecryptTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunChaiScriptEncryptDecryptTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptAsymmetricTest(void)
{
    try
    {
        CChaiScriptEngine chaiEngine;
        const char* script =
            "var api = CryptoApi();\n"
            "api.GenerateAsymmetricKeyPair();\n"
            "var plaintext = \"RSA round trip via ChaiScript\";\n"
            "var inputBytes = ToBytes(plaintext);\n"
            "var ciphertext = api.EncryptWithPublicKey(inputBytes);\n"
            "var decryptedBytes = api.DecryptWithPrivateKey(ciphertext);\n"
            "var decryptedText = ToStringFromBytes(decryptedBytes);\n"
            "global ok = (decryptedText == plaintext) && (ciphertext.size() == api.GetAsymmetricCiphertextSize());\n";

        chaiEngine.RunString(script);
        if (!chaiEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunChaiScriptAsymmetricTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptAsymmetricTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunChaiScriptAsymmetricTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunChaiScriptAsymmetricTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptSignatureTest(void)
{
    try
    {
        CChaiScriptEngine chaiEngine;
        const char* script =
            "var api = CryptoApi();\n"
            "api.GenerateSignatureKeyPair();\n"
            "var message = \"Sign this message from ChaiScript\";\n"
            "var inputBytes = ToBytes(message);\n"
            "var signature = api.SignBuffer(inputBytes);\n"
            "global ok = api.VerifyBuffer(inputBytes, signature) && (signature.size() == api.GetSignatureSize());\n";

        chaiEngine.RunString(script);
        if (!chaiEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunChaiScriptSignatureTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptSignatureTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunChaiScriptSignatureTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunChaiScriptSignatureTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptKeyAgreementTest(void)
{
    try
    {
        CChaiScriptEngine chaiEngine;
        const char* script =
            "var alice = CryptoApi();\n"
            "var bob = CryptoApi();\n"
            "alice.GenerateKeyAgreementKeyPair();\n"
            "bob.GenerateKeyAgreementKeyPair();\n"
            "var alicePublic = alice.ExportKeyAgreementPublicKey();\n"
            "var bobPublic = bob.ExportKeyAgreementPublicKey();\n"
            "var aliceSecret = alice.DeriveSharedSecret(bobPublic);\n"
            "var bobSecret = bob.DeriveSharedSecret(alicePublic);\n"
            "global ok = (aliceSecret.size() == bobSecret.size()) && (aliceSecret.size() == alice.GetSharedSecretSize());\n"
            "for (auto i = 0; i < aliceSecret.size(); ++i) {\n"
            "    if (aliceSecret[i] != bobSecret[i]) { ok = false; }\n"
            "}\n";

        chaiEngine.RunString(script);
        if (!chaiEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunChaiScriptKeyAgreementTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptKeyAgreementTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunChaiScriptKeyAgreementTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunChaiScriptKeyAgreementTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptRandomTest(void)
{
    try
    {
        CChaiScriptEngine chaiEngine;
        const char* script =
            "var api = CryptoApi();\n"
            "var randomBytes = api.GenerateRandomBytes(32);\n"
            "global ok = (randomBytes.size() == 32);\n";

        chaiEngine.RunString(script);
        if (!chaiEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunChaiScriptRandomTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptRandomTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunChaiScriptRandomTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunChaiScriptRandomTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptPgpKeyGenerationTest(void)
{
    try
    {
        CChaiScriptEngine chaiEngine;
        const char* script =
            "var pgp = PgpEngine();\n"
            "pgp.GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-chaiscript-pw\");\n"
            "var keyId = pgp.GetKeyId();\n"
            "global ok = (keyId.size() == 16);\n";

        chaiEngine.RunString(script);
        if (!chaiEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunChaiScriptPgpKeyGenerationTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptPgpKeyGenerationTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunChaiScriptPgpKeyGenerationTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunChaiScriptPgpKeyGenerationTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptPgpEncryptDecryptTest(void)
{
    try
    {
        CChaiScriptEngine chaiEngine;
        const char* script =
            "var alice = PgpEngine();\n"
            "var bob = PgpEngine();\n"
            "alice.GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-chaiscript-pw\");\n"
            "bob.GenerateKeyPair(\"Bob <bob@example.com>\", \"bob-chaiscript-pw\");\n"
            "alice.ImportPeerPublicKey(bob.ExportPublicKeyArmored());\n"
            "bob.ImportPeerPublicKey(alice.ExportPublicKeyArmored());\n"
            "var plaintext = \"Hello Bob, this message was encrypted entirely from ChaiScript.\";\n"
            "var ciphertext = alice.EncryptStringArmored(plaintext);\n"
            "var decryptedBytes = bob.DecryptStringArmored(\"bob-chaiscript-pw\", ciphertext);\n"
            "var decryptedText = ToStringFromBytes(decryptedBytes);\n"
            "global ok = (decryptedText == plaintext);\n";

        chaiEngine.RunString(script);
        if (!chaiEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunChaiScriptPgpEncryptDecryptTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptPgpEncryptDecryptTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunChaiScriptPgpEncryptDecryptTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunChaiScriptPgpEncryptDecryptTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptPgpSignVerifyTest(void)
{
    try
    {
        CChaiScriptEngine chaiEngine;
        const char* script =
            "var alice = PgpEngine();\n"
            "var bob = PgpEngine();\n"
            "alice.GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-chaiscript-pw\");\n"
            "bob.GenerateKeyPair(\"Bob <bob@example.com>\", \"bob-chaiscript-pw\");\n"
            "bob.ImportPeerPublicKey(alice.ExportPublicKeyArmored());\n"
            "var message = \"This clear-signed message comes from ChaiScript.\";\n"
            "var signedMessage = alice.ClearSignString(\"alice-chaiscript-pw\", message);\n"
            "global ok = bob.VerifyClearSignedString(signedMessage);\n";

        chaiEngine.RunString(script);
        if (!chaiEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunChaiScriptPgpSignVerifyTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptPgpSignVerifyTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunChaiScriptPgpSignVerifyTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunChaiScriptPgpSignVerifyTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptPgpWrapperAvailabilityTest(void)
{
    try
    {
        CChaiScriptEngine chaiEngine;
        const char* script =
            "var wrapper = PgpEngineWrapper();\n"
            "global gnupgAvailable = wrapper.IsGnuPgAvailable();\n"
            "global ok = true;\n";

        chaiEngine.RunString(script);
        if (!chaiEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunChaiScriptPgpWrapperAvailabilityTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptPgpWrapperAvailabilityTest: PASSED (GnuPG available=" << (chaiEngine.GetGlobalBool("gnupgAvailable") ? "true" : "false") << ")" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunChaiScriptPgpWrapperAvailabilityTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunChaiScriptPgpWrapperAvailabilityTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptProgressCallbackTest(void)
{
    const char* inputFilePath = "scriptengine_progress_test_chai_in.bin";
    const char* outputFilePath = "scriptengine_progress_test_chai_enc.bin";

    try
    {
        if (!WriteProgressCallbackTestFile(inputFilePath))
        {
            std::cout << "RunChaiScriptProgressCallbackTest: FAILED could not write test file" << std::endl;
            return FILE_IO_ERROR;
        }

        CChaiScriptEngine chaiEngine;
        const char* script =
            "var api = CryptoApi();\n"
            "global callCount = 0;\n"
            "global lastCurrentByte = 0;\n"
            "def onProgress(currentByte, totalByte, percentage) {\n"
            "    callCount = callCount + 1;\n"
            "    lastCurrentByte = currentByte;\n"
            "    return true;\n"
            "}\n"
            "api.EncryptFileWithProgress(\"progresstest\", \"scriptengine_progress_test_chai_in.bin\", \"scriptengine_progress_test_chai_enc.bin\", onProgress);\n"
            "global ok = (callCount >= 3) && (lastCurrentByte == 5120);\n";

        chaiEngine.RunString(script);
        const bool ok = chaiEngine.GetGlobalBool("ok");
        const int callCount = chaiEngine.GetGlobalInt("callCount");

        std::remove(inputFilePath);
        std::remove(outputFilePath);

        if (!ok)
        {
            std::cout << "RunChaiScriptProgressCallbackTest: FAILED callCount=" << callCount << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptProgressCallbackTest: PASSED C++ called into the script's own onProgress function " << callCount << " times during EncryptFile" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::remove(inputFilePath);
        std::remove(outputFilePath);
        std::cout << "RunChaiScriptProgressCallbackTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::remove(inputFilePath);
        std::remove(outputFilePath);
        std::cout << "RunChaiScriptProgressCallbackTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptHashTest(void)
{
    try
    {
        CPythonScriptEngine pythonEngine;
        const char* script =
            "api = CryptoApi()\n"
            "digestA = api.ComputeHashString(\"The quick brown fox jumps over the lazy dog\")\n"
            "digestB = api.ComputeHashString(\"The quick brown fox jumps over the lazy dog\")\n"
            "ok = (len(digestA) == api.GetHashSize()) and (len(digestA) == len(digestB))\n"
            "for i in range(len(digestA)):\n"
            "    if digestA[i] != digestB[i]:\n"
            "        ok = False\n";

        pythonEngine.RunString(script);
        if (!pythonEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunPythonScriptHashTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptHashTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunPythonScriptHashTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunPythonScriptHashTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptEncryptDecryptTest(void)
{
    try
    {
        CPythonScriptEngine pythonEngine;
        const char* script =
            "api = CryptoApi()\n"
            "password = \"s3cr3t-python-password\"\n"
            "plaintext = \"Hello from Python!\"\n"
            "ciphertext = api.EncryptString(password, plaintext)\n"
            "decrypted = api.DecryptString(password, ciphertext)\n"
            "ok = (decrypted == plaintext)\n";

        pythonEngine.RunString(script);
        if (!pythonEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunPythonScriptEncryptDecryptTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptEncryptDecryptTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunPythonScriptEncryptDecryptTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunPythonScriptEncryptDecryptTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptAsymmetricTest(void)
{
    try
    {
        CPythonScriptEngine pythonEngine;
        const char* script =
            "api = CryptoApi()\n"
            "api.GenerateAsymmetricKeyPair()\n"
            "plaintext = \"RSA round trip via Python\"\n"
            "inputBytes = ToBytes(plaintext)\n"
            "ciphertext = api.EncryptWithPublicKey(inputBytes)\n"
            "decryptedBytes = api.DecryptWithPrivateKey(ciphertext)\n"
            "decryptedText = ToStringFromBytes(decryptedBytes)\n"
            "ok = (decryptedText == plaintext) and (len(ciphertext) == api.GetAsymmetricCiphertextSize())\n";

        pythonEngine.RunString(script);
        if (!pythonEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunPythonScriptAsymmetricTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptAsymmetricTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunPythonScriptAsymmetricTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunPythonScriptAsymmetricTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptSignatureTest(void)
{
    try
    {
        CPythonScriptEngine pythonEngine;
        const char* script =
            "api = CryptoApi()\n"
            "api.GenerateSignatureKeyPair()\n"
            "message = \"Sign this message from Python\"\n"
            "inputBytes = ToBytes(message)\n"
            "signature = api.SignBuffer(inputBytes)\n"
            "ok = api.VerifyBuffer(inputBytes, signature) and (len(signature) == api.GetSignatureSize())\n";

        pythonEngine.RunString(script);
        if (!pythonEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunPythonScriptSignatureTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptSignatureTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunPythonScriptSignatureTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunPythonScriptSignatureTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptKeyAgreementTest(void)
{
    try
    {
        CPythonScriptEngine pythonEngine;
        const char* script =
            "alice = CryptoApi()\n"
            "bob = CryptoApi()\n"
            "alice.GenerateKeyAgreementKeyPair()\n"
            "bob.GenerateKeyAgreementKeyPair()\n"
            "alicePublic = alice.ExportKeyAgreementPublicKey()\n"
            "bobPublic = bob.ExportKeyAgreementPublicKey()\n"
            "aliceSecret = alice.DeriveSharedSecret(bobPublic)\n"
            "bobSecret = bob.DeriveSharedSecret(alicePublic)\n"
            "ok = (len(aliceSecret) == len(bobSecret)) and (len(aliceSecret) == alice.GetSharedSecretSize())\n"
            "for i in range(len(aliceSecret)):\n"
            "    if aliceSecret[i] != bobSecret[i]:\n"
            "        ok = False\n";

        pythonEngine.RunString(script);
        if (!pythonEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunPythonScriptKeyAgreementTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptKeyAgreementTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunPythonScriptKeyAgreementTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunPythonScriptKeyAgreementTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptRandomTest(void)
{
    try
    {
        CPythonScriptEngine pythonEngine;
        const char* script =
            "api = CryptoApi()\n"
            "randomBytes = api.GenerateRandomBytes(32)\n"
            "ok = (len(randomBytes) == 32)\n";

        pythonEngine.RunString(script);
        if (!pythonEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunPythonScriptRandomTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptRandomTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunPythonScriptRandomTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunPythonScriptRandomTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptPgpKeyGenerationTest(void)
{
    try
    {
        CPythonScriptEngine pythonEngine;
        const char* script =
            "pgp = PgpEngine()\n"
            "pgp.GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-python-pw\")\n"
            "keyId = pgp.GetKeyId()\n"
            "ok = (len(keyId) == 16)\n";

        pythonEngine.RunString(script);
        if (!pythonEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunPythonScriptPgpKeyGenerationTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptPgpKeyGenerationTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunPythonScriptPgpKeyGenerationTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunPythonScriptPgpKeyGenerationTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptPgpEncryptDecryptTest(void)
{
    try
    {
        CPythonScriptEngine pythonEngine;
        const char* script =
            "alice = PgpEngine()\n"
            "bob = PgpEngine()\n"
            "alice.GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-python-pw\")\n"
            "bob.GenerateKeyPair(\"Bob <bob@example.com>\", \"bob-python-pw\")\n"
            "alice.ImportPeerPublicKey(bob.ExportPublicKeyArmored())\n"
            "bob.ImportPeerPublicKey(alice.ExportPublicKeyArmored())\n"
            "plaintext = \"Hello Bob, this message was encrypted entirely from Python.\"\n"
            "ciphertext = alice.EncryptStringArmored(plaintext)\n"
            "decryptedBytes = bob.DecryptStringArmored(\"bob-python-pw\", ciphertext)\n"
            "decryptedText = ToStringFromBytes(decryptedBytes)\n"
            "ok = (decryptedText == plaintext)\n";

        pythonEngine.RunString(script);
        if (!pythonEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunPythonScriptPgpEncryptDecryptTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptPgpEncryptDecryptTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunPythonScriptPgpEncryptDecryptTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunPythonScriptPgpEncryptDecryptTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptPgpSignVerifyTest(void)
{
    try
    {
        CPythonScriptEngine pythonEngine;
        const char* script =
            "alice = PgpEngine()\n"
            "bob = PgpEngine()\n"
            "alice.GenerateKeyPair(\"Alice <alice@example.com>\", \"alice-python-pw\")\n"
            "bob.GenerateKeyPair(\"Bob <bob@example.com>\", \"bob-python-pw\")\n"
            "bob.ImportPeerPublicKey(alice.ExportPublicKeyArmored())\n"
            "message = \"This clear-signed message comes from Python.\"\n"
            "signedMessage = alice.ClearSignString(\"alice-python-pw\", message)\n"
            "ok = bob.VerifyClearSignedString(signedMessage)\n";

        pythonEngine.RunString(script);
        if (!pythonEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunPythonScriptPgpSignVerifyTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptPgpSignVerifyTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunPythonScriptPgpSignVerifyTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunPythonScriptPgpSignVerifyTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptPgpWrapperAvailabilityTest(void)
{
    try
    {
        CPythonScriptEngine pythonEngine;
        const char* script =
            "wrapper = PgpEngineWrapper()\n"
            "gnupgAvailable = wrapper.IsGnuPgAvailable()\n"
            "ok = True\n";

        pythonEngine.RunString(script);
        if (!pythonEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunPythonScriptPgpWrapperAvailabilityTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptPgpWrapperAvailabilityTest: PASSED (GnuPG available=" << (pythonEngine.GetGlobalBool("gnupgAvailable") ? "true" : "false") << ")" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunPythonScriptPgpWrapperAvailabilityTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunPythonScriptPgpWrapperAvailabilityTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptProgressCallbackTest(void)
{
    const char* inputFilePath = "scriptengine_progress_test_py_in.bin";
    const char* outputFilePath = "scriptengine_progress_test_py_enc.bin";

    try
    {
        if (!WriteProgressCallbackTestFile(inputFilePath))
        {
            std::cout << "RunPythonScriptProgressCallbackTest: FAILED could not write test file" << std::endl;
            return FILE_IO_ERROR;
        }

        CPythonScriptEngine pythonEngine;
        const char* script =
            "api = CryptoApi()\n"
            "callCount = 0\n"
            "lastCurrentByte = 0\n"
            "def onProgress(currentByte, totalByte, percentage):\n"
            "    global callCount, lastCurrentByte\n"
            "    callCount = callCount + 1\n"
            "    lastCurrentByte = currentByte\n"
            "    return True\n"
            "api.EncryptFileWithProgress(\"progresstest\", \"scriptengine_progress_test_py_in.bin\", \"scriptengine_progress_test_py_enc.bin\", onProgress)\n"
            "ok = (callCount >= 3) and (lastCurrentByte == 5120)\n";

        pythonEngine.RunString(script);
        const bool ok = pythonEngine.GetGlobalBool("ok");
        const int callCount = pythonEngine.GetGlobalInt("callCount");

        std::remove(inputFilePath);
        std::remove(outputFilePath);

        if (!ok)
        {
            std::cout << "RunPythonScriptProgressCallbackTest: FAILED callCount=" << callCount << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptProgressCallbackTest: PASSED C++ called into the script's own onProgress function " << callCount << " times during EncryptFile" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::remove(inputFilePath);
        std::remove(outputFilePath);
        std::cout << "RunPythonScriptProgressCallbackTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::remove(inputFilePath);
        std::remove(outputFilePath);
        std::cout << "RunPythonScriptProgressCallbackTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptCertificateTest(void)
{
    try
    {
        CLuaScriptEngineSol luaEngine;
        // keyAlgorithm=0 (RSA_2048), digestAlgorithm=0 (SHA256), keyUsageFlags=1
        // (DIGITAL_SIGNATURE) -- see CScriptCertificateManager.h's own header comment for why
        // these are plain ints rather than named enum constants. No network call here (unlike
        // RunTimestampRequestResponseRoundtripTest in CryptoApiTester.cpp) -- this test only
        // exercises request CREATION, the real TSA round trip is already covered natively.
        const char* script =
            "local cert = CertificateManager.new()\n"
            "local certDer = cert:CreateSelfSignedCertificate(\"scripttest-lua.example.com\", \"\", 0, 30, 1, 0, 0)\n"
            "local info = cert:GetCertificateInfoText(certDer)\n"
            "local certOk = (#certDer > 0) and (#info > 0)\n"
            "local cms = CmsService.new()\n"
            "local privateKeyPem = cert:GetLastPrivateKeyPem()\n"
            "local data = ToBytes(\"CMS test data from Lua\")\n"
            "local cmsDer = cms:SignDetached(data, certDer, privateKeyPem, 0)\n"
            // sol2's std::vector<unsigned char> binding is a real userdata (see ToBytes' own
            // registration comment in LuaScriptEngineSol.cpp), not something a plain Lua table
            // auto-converts to the way LuaBridge3/LuaBridge 2.10's Stack<std::vector<T>>
            // specialization does -- ToBytes("") builds a genuine empty vector instead.
            "local verifyResult = cms:VerifyDetached(data, cmsDer, ToBytes(\"\"))\n"
            "local cmsOk = (verifyResult == 0)\n"
            "local ts = TimestampService.new()\n"
            "local digest = ToBytes(\"0123456789012345678901234567890a\")\n"
            "local requestDer = ts:CreateTimestampRequest(digest, 0)\n"
            "local tsOk = (#requestDer > 0)\n"
            "ok = certOk and cmsOk and tsOk\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaScriptCertificateTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptCertificateTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaScriptCertificateTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaScriptCertificateTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaScriptSshManagerTest(void)
{
    try
    {
        // Probe for a real SSH server on the standard port before attempting anything else --
        // SKIPPED (not FAILED) if none is listening, same philosophy as
        // CCryptoApiTester::RunSshLocalhostInteropTest and this test's own 4 sibling mirrors.
        CScriptSshManager probeManager;
        const bool probeConnected = probeManager.Connect("127.0.0.1", 22, 1500);
        if (probeConnected)
        {
            probeManager.Disconnect();
        }
        if (!probeConnected)
        {
            std::cout << "RunLuaScriptSshManagerTest: SKIPPED (NOT a pass -- real SSH interop not exercised) no local SSH server on 127.0.0.1:22" << std::endl;
            return NO_ERROR;
        }

        char* envUserRaw = nullptr;
        char* envPasswordRaw = nullptr;
        // _dupenv_s is MSVC-only secure CRT, absent from Borland's headers -- same fix as
        // CryptoApiTester.cpp's own RunSshLocalhostInteropTest (see that call site's comment for
        // the full reasoning, including why free() must be guarded too).
#if defined(__BORLANDC__)
        envUserRaw = std::getenv("CRYPTOAPI_SSH_TEST_USER");
        envPasswordRaw = std::getenv("CRYPTOAPI_SSH_TEST_PASSWORD");
#else
        _dupenv_s(&envUserRaw, nullptr, "CRYPTOAPI_SSH_TEST_USER");
        _dupenv_s(&envPasswordRaw, nullptr, "CRYPTOAPI_SSH_TEST_PASSWORD");
#endif
        const std::string envUser = (envUserRaw != nullptr) ? envUserRaw : std::string();
        const std::string envPassword = (envPasswordRaw != nullptr) ? envPasswordRaw : std::string();
#if !defined(__BORLANDC__)
        free(envUserRaw);
        free(envPasswordRaw);
#endif
        if (envUser.empty() || envPassword.empty())
        {
            std::cout << "RunLuaScriptSshManagerTest: SKIPPED (NOT a pass -- real SSH interop not exercised) local sshd found on 127.0.0.1:22 "
                          "but CRYPTOAPI_SSH_TEST_USER/CRYPTOAPI_SSH_TEST_PASSWORD not set" << std::endl;
            return NO_ERROR;
        }

        CLuaScriptEngineSol luaEngine;
        const std::string script =
            "local ssh = SshManager.new()\n"
            "local connected = ssh:Connect(\"127.0.0.1\", 22, 1500)\n"
            "local authed = false\n"
            "local output = \"\"\n"
            "if connected then\n"
            "    ssh:AuthenticatePassword(\"" + envUser + "\", \"" + envPassword + "\")\n"
            "    authed = ssh:IsAuthenticated()\n"
            "    if authed then\n"
            "        output = ssh:ExecuteCommand(\"echo cryptoapi-scripttest-ssh\")\n"
            "    end\n"
            "    ssh:Disconnect()\n"
            "end\n"
            "ok = connected and authed and (#output > 0)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaScriptSshManagerTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaScriptSshManagerTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaScriptSshManagerTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaScriptSshManagerTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptCertificateTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridge luaEngine;
        const char* script =
            "local cert = CertificateManager()\n"
            "local certDer = cert:CreateSelfSignedCertificate(\"scripttest-luabridge.example.com\", \"\", 0, 30, 1, 0, 0)\n"
            "local info = cert:GetCertificateInfoText(certDer)\n"
            "local certOk = (#certDer > 0) and (#info > 0)\n"
            "local cms = CmsService()\n"
            "local privateKeyPem = cert:GetLastPrivateKeyPem()\n"
            "local message = \"CMS test data from LuaBridge3\"\n"
            "local data = {}\n"
            "for i = 1, #message do data[i] = string.byte(message, i) end\n"
            "local cmsDer = cms:SignDetached(data, certDer, privateKeyPem, 0)\n"
            "local verifyResult = cms:VerifyDetached(data, cmsDer, {})\n"
            "local cmsOk = (verifyResult == 0)\n"
            "local ts = TimestampService()\n"
            "local digestMsg = \"0123456789012345678901234567890a\"\n"
            "local digest = {}\n"
            "for i = 1, #digestMsg do digest[i] = string.byte(digestMsg, i) end\n"
            "local requestDer = ts:CreateTimestampRequest(digest, 0)\n"
            "local tsOk = (#requestDer > 0)\n"
            "ok = certOk and cmsOk and tsOk\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeScriptCertificateTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptCertificateTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeScriptCertificateTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeScriptCertificateTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeScriptSshManagerTest(void)
{
    try
    {
        // Probe for a real SSH server on the standard port before attempting anything else --
        // SKIPPED (not FAILED) if none is listening, same philosophy as
        // CCryptoApiTester::RunSshLocalhostInteropTest and this test's own 4 sibling mirrors.
        CScriptSshManager probeManager;
        const bool probeConnected = probeManager.Connect("127.0.0.1", 22, 1500);
        if (probeConnected)
        {
            probeManager.Disconnect();
        }
        if (!probeConnected)
        {
            std::cout << "RunLuaBridgeScriptSshManagerTest: SKIPPED (NOT a pass -- real SSH interop not exercised) no local SSH server on 127.0.0.1:22" << std::endl;
            return NO_ERROR;
        }

        char* envUserRaw = nullptr;
        char* envPasswordRaw = nullptr;
        // _dupenv_s is MSVC-only secure CRT, absent from Borland's headers -- same fix as
        // CryptoApiTester.cpp's own RunSshLocalhostInteropTest (see that call site's comment for
        // the full reasoning, including why free() must be guarded too).
#if defined(__BORLANDC__)
        envUserRaw = std::getenv("CRYPTOAPI_SSH_TEST_USER");
        envPasswordRaw = std::getenv("CRYPTOAPI_SSH_TEST_PASSWORD");
#else
        _dupenv_s(&envUserRaw, nullptr, "CRYPTOAPI_SSH_TEST_USER");
        _dupenv_s(&envPasswordRaw, nullptr, "CRYPTOAPI_SSH_TEST_PASSWORD");
#endif
        const std::string envUser = (envUserRaw != nullptr) ? envUserRaw : std::string();
        const std::string envPassword = (envPasswordRaw != nullptr) ? envPasswordRaw : std::string();
#if !defined(__BORLANDC__)
        free(envUserRaw);
        free(envPasswordRaw);
#endif
        if (envUser.empty() || envPassword.empty())
        {
            std::cout << "RunLuaBridgeScriptSshManagerTest: SKIPPED (NOT a pass -- real SSH interop not exercised) local sshd found on 127.0.0.1:22 "
                          "but CRYPTOAPI_SSH_TEST_USER/CRYPTOAPI_SSH_TEST_PASSWORD not set" << std::endl;
            return NO_ERROR;
        }

        CLuaScriptEngineLuaBridge luaEngine;
        const std::string script =
            "local ssh = SshManager()\n"
            "local connected = ssh:Connect(\"127.0.0.1\", 22, 1500)\n"
            "local authed = false\n"
            "local output = \"\"\n"
            "if connected then\n"
            "    ssh:AuthenticatePassword(\"" + envUser + "\", \"" + envPassword + "\")\n"
            "    authed = ssh:IsAuthenticated()\n"
            "    if authed then\n"
            "        output = ssh:ExecuteCommand(\"echo cryptoapi-scripttest-ssh\")\n"
            "    end\n"
            "    ssh:Disconnect()\n"
            "end\n"
            "ok = connected and authed and (#output > 0)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeScriptSshManagerTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeScriptSshManagerTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeScriptSshManagerTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeScriptSshManagerTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptCertificateTest(void)
{
    try
    {
        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const char* script =
            "local cert = CertificateManager()\n"
            "local certDer = cert:CreateSelfSignedCertificate(\"scripttest-luabridgelegacy.example.com\", \"\", 0, 30, 1, 0, 0)\n"
            "local info = cert:GetCertificateInfoText(certDer)\n"
            "local certOk = (#certDer > 0) and (#info > 0)\n"
            "local cms = CmsService()\n"
            "local privateKeyPem = cert:GetLastPrivateKeyPem()\n"
            "local message = \"CMS test data from LuaBridge 2.10\"\n"
            "local data = {}\n"
            "for i = 1, #message do data[i] = string.byte(message, i) end\n"
            "local cmsDer = cms:SignDetached(data, certDer, privateKeyPem, 0)\n"
            "local verifyResult = cms:VerifyDetached(data, cmsDer, {})\n"
            "local cmsOk = (verifyResult == 0)\n"
            "local ts = TimestampService()\n"
            "local digestMsg = \"0123456789012345678901234567890a\"\n"
            "local digest = {}\n"
            "for i = 1, #digestMsg do digest[i] = string.byte(digestMsg, i) end\n"
            "local requestDer = ts:CreateTimestampRequest(digest, 0)\n"
            "local tsOk = (#requestDer > 0)\n"
            "ok = certOk and cmsOk and tsOk\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeLegacyScriptCertificateTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptCertificateTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeLegacyScriptCertificateTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeLegacyScriptCertificateTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunLuaBridgeLegacyScriptSshManagerTest(void)
{
    try
    {
        // Probe for a real SSH server on the standard port before attempting anything else --
        // SKIPPED (not FAILED) if none is listening, same philosophy as
        // CCryptoApiTester::RunSshLocalhostInteropTest and this test's own 4 sibling mirrors.
        CScriptSshManager probeManager;
        const bool probeConnected = probeManager.Connect("127.0.0.1", 22, 1500);
        if (probeConnected)
        {
            probeManager.Disconnect();
        }
        if (!probeConnected)
        {
            std::cout << "RunLuaBridgeLegacyScriptSshManagerTest: SKIPPED (NOT a pass -- real SSH interop not exercised) no local SSH server on 127.0.0.1:22" << std::endl;
            return NO_ERROR;
        }

        char* envUserRaw = nullptr;
        char* envPasswordRaw = nullptr;
        // _dupenv_s is MSVC-only secure CRT, absent from Borland's headers -- same fix as
        // CryptoApiTester.cpp's own RunSshLocalhostInteropTest (see that call site's comment for
        // the full reasoning, including why free() must be guarded too).
#if defined(__BORLANDC__)
        envUserRaw = std::getenv("CRYPTOAPI_SSH_TEST_USER");
        envPasswordRaw = std::getenv("CRYPTOAPI_SSH_TEST_PASSWORD");
#else
        _dupenv_s(&envUserRaw, nullptr, "CRYPTOAPI_SSH_TEST_USER");
        _dupenv_s(&envPasswordRaw, nullptr, "CRYPTOAPI_SSH_TEST_PASSWORD");
#endif
        const std::string envUser = (envUserRaw != nullptr) ? envUserRaw : std::string();
        const std::string envPassword = (envPasswordRaw != nullptr) ? envPasswordRaw : std::string();
#if !defined(__BORLANDC__)
        free(envUserRaw);
        free(envPasswordRaw);
#endif
        if (envUser.empty() || envPassword.empty())
        {
            std::cout << "RunLuaBridgeLegacyScriptSshManagerTest: SKIPPED (NOT a pass -- real SSH interop not exercised) local sshd found on 127.0.0.1:22 "
                          "but CRYPTOAPI_SSH_TEST_USER/CRYPTOAPI_SSH_TEST_PASSWORD not set" << std::endl;
            return NO_ERROR;
        }

        CLuaScriptEngineLuaBridgeLegacy luaEngine;
        const std::string script =
            "local ssh = SshManager()\n"
            "local connected = ssh:Connect(\"127.0.0.1\", 22, 1500)\n"
            "local authed = false\n"
            "local output = \"\"\n"
            "if connected then\n"
            "    ssh:AuthenticatePassword(\"" + envUser + "\", \"" + envPassword + "\")\n"
            "    authed = ssh:IsAuthenticated()\n"
            "    if authed then\n"
            "        output = ssh:ExecuteCommand(\"echo cryptoapi-scripttest-ssh\")\n"
            "    end\n"
            "    ssh:Disconnect()\n"
            "end\n"
            "ok = connected and authed and (#output > 0)\n";

        luaEngine.RunString(script);
        if (!luaEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunLuaBridgeLegacyScriptSshManagerTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunLuaBridgeLegacyScriptSshManagerTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunLuaBridgeLegacyScriptSshManagerTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunLuaBridgeLegacyScriptSshManagerTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptCertificateTest(void)
{
    try
    {
        CChaiScriptEngine chaiEngine;
        const char* script =
            // "1u"/"0u" -- NOT "1"/"0" -- for CreateSelfSignedCertificate's keyUsageFlags/
            // extendedKeyUsageFlags (both `const unsigned int&`): a plain int literal there
            // triggers a genuine ChaiScript/bcc64 bug (confirmed via bisection, see this file's
            // own git history for the diagnostic trail) -- ChaiScript's own int->unsigned
            // Boxed_Number conversion throws a non-std::exception object that even RunString's
            // own catch(const std::exception&) cannot catch, surfacing here as "unknown
            // exception". An explicit unsigned literal sidesteps the conversion entirely and
            // works correctly on both platforms (standard ChaiScript syntax, no behavior change
            // on MSVC either).
            "var cert = CertificateManager();\n"
            "var certDer = cert.CreateSelfSignedCertificate(\"scripttest-chai.example.com\", \"\", 0, 30, 1u, 0u, 0);\n"
            "var info = cert.GetCertificateInfoText(certDer);\n"
            "var certOk = (certDer.size() > 0) && (info.size() > 0);\n"
            "var cms = CmsService();\n"
            "var privateKeyPem = cert.GetLastPrivateKeyPem();\n"
            "var data = ToBytes(\"CMS test data from ChaiScript\");\n"
            "var emptyBytes = ToBytes(\"\");\n"
            "var cmsDer = cms.SignDetached(data, certDer, privateKeyPem, 0);\n"
            "var verifyResult = cms.VerifyDetached(data, cmsDer, emptyBytes);\n"
            "var cmsOk = (verifyResult == 0);\n"
            "var ts = TimestampService();\n"
            "var digest = ToBytes(\"0123456789012345678901234567890a\");\n"
            "var requestDer = ts.CreateTimestampRequest(digest, 0);\n"
            "var tsOk = (requestDer.size() > 0);\n"
            "global ok = certOk && cmsOk && tsOk;\n";

        chaiEngine.RunString(script);
        if (!chaiEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunChaiScriptCertificateTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptCertificateTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunChaiScriptCertificateTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunChaiScriptCertificateTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunChaiScriptSshManagerTest(void)
{
    try
    {
        // Probe for a real SSH server on the standard port before attempting anything else --
        // SKIPPED (not FAILED) if none is listening, same philosophy as
        // CCryptoApiTester::RunSshLocalhostInteropTest and this test's own 4 sibling mirrors.
        CScriptSshManager probeManager;
        const bool probeConnected = probeManager.Connect("127.0.0.1", 22, 1500);
        if (probeConnected)
        {
            probeManager.Disconnect();
        }
        if (!probeConnected)
        {
            std::cout << "RunChaiScriptSshManagerTest: SKIPPED (NOT a pass -- real SSH interop not exercised) no local SSH server on 127.0.0.1:22" << std::endl;
            return NO_ERROR;
        }

        char* envUserRaw = nullptr;
        char* envPasswordRaw = nullptr;
        // _dupenv_s is MSVC-only secure CRT, absent from Borland's headers -- same fix as
        // CryptoApiTester.cpp's own RunSshLocalhostInteropTest (see that call site's comment for
        // the full reasoning, including why free() must be guarded too).
#if defined(__BORLANDC__)
        envUserRaw = std::getenv("CRYPTOAPI_SSH_TEST_USER");
        envPasswordRaw = std::getenv("CRYPTOAPI_SSH_TEST_PASSWORD");
#else
        _dupenv_s(&envUserRaw, nullptr, "CRYPTOAPI_SSH_TEST_USER");
        _dupenv_s(&envPasswordRaw, nullptr, "CRYPTOAPI_SSH_TEST_PASSWORD");
#endif
        const std::string envUser = (envUserRaw != nullptr) ? envUserRaw : std::string();
        const std::string envPassword = (envPasswordRaw != nullptr) ? envPasswordRaw : std::string();
#if !defined(__BORLANDC__)
        free(envUserRaw);
        free(envPasswordRaw);
#endif
        if (envUser.empty() || envPassword.empty())
        {
            std::cout << "RunChaiScriptSshManagerTest: SKIPPED (NOT a pass -- real SSH interop not exercised) local sshd found on 127.0.0.1:22 "
                          "but CRYPTOAPI_SSH_TEST_USER/CRYPTOAPI_SSH_TEST_PASSWORD not set" << std::endl;
            return NO_ERROR;
        }

        CChaiScriptEngine chaiEngine;
        const std::string script =
            "var ssh = SshManager();\n"
            "var connected = ssh.Connect(\"127.0.0.1\", 22, 1500);\n"
            "var authed = false;\n"
            "var output = \"\";\n"
            "if (connected) {\n"
            "    ssh.AuthenticatePassword(\"" + envUser + "\", \"" + envPassword + "\");\n"
            "    authed = ssh.IsAuthenticated();\n"
            "    if (authed) {\n"
            "        output = ssh.ExecuteCommand(\"echo cryptoapi-scripttest-ssh\");\n"
            "    }\n"
            "    ssh.Disconnect();\n"
            "}\n"
            "global ok = connected && authed && (output.size() > 0);\n";

        chaiEngine.RunString(script);
        if (!chaiEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunChaiScriptSshManagerTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunChaiScriptSshManagerTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunChaiScriptSshManagerTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunChaiScriptSshManagerTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptCertificateTest(void)
{
    try
    {
        CPythonScriptEngine pythonEngine;
        const char* script =
            "cert = CertificateManager()\n"
            "certDer = cert.CreateSelfSignedCertificate(\"scripttest-python.example.com\", \"\", 0, 30, 1, 0, 0)\n"
            "info = cert.GetCertificateInfoText(certDer)\n"
            "certOk = (len(certDer) > 0) and (len(info) > 0)\n"
            "cms = CmsService()\n"
            "privateKeyPem = cert.GetLastPrivateKeyPem()\n"
            "data = ToBytes(\"CMS test data from Python\")\n"
            "cmsDer = cms.SignDetached(data, certDer, privateKeyPem, 0)\n"
            "verifyResult = cms.VerifyDetached(data, cmsDer, [])\n"
            "cmsOk = (verifyResult == 0)\n"
            "ts = TimestampService()\n"
            "digest = ToBytes(\"0123456789012345678901234567890a\")\n"
            "requestDer = ts.CreateTimestampRequest(digest, 0)\n"
            "tsOk = (len(requestDer) > 0)\n"
            "ok = certOk and cmsOk and tsOk\n";

        pythonEngine.RunString(script);
        if (!pythonEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunPythonScriptCertificateTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptCertificateTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunPythonScriptCertificateTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunPythonScriptCertificateTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CScriptEngineTester::RunPythonScriptSshManagerTest(void)
{
    try
    {
        // Probe for a real SSH server on the standard port before attempting anything else --
        // SKIPPED (not FAILED) if none is listening, same philosophy as
        // CCryptoApiTester::RunSshLocalhostInteropTest and this test's own 4 sibling mirrors.
        CScriptSshManager probeManager;
        const bool probeConnected = probeManager.Connect("127.0.0.1", 22, 1500);
        if (probeConnected)
        {
            probeManager.Disconnect();
        }
        if (!probeConnected)
        {
            std::cout << "RunPythonScriptSshManagerTest: SKIPPED (NOT a pass -- real SSH interop not exercised) no local SSH server on 127.0.0.1:22" << std::endl;
            return NO_ERROR;
        }

        char* envUserRaw = nullptr;
        char* envPasswordRaw = nullptr;
        // _dupenv_s is MSVC-only secure CRT, absent from Borland's headers -- same fix as
        // CryptoApiTester.cpp's own RunSshLocalhostInteropTest (see that call site's comment for
        // the full reasoning, including why free() must be guarded too).
#if defined(__BORLANDC__)
        envUserRaw = std::getenv("CRYPTOAPI_SSH_TEST_USER");
        envPasswordRaw = std::getenv("CRYPTOAPI_SSH_TEST_PASSWORD");
#else
        _dupenv_s(&envUserRaw, nullptr, "CRYPTOAPI_SSH_TEST_USER");
        _dupenv_s(&envPasswordRaw, nullptr, "CRYPTOAPI_SSH_TEST_PASSWORD");
#endif
        const std::string envUser = (envUserRaw != nullptr) ? envUserRaw : std::string();
        const std::string envPassword = (envPasswordRaw != nullptr) ? envPasswordRaw : std::string();
#if !defined(__BORLANDC__)
        free(envUserRaw);
        free(envPasswordRaw);
#endif
        if (envUser.empty() || envPassword.empty())
        {
            std::cout << "RunPythonScriptSshManagerTest: SKIPPED (NOT a pass -- real SSH interop not exercised) local sshd found on 127.0.0.1:22 "
                          "but CRYPTOAPI_SSH_TEST_USER/CRYPTOAPI_SSH_TEST_PASSWORD not set" << std::endl;
            return NO_ERROR;
        }

        CPythonScriptEngine pythonEngine;
        const std::string script =
            "ssh = SshManager()\n"
            "connected = ssh.Connect(\"127.0.0.1\", 22, 1500)\n"
            "authed = False\n"
            "output = \"\"\n"
            "if connected:\n"
            "    ssh.AuthenticatePassword(\"" + envUser + "\", \"" + envPassword + "\")\n"
            "    authed = ssh.IsAuthenticated()\n"
            "    if authed:\n"
            "        output = ssh.ExecuteCommand(\"echo cryptoapi-scripttest-ssh\")\n"
            "    ssh.Disconnect()\n"
            "ok = connected and authed and (len(output) > 0)\n";

        pythonEngine.RunString(script);
        if (!pythonEngine.GetGlobalBool("ok"))
        {
            std::cout << "RunPythonScriptSshManagerTest: FAILED" << std::endl;
            return UNEXPECTED_ERROR;
        }

        std::cout << "RunPythonScriptSshManagerTest: PASSED" << std::endl;
        return NO_ERROR;
    }
    catch (const std::exception& ex)
    {
        std::cout << "RunPythonScriptSshManagerTest: FAILED exception " << ex.what() << std::endl;
        return UNEXPECTED_ERROR;
    }
    catch (...)
    {
        std::cout << "RunPythonScriptSshManagerTest: FAILED unknown exception" << std::endl;
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

} // namespace CryptoApiNS
