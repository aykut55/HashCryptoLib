#include "PgpEngineWrapper.h"
#include "Definitions/Definitions.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#ifdef EncryptFile
#undef EncryptFile
#endif
#ifdef DecryptFile
#undef DecryptFile
#endif

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace CryptoApiNS
{

namespace
{

// ================================================================================================
// gpg.exe discovery -- reimplemented here (not shared with CryptoApiTester.cpp's own
// FindGpgExecutable) since this is product code and must not depend on test-file internals. Same
// two well-known Gpg4win install paths.
// ================================================================================================

std::string findGpgExecutableForWrapper(void)
{
    static const char* candidates[] =
    {
        "C:\\Program Files\\GnuPG\\bin\\gpg.exe",
        "C:\\Program Files (x86)\\GnuPG\\bin\\gpg.exe"
    };
    for (std::size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i)
    {
        std::ifstream probe(candidates[i], std::ios::binary);
        if (probe.good())
        {
            return candidates[i];
        }
    }
    return std::string();
}
// -----------------------------------------------------------------------------

// ================================================================================================
// UTF-8 <-> UTF-16 conversion. Command-line arguments and file paths this class deals with are
// UTF-8 (Rules.md convention); CreateProcessW/Win32 need UTF-16.
// ================================================================================================

bool utf8ToWide(const std::string& utf8Text, std::wstring& wideTextOut)
{
    try
    {
        if (utf8Text.empty())
        {
            wideTextOut.clear();
            return true;
        }
        const int wideSize = MultiByteToWideChar(CP_UTF8, 0, utf8Text.c_str(), static_cast<int>(utf8Text.size()), nullptr, 0);
        if (wideSize <= 0)
        {
            return false;
        }
        std::vector<wchar_t> buffer(static_cast<std::size_t>(wideSize));
        if (MultiByteToWideChar(CP_UTF8, 0, utf8Text.c_str(), static_cast<int>(utf8Text.size()), buffer.data(), wideSize) <= 0)
        {
            return false;
        }
        wideTextOut.assign(buffer.data(), static_cast<std::size_t>(wideSize));
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

bool wideToUtf8(const std::wstring& wideText, std::string& utf8TextOut)
{
    try
    {
        if (wideText.empty())
        {
            utf8TextOut.clear();
            return true;
        }
        const int utf8Size = WideCharToMultiByte(CP_UTF8, 0, wideText.c_str(), static_cast<int>(wideText.size()), nullptr, 0, nullptr, nullptr);
        if (utf8Size <= 0)
        {
            return false;
        }
        std::vector<char> buffer(static_cast<std::size_t>(utf8Size));
        if (WideCharToMultiByte(CP_UTF8, 0, wideText.c_str(), static_cast<int>(wideText.size()), buffer.data(), utf8Size, nullptr, nullptr) <= 0)
        {
            return false;
        }
        utf8TextOut.assign(buffer.data(), static_cast<std::size_t>(utf8Size));
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// ================================================================================================
// Windows (not cmd.exe) command-line argument quoting -- the standard reverse algorithm for how
// CommandLineToArgvW/the MSVC CRT parse a command line back into argv, applied here to BUILD one.
// Since CreateProcessW is invoked directly (no cmd.exe in between), this is the only quoting rule
// that matters -- cmd.exe's own separate quote-stripping quirk (relevant to the repo's existing
// _popen-based test helpers) does not apply. Operating on raw UTF-8 bytes here is safe: quoting
// only ever inspects the ASCII characters space/tab/quote/backslash, none of which can appear as a
// continuation byte of a multi-byte UTF-8 sequence (those are always >= 0x80).
// ================================================================================================

std::string quoteWindowsArgument(const std::string& arg)
{
    if (!arg.empty() && arg.find_first_of(" \t\n\v\"") == std::string::npos)
    {
        return arg;
    }
    std::string result = "\"";
    for (std::size_t i = 0; ; )
    {
        std::size_t backslashCount = 0;
        while (i < arg.size() && arg[i] == '\\')
        {
            ++backslashCount;
            ++i;
        }
        if (i == arg.size())
        {
            result.append(backslashCount * 2, '\\');
            break;
        }
        else if (arg[i] == '"')
        {
            result.append(backslashCount * 2 + 1, '\\');
            result.push_back('"');
            ++i;
        }
        else
        {
            result.append(backslashCount, '\\');
            result.push_back(arg[i]);
            ++i;
        }
    }
    result.push_back('"');
    return result;
}
// -----------------------------------------------------------------------------

std::string buildCommandLine(const std::vector<std::string>& argv)
{
    std::string line;
    for (std::size_t i = 0; i < argv.size(); ++i)
    {
        if (i > 0)
        {
            line.push_back(' ');
        }
        line += quoteWindowsArgument(argv[i]);
    }
    return line;
}
// -----------------------------------------------------------------------------

// ================================================================================================
// Subprocess execution -- CreateProcessW with fully redirected, non-inheritable-on-the-parent-side
// stdio pipes (stdout and stderr share one pipe, so callers see gpg's combined output the same way
// a "2>&1" shell redirection would). No cmd.exe involved anywhere. stdinData (if non-empty) is
// written and the write end closed (signals EOF) before the combined output pipe is drained, which
// is safe from deadlock here because every caller in this file either supplies a small, bounded
// stdinData (a passphrase/short script) or none at all, and never expects gpg to write a large
// payload to stdout itself (bulk data always flows through --output <file>, not stdout).
// ================================================================================================

struct GpgProcessResult
{
    bool started;
    DWORD exitCode;
    std::string output;

    GpgProcessResult() : started(false), exitCode(static_cast<DWORD>(-1)) {}
};
// -----------------------------------------------------------------------------

GpgProcessResult runGpgProcess(const std::vector<std::string>& argv, const std::string& stdinData)
{
    GpgProcessResult result;
    HANDLE stdinReadHandle = nullptr;
    HANDLE stdinWriteHandle = nullptr;
    HANDLE stdoutReadHandle = nullptr;
    HANDLE stdoutWriteHandle = nullptr;
    PROCESS_INFORMATION processInfo;
    ZeroMemory(&processInfo, sizeof(processInfo));

    try
    {
        SECURITY_ATTRIBUTES securityAttributes;
        ZeroMemory(&securityAttributes, sizeof(securityAttributes));
        securityAttributes.nLength = sizeof(securityAttributes);
        securityAttributes.bInheritHandle = TRUE;
        securityAttributes.lpSecurityDescriptor = nullptr;

        if (!CreatePipe(&stdinReadHandle, &stdinWriteHandle, &securityAttributes, 0))
        {
            return result;
        }
        if (!SetHandleInformation(stdinWriteHandle, HANDLE_FLAG_INHERIT, 0))
        {
            CloseHandle(stdinReadHandle);
            CloseHandle(stdinWriteHandle);
            return result;
        }

        if (!CreatePipe(&stdoutReadHandle, &stdoutWriteHandle, &securityAttributes, 0))
        {
            CloseHandle(stdinReadHandle);
            CloseHandle(stdinWriteHandle);
            return result;
        }
        if (!SetHandleInformation(stdoutReadHandle, HANDLE_FLAG_INHERIT, 0))
        {
            CloseHandle(stdinReadHandle);
            CloseHandle(stdinWriteHandle);
            CloseHandle(stdoutReadHandle);
            CloseHandle(stdoutWriteHandle);
            return result;
        }

        STARTUPINFOW startupInfo;
        ZeroMemory(&startupInfo, sizeof(startupInfo));
        startupInfo.cb = sizeof(startupInfo);
        startupInfo.dwFlags = STARTF_USESTDHANDLES;
        startupInfo.hStdInput = stdinReadHandle;
        startupInfo.hStdOutput = stdoutWriteHandle;
        startupInfo.hStdError = stdoutWriteHandle;

        const std::string commandLineUtf8 = buildCommandLine(argv);
        std::wstring commandLineWide;
        if (!utf8ToWide(commandLineUtf8, commandLineWide))
        {
            CloseHandle(stdinReadHandle);
            CloseHandle(stdinWriteHandle);
            CloseHandle(stdoutReadHandle);
            CloseHandle(stdoutWriteHandle);
            return result;
        }
        std::vector<wchar_t> mutableCommandLine(commandLineWide.begin(), commandLineWide.end());
        mutableCommandLine.push_back(L'\0');

        const BOOL created = CreateProcessW( nullptr, mutableCommandLine.data(), nullptr, nullptr, TRUE,
                                            CREATE_NO_WINDOW, nullptr, nullptr, &startupInfo, &processInfo);

        CloseHandle(stdinReadHandle);
        stdinReadHandle = nullptr;
        CloseHandle(stdoutWriteHandle);
        stdoutWriteHandle = nullptr;

        if (!created)
        {
            CloseHandle(stdinWriteHandle);
            CloseHandle(stdoutReadHandle);
            return result;
        }

        result.started = true;

        if (!stdinData.empty())
        {
            DWORD bytesWritten = 0;
            WriteFile(stdinWriteHandle, stdinData.data(), static_cast<DWORD>(stdinData.size()), &bytesWritten, nullptr);
        }
        CloseHandle(stdinWriteHandle);
        stdinWriteHandle = nullptr;

        char readBuffer[4096];
        DWORD bytesRead = 0;
        while (ReadFile(stdoutReadHandle, readBuffer, sizeof(readBuffer), &bytesRead, nullptr) && bytesRead > 0)
        {
            result.output.append(readBuffer, bytesRead);
        }
        CloseHandle(stdoutReadHandle);
        stdoutReadHandle = nullptr;

        WaitForSingleObject(processInfo.hProcess, INFINITE);
        GetExitCodeProcess(processInfo.hProcess, &result.exitCode);
        CloseHandle(processInfo.hProcess);
        CloseHandle(processInfo.hThread);

        return result;
    }
    catch (...)
    {
        if (stdinReadHandle != nullptr) { CloseHandle(stdinReadHandle); }
        if (stdinWriteHandle != nullptr) { CloseHandle(stdinWriteHandle); }
        if (stdoutReadHandle != nullptr) { CloseHandle(stdoutReadHandle); }
        if (stdoutWriteHandle != nullptr) { CloseHandle(stdoutWriteHandle); }
        if (processInfo.hProcess != nullptr) { CloseHandle(processInfo.hProcess); }
        if (processInfo.hThread != nullptr) { CloseHandle(processInfo.hThread); }
        result.started = false;
        return result;
    }
}
// -----------------------------------------------------------------------------

// ================================================================================================
// Plain temp-file I/O for the Buffer-suffixed methods' round trip through gpg. Paths passed here
// are always ones this class generated itself (ASCII-only, under its own homedir), never arbitrary
// caller-supplied Unicode paths, so plain narrow-char std::ofstream/ifstream is sufficient --
// caller-supplied paths (the File-suffixed methods) are instead passed straight through to gpg as
// UTF-8 command-line arguments, never opened directly by this class.
// ================================================================================================

bool writeAllBytesToFile(const std::string& path, const unsigned char* data, const std::size_t size)
{
    try
    {
        std::ofstream file(path, std::ios::binary | std::ios::trunc);
        if (!file.good())
        {
            return false;
        }
        if (size > 0)
        {
            file.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
        }
        return file.good();
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

bool readAllBytesFromFile(const std::string& path, std::vector<unsigned char>& out)
{
    try
    {
        std::ifstream file(path, std::ios::binary | std::ios::ate);
        if (!file.good())
        {
            return false;
        }
        const std::streamoff size = file.tellg();
        if (size < 0)
        {
            return false;
        }
        out.resize(static_cast<std::size_t>(size));
        if (size > 0)
        {
            file.seekg(0);
            file.read(reinterpret_cast<char*>(out.data()), size);
        }
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

bool fileExistsUtf8(const std::string& utf8Path)
{
    try
    {
        std::wstring widePath;
        if (!utf8ToWide(utf8Path, widePath))
        {
            return false;
        }
        const DWORD attributes = GetFileAttributesW(widePath.c_str());
        return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// ================================================================================================
// "gpg --batch --gen-key" parameter-file plumbing, colon-format ("--with-colons") output parsing,
// and the revocation-reason menu-index translation this class documents in its header.
// ================================================================================================

void parseUserIdNameEmail(const std::string& userId, std::string& nameOut, std::string& emailOut)
{
    const std::size_t lt = userId.find('<');
    const std::size_t gt = (lt == std::string::npos) ? std::string::npos : userId.find('>', lt);
    if (lt != std::string::npos && gt != std::string::npos && gt > lt)
    {
        std::string name = userId.substr(0, lt);
        while (!name.empty() && (name.back() == ' ' || name.back() == '\t'))
        {
            name.erase(name.size() - 1);
        }
        nameOut = name.empty() ? std::string("PGP User") : name;
        emailOut = userId.substr(lt + 1, gt - lt - 1);
    }
    else
    {
        nameOut = userId.empty() ? std::string("PGP User") : userId;
        emailOut = "pgpwrapper@example.invalid";
    }
    if (emailOut.empty())
    {
        emailOut = "pgpwrapper@example.invalid";
    }
}
// -----------------------------------------------------------------------------

std::string keyIdFromFingerprint(const std::string& fingerprint)
{
    if (fingerprint.size() < 16)
    {
        return std::string();
    }
    std::string result = fingerprint.substr(fingerprint.size() - 16);
    for (std::size_t i = 0; i < result.size(); ++i)
    {
        result[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(result[i])));
    }
    return result;
}
// -----------------------------------------------------------------------------

std::string normalizeV4Fingerprint(const char* fingerprint, int size)
{
    if (fingerprint == nullptr || size != 40)
    {
        return {};
    }
    std::string normalized;
    normalized.reserve(size);
    for (int i = 0; i < size; ++i)
    {
        const unsigned char ch = fingerprint[i];
        if (!std::isxdigit(ch))
        {
            return {};
        }
        normalized += static_cast<char>(std::toupper(ch));
    }
    return normalized;
}

// A primary fingerprint follows each sec record. Fingerprints following ssb records belong to subkeys.
bool collectSecretFingerprints(const std::string& output, std::vector<std::string>& fingerprints)
{
    std::istringstream lines(output);
    std::string line;
    bool expectPrimary = false;
    while (std::getline(lines, line))
    {
        if (line.compare(0, 4, "sec:") == 0)
        {
            if (expectPrimary)
            {
                return false;
            }
            expectPrimary = true;
        }
        else if (expectPrimary && line.compare(0, 4, "fpr:") == 0)
        {
            std::istringstream fields(line);
            std::string field;
            for (int index = 0; index < 10; ++index)
            {
                if (!std::getline(fields, field, ':'))
                {
                    return false;
                }
            }
            auto fingerprint = normalizeV4Fingerprint(field.data(), static_cast<int>(field.size()));
            if (fingerprint.empty())
            {
                return false;
            }
            fingerprints.push_back(std::move(fingerprint));
            expectPrimary = false;
        }
        else if (expectPrimary && line.compare(0, 4, "ssb:") == 0)
        {
            return false;
        }
    }
    return !expectPrimary;
}
// -----------------------------------------------------------------------------

// The colon-format "fpr" record (RFC-less, gpg's own --with-colons convention) is
// "fpr:::::::::<fingerprint>:" -- field 10 (1-indexed), i.e. index 9 when split on ':'.
bool findFirstFingerprintInColonOutput(const std::string& colonOutput, std::string& fingerprintOut)
{
    try
    {
        std::istringstream lineStream(colonOutput);
        std::string line;
        while (std::getline(lineStream, line))
        {
            if (line.rfind("fpr:", 0) == 0)
            {
                std::vector<std::string> fields;
                std::istringstream fieldStream(line);
                std::string field;
                while (std::getline(fieldStream, field, ':'))
                {
                    fields.push_back(field);
                }
                if (fields.size() > 9 && !fields[9].empty())
                {
                    fingerprintOut = fields[9];
                    return true;
                }
            }
        }
        return false;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// "gpg --status-fd" emits a machine-readable "[GNUPG:] IMPORTED <keyid> <userid...>" line per
// newly-considered primary key on --import; this class treats the first such line as identifying
// the peer key ImportPeerPublicKey was asked to import.
bool findFirstImportedKeyId(const std::string& statusOutput, std::string& keyIdOut)
{
    try
    {
        const std::string marker = "[GNUPG:] IMPORTED ";
        std::istringstream lineStream(statusOutput);
        std::string line;
        while (std::getline(lineStream, line))
        {
            const std::size_t markerPos = line.find(marker);
            if (markerPos != std::string::npos)
            {
                const std::size_t start = markerPos + marker.size();
                std::size_t end = line.find(' ', start);
                if (end == std::string::npos)
                {
                    end = line.size();
                }
                std::string id = line.substr(start, end - start);
                for (std::size_t i = 0; i < id.size(); ++i)
                {
                    id[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(id[i])));
                }
                if (id.size() >= 16)
                {
                    keyIdOut = id.substr(id.size() - 16);
                    return true;
                }
            }
        }
        return false;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Translates CPgpEngineWrapper's own RevokeKeyArmored reasonCode (RFC 4880 5.2.3.23 numbering,
// same as CPgpEngine's own RevokeKeyArmored: 0=no reason,1=superseded,2=compromised,3=retired)
// into the numeric answer gpg's own "--generate-revocation" interactive menu expects at its
// "ask_revocation_reason.code" prompt. Verified empirically against this machine's installed
// gpg.exe (2.5.21) while building this class: selecting menu option "1" produces an RFC subpacket
// byte of 0x02 (compromised) and menu option "2" produces 0x01 (superseded) -- i.e. gpg's own menu
// order does NOT match RFC 4880's numeric assignment 1:1, so a direct pass-through would silently
// swap "superseded" and "compromised" for every wrapper caller.
int mapRevocationReasonToGpgMenu(const unsigned char rfcReasonCode)
{
    switch (rfcReasonCode)
    {
        case 0: return 0;
        case 1: return 2;
        case 2: return 1;
        case 3: return 3;
        default: return 0;
    }
}
// -----------------------------------------------------------------------------

// Maps a PgpCompressionAlgorithm value (validated by the public method before this is called) to
// the exact token real gpg's own "--compress-algo" option expects.
const char* compressionAlgorithmToGpgName(const int compressionAlgorithm)
{
    switch (compressionAlgorithm)
    {
        case PGP_COMPRESSION_ALGORITHM_NONE:  return "none";
        case PGP_COMPRESSION_ALGORITHM_ZIP:   return "zip";
        case PGP_COMPRESSION_ALGORITHM_ZLIB:  return "zlib";
        case PGP_COMPRESSION_ALGORITHM_BZIP2: return "bzip2";
        default: return "zip";
    }
}
// -----------------------------------------------------------------------------

// The colon-format "pub" record's field 5 (1-indexed, i.e. index 4 when split on ':') is already
// the 16-hex-char long Key ID itself -- GnuPG's own --with-colons format documentation confirms
// this, so (unlike keyIdFromFingerprint above, which derives one from a "fpr" record's full
// fingerprint) no separate fingerprint lookup is needed here. Used by GetKeyringKeyCount/
// GetKeyringKeyId to enumerate every public key gpg's own "--list-keys" reports, independent of
// this class's own peerKeyIds bookkeeping.
void parseKeyIdsFromColonListing(const std::string& colonOutput, std::vector<std::string>& keyIdsOut)
{
    try
    {
        std::istringstream lineStream(colonOutput);
        std::string line;
        while (std::getline(lineStream, line))
        {
            if (line.rfind("pub:", 0) == 0)
            {
                std::vector<std::string> fields;
                std::istringstream fieldStream(line);
                std::string field;
                while (std::getline(fieldStream, field, ':'))
                {
                    fields.push_back(field);
                }
                if (fields.size() > 4 && fields[4].size() == 16)
                {
                    std::string id = fields[4];
                    for (std::size_t i = 0; i < id.size(); ++i)
                    {
                        id[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(id[i])));
                    }
                    keyIdsOut.push_back(id);
                }
            }
        }
    }
    catch (...)
    {
    }
}
// -----------------------------------------------------------------------------

std::string sanitizeSingleLine(const std::string& text)
{
    std::string result = text;
    for (std::size_t i = 0; i < result.size(); ++i)
    {
        if (result[i] == '\n' || result[i] == '\r')
        {
            result[i] = ' ';
        }
    }
    return result;
}
// -----------------------------------------------------------------------------

// ================================================================================================
// Read-only message inspection -- everything behind this class's IsPublicKeyEncrypted/
// IsPasswordEncrypted/IsIntegrityProtected/GetCompression/ListEncryptionKeyIds/ListSigningKeyIds/
// ListSignatures methods (see PgpEngineWrapper.h for the contract each one promises). The single
// source of truth is real "gpg --list-packets" output, parsed here; the two negative
// GetCompression sentinels below carry the same values CPgpEngine's own
// PgpCompressionInspectionResult enum names, deliberately restated as file-local constants rather
// than re-declared in the header (both headers share one namespace and are commonly included
// together, so a second declaration of those enumerator names would collide).
//
// gpg's listing looks like this (GnuPG 2.5.21, verified while building these methods):
//
//   # off=0 ctb=85 tag=1 hlen=3 plen=268
//   :pubkey enc packet: version 3, algo 1, keyid C059281C41AACF0C
//   	data: [2046 bits]
//   # off=271 ctb=d4 tag=20 hlen=2 plen=91 new-ctb
//   :aead encrypted packet: cipher=9 aead=2 cb=16
//
// The "# off=... tag=N ..." comment line preceding every packet is what the packet-presence
// questions key off -- deliberately the numeric tag rather than the prose on the ":..." line,
// because gpg prints the very same ":encrypted data packet:" text for both the integrity-protected
// (tag 18) and the obsolete unprotected (tag 9) packet, and only the tag tells them apart. The
// ":..." detail lines are then used for the values gpg spells out there (key ids, sigclass, digest
// algorithm, compression algorithm). Note the tag comment is NOT always at the start of its own
// line -- gpg's own control-packet output runs it onto the end of the previous line -- so it is
// searched for anywhere in the line.
// ================================================================================================

const int PGP_WRAPPER_COMPRESSION_NOT_PRESENT              = -1;
const int PGP_WRAPPER_COMPRESSION_UNKNOWN_NEEDS_DECRYPTION = -2;
const int PGP_WRAPPER_KEY_ID_RECORD_SIZE                   = 17;
const int PGP_WRAPPER_SIGNATURE_RECORD_SIZE                = 23;

struct GpgInspectedSignature
{
    std::string issuerKeyId; // 16 uppercase hex chars, or "????????????????" when gpg named none.
    int signatureType;       // gpg's own "sigclass 0xNN", or -1 when the listing did not carry one.
    int hashAlgorithm;       // gpg's own "digest algo N" / one-pass "digest N", or -1.

    GpgInspectedSignature() : issuerKeyId("????????????????"), signatureType(-1), hashAlgorithm(-1) {}
};
// -----------------------------------------------------------------------------

struct GpgInspectedListing
{
    bool sawAnyPacket;
    bool hasPkesk;
    bool hasSkesk;
    bool hasIntegrityProtectedData;   // tag 18 (SEIP) or tag 20 (AEAD).
    bool hasUnprotectedEncryptedData; // tag 9 (SED).
    bool hasCompressedData;
    int compressionAlgorithm;
    std::vector<std::string> recipientKeyIds;
    std::vector<GpgInspectedSignature> signatures;

    GpgInspectedListing() : sawAnyPacket(false), hasPkesk(false), hasSkesk(false),
                            hasIntegrityProtectedData(false), hasUnprotectedEncryptedData(false),
                            hasCompressedData(false), compressionAlgorithm(0) {}
};
// -----------------------------------------------------------------------------

// Reads the decimal integer starting at `pos` in `line`; returns false when there is no digit
// there at all (which is how a marker that matched the wrong line gets rejected instead of
// silently contributing a 0).
bool parseDecimalAt(const std::string& line, const std::size_t pos, int& valueOut)
{
    try
    {
        std::size_t i = pos;
        if (i >= line.size() || std::isdigit(static_cast<unsigned char>(line[i])) == 0)
        {
            return false;
        }
        int value = 0;
        while (i < line.size() && std::isdigit(static_cast<unsigned char>(line[i])) != 0)
        {
            value = value * 10 + (line[i] - '0');
            ++i;
        }
        valueOut = value;
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Reads the 16-hex-char Key ID that follows the first "keyid " in `line`, uppercased. Returns
// false when the line carries no such field (gpg always prints one for the packet types this
// parser cares about, but a foreign/garbled line must not be turned into a bogus Key ID).
bool parseKeyIdAfterMarker(const std::string& line, std::string& keyIdOut)
{
    try
    {
        const std::size_t markerPos = line.find("keyid ");
        if (markerPos == std::string::npos)
        {
            return false;
        }
        const std::size_t idStart = markerPos + 6;
        if (idStart + 16 > line.size())
        {
            return false;
        }
        std::string id = line.substr(idStart, 16);
        for (std::size_t i = 0; i < id.size(); ++i)
        {
            if (std::isxdigit(static_cast<unsigned char>(id[i])) == 0)
            {
                return false;
            }
            id[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(id[i])));
        }
        keyIdOut = id;
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

void parseGpgPacketListing(const std::string& listing, GpgInspectedListing& out)
{
    try
    {
        GpgInspectedSignature pendingSignature;
        bool havePendingSignature = false;

        std::istringstream lineStream(listing);
        std::string line;
        while (std::getline(lineStream, line))
        {
            const std::size_t offsetMarkerPos = line.find("# off=");
            if (offsetMarkerPos != std::string::npos)
            {
                // A new packet starts here, so whatever signature the previous packet's detail
                // lines were still filling in is complete now.
                if (havePendingSignature)
                {
                    out.signatures.push_back(pendingSignature);
                    havePendingSignature = false;
                    pendingSignature = GpgInspectedSignature();
                }

                const std::size_t tagMarkerPos = line.find("tag=", offsetMarkerPos);
                int tag = 0;
                if (tagMarkerPos != std::string::npos && parseDecimalAt(line, tagMarkerPos + 4, tag))
                {
                    out.sawAnyPacket = true;
                    if (tag == 1)
                    {
                        out.hasPkesk = true;
                    }
                    else if (tag == 3)
                    {
                        out.hasSkesk = true;
                    }
                    else if (tag == 18 || tag == 20)
                    {
                        out.hasIntegrityProtectedData = true;
                    }
                    else if (tag == 9)
                    {
                        out.hasUnprotectedEncryptedData = true;
                    }
                }
            }

            if (line.find(":pubkey enc packet:") != std::string::npos)
            {
                std::string keyId;
                if (parseKeyIdAfterMarker(line, keyId))
                {
                    out.recipientKeyIds.push_back(keyId);
                }
                else
                {
                    out.recipientKeyIds.push_back(std::string(16, '?'));
                }
                continue;
            }

            if (line.find(":signature packet:") != std::string::npos || line.find(":onepass_sig packet:") != std::string::npos)
            {
                pendingSignature = GpgInspectedSignature();
                std::string keyId;
                if (parseKeyIdAfterMarker(line, keyId))
                {
                    pendingSignature.issuerKeyId = keyId;
                }
                havePendingSignature = true;
                continue;
            }

            if (line.find(":compressed packet:") != std::string::npos)
            {
                const std::size_t algoMarkerPos = line.find("algo=");
                int algorithm = 0;
                if (algoMarkerPos != std::string::npos && parseDecimalAt(line, algoMarkerPos + 5, algorithm) && !out.hasCompressedData)
                {
                    out.hasCompressedData = true;
                    out.compressionAlgorithm = algorithm;
                }
                continue;
            }

            if (havePendingSignature)
            {
                const std::size_t sigClassMarkerPos = line.find("sigclass 0x");
                if (sigClassMarkerPos != std::string::npos && sigClassMarkerPos + 13 <= line.size())
                {
                    const std::string hexPair = line.substr(sigClassMarkerPos + 11, 2);
                    if (std::isxdigit(static_cast<unsigned char>(hexPair[0])) != 0 && std::isxdigit(static_cast<unsigned char>(hexPair[1])) != 0)
                    {
                        pendingSignature.signatureType = static_cast<int>(std::strtol(hexPair.c_str(), nullptr, 16));
                    }
                }

                // "digest algo 8, begin of digest fa d8" on a signature packet's detail line, but
                // plain "digest 8," on a one-pass signature's -- and the former also contains the
                // word "digest" a second time, so the longer marker has to be tried first.
                int hashAlgorithm = 0;
                const std::size_t digestAlgoMarkerPos = line.find("digest algo ");
                if (digestAlgoMarkerPos != std::string::npos)
                {
                    if (parseDecimalAt(line, digestAlgoMarkerPos + 12, hashAlgorithm))
                    {
                        pendingSignature.hashAlgorithm = hashAlgorithm;
                    }
                }
                else
                {
                    const std::size_t digestMarkerPos = line.find("digest ");
                    if (digestMarkerPos != std::string::npos && parseDecimalAt(line, digestMarkerPos + 7, hashAlgorithm))
                    {
                        pendingSignature.hashAlgorithm = hashAlgorithm;
                    }
                }
            }
        }

        if (havePendingSignature)
        {
            out.signatures.push_back(pendingSignature);
        }
    }
    catch (...)
    {
    }
}
// -----------------------------------------------------------------------------

std::string formatWrapperOctetHex(const int value)
{
    try
    {
        static const char* hexDigits = "0123456789ABCDEF";
        const unsigned char octet = (value < 0 || value > 255) ? static_cast<unsigned char>(0) : static_cast<unsigned char>(value);
        std::string hex;
        hex.push_back(hexDigits[(octet >> 4) & 0xF]);
        hex.push_back(hexDigits[octet & 0xF]);
        return hex;
    }
    catch (...)
    {
        return std::string("00");
    }
}
// -----------------------------------------------------------------------------

// Shared tail of this class's three List* methods -- identical convention (including the empty
// list being NO_ERROR with *outputBufferSize = 0 rather than BUFFER_TOO_SMALL) to the one
// CPgpEngine's own List* methods use, so callers can treat the two engines the same way.
int writeWrapperInspectionRecords(const std::string& records, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        const int neededSize = static_cast<int>(records.size());
        if (neededSize == 0)
        {
            *outputBufferSize = 0;
            return NO_ERROR;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < neededSize)
        {
            *outputBufferSize = neededSize;
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, records.data(), records.size());
        *outputBufferSize = neededSize;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

} // anonymous namespace

// ================================================================================================
// Impl -- kept out of the header so callers never need Windows.h/gpg's own concepts. Holds this
// instance's isolated --homedir, discovered gpg.exe path, current-identity/peer-keyring state, and
// every private helper that shells out to gpg on behalf of a public CPgpEngineWrapper method.
// ================================================================================================

struct CPgpEngineWrapper::Impl
{
    bool gpgFound;
    std::string gpgExePath;
    bool homeDirReady;
    std::string homeDir;
    bool homeDirIsCallerOwned;
    PgpTrustModel trustModel = PgpTrustModel::Default;
    std::string cipherPreferenceOverride; // empty = use gpg's own default; otherwise a raw gpg cipher name (e.g. "AES256"), passed through --personal-cipher-preferences verbatim -- gpg validates the name itself.
    int rsaKeyBits;
    int tempFileCounter;

    bool ownKeyGenerated;
    std::string ownKeyId;
    std::string ownKeyFingerprint;
    std::string ownPublicKeyArmored;
    std::string ownSecretKeyArmored;
    unsigned int keyExpirationSeconds;

    std::vector<std::string> peerKeyIds;

    Impl();
    ~Impl();

    std::string makeTempPath(const char* suffix);
    std::vector<std::string> baseArgs(void) const;

    int refreshOwnExportSnapshots(const std::string& passphraseLine, bool requirePublicChange);

    int generateKeyPairInternal( const char* userId, const int userIdSize,
                                const char* password, const int passwordSize,
                                const unsigned int expirationSeconds, const char* curve,
                                const std::string& revoker = {});

    int encryptCommon( const unsigned char* inputBuffer, const int inputBufferSize,
                      const std::vector<std::string>& recipientIds, const bool armor,
                      const int compressionAlgorithm, std::vector<unsigned char>& outBytes);

    int encryptSymmetricCommon( const char* passphrase, const int passphraseSize,
                               const unsigned char* inputBuffer, const int inputBufferSize,
                               const bool armor, std::vector<unsigned char>& outBytes);

    int listKeyringColonOutput(std::string& colonOutputOut);

    int decryptCommon( const char* password, const int passwordSize,
                      const unsigned char* inputBuffer, const int inputBufferSize,
                      const char* tempSuffix, std::vector<unsigned char>& outPlain);

    // Combined "gpg --sign --encrypt" in ONE invocation (real gpg's own default sign+encrypt wire
    // format: a One-Pass-Signature packet, then Literal Data, then Signature, all inside the SAME
    // compressed+encrypted container) -- NOT two separate calls to encryptCommon/signCommon, which
    // would produce two independent messages instead of gpg's actual combined shape.
    int encryptAndSignCommon( const unsigned char* inputBuffer, const int inputBufferSize,
                             const std::vector<std::string>& recipientIds, const bool armor,
                             const char* password, const int passwordSize, std::vector<unsigned char>& outBytes);

    int signCommon( const char* password, const int passwordSize,
                   const unsigned char* inputBuffer, const int inputBufferSize,
                   std::vector<unsigned char>& outSignature);

    int verifyDetachedCommon( const unsigned char* inputBuffer, const int inputBufferSize,
                             const unsigned char* signatureBuffer, const int signatureBufferSize, bool* isValid);

    int clearSignCommon( const char* password, const int passwordSize,
                        const char* inputString, const int inputStringSize,
                        std::string& outArmored);

    int verifyClearSignedCommon(const char* clearSignedString, const int clearSignedStringSize, bool* isValid);

    // Counterpart to encryptAndSignCommon above -- decrypts AND requires/verifies an embedded
    // (one-pass) signature via "gpg --decrypt --status-fd 1", reading GOODSIG/BADSIG status lines.
    // Returns INVALID_DATA if the decrypted content carries no signature at all (a plain
    // encrypted-only message is a structural mismatch for this method -- use decryptCommon instead).
    int decryptAndVerifyCommon( const char* password, const int passwordSize,
                               const unsigned char* inputBuffer, const int inputBufferSize,
                               const char* tempSuffix, std::vector<unsigned char>& outPlain, bool* isSignatureValid);

    int importPeerPublicKeyCommon(const unsigned char* keyBlockBuffer, const int keyBlockBufferSize, std::string& newKeyIdOut);

    int revokeKeyCommon( const char* password, const int passwordSize,
                        const unsigned char reasonCode, const char* reasonText, const int reasonTextSize,
                        std::string& outArmored, const std::string& designatedTarget = {});

    // rawListingTextOut, when non-null, receives gpg's own unparsed --list-packets text verbatim
    // (the same text parseGpgPacketListing above turns into outListing) -- lets a caller get the
    // full human-readable dump instead of just the narrow booleans/counts outListing exposes.
    int listPacketsCommon(const unsigned char* inputBuffer, const int inputBufferSize, GpgInspectedListing& outListing, std::string* rawListingTextOut = nullptr);

    int setHomeDirInternal(const char* newHomeDir, const int newHomeDirSize);
    int listOwnIdentityFingerprints(std::vector<std::string>& fingerprints) const;
    int loadOwnIdentityInternal(std::string fingerprint = {});

    int sendKeyCommon(const std::string& keyserverUrl);
    int receiveKeyCommon(const std::string& keyserverUrl, const std::string& keyId);
    int refreshKeysCommon(const std::string& keyserverUrl);
    int readOwnerTrust(const std::string& fingerprint, unsigned int& value) const;

    // -- Own-identity UID/subkey management (4a: multi-UID/multi-subkey -- gpg --edit-key parity),
    // each a thin single-passphrase "gpg --quick-*" invocation via baseArgs()/runGpgProcess, same
    // pattern signCommon above already uses -- see Pgp/PgpEngineWrapper.h's public method comments
    // for the full per-operation documentation.
    int addUserIdCommon(const char* password, const int passwordSize, const std::string& newUserId, const bool makePrimary);
    int revokeUserIdCommon(const char* password, const int passwordSize, const std::string& userId);
    int setPrimaryUserIdCommon(const char* password, const int passwordSize, const std::string& userId);
    int addKeyCommon(const char* password, const int passwordSize, const std::string& usageSpec, const unsigned int expirationSeconds);
    int setExpireCommon(const char* password, const int passwordSize, const unsigned int expirationSeconds, const std::string& subkeyFingerprintOrEmpty);

    // --command-fd interactive scripts (NOT baseArgs()/--batch -- same "can't do this in batch
    // mode" constraint revokeKeyCommon above documents) -- the two higher-risk wrapper operations
    // (see pgp-multi-uid-subkey-plan.md Phase F).
    int changePassphraseCommon(const char* oldPassword, const int oldPasswordSize, const char* newPassword, const int newPasswordSize);
    int setKeyDisabledCommon(const bool disabled);
    int getKeyDisabledCommon(bool* isDisabledOut) const;
};
// -----------------------------------------------------------------------------

CPgpEngineWrapper::Impl::Impl() : gpgFound(false), homeDirReady(false), homeDirIsCallerOwned(false), rsaKeyBits(2048), tempFileCounter(0),
                                   ownKeyGenerated(false), keyExpirationSeconds(0)
{
    try
    {
        gpgExePath = findGpgExecutableForWrapper();
        gpgFound = !gpgExePath.empty();

        char tempPathBuffer[MAX_PATH];
        const DWORD tempPathLen = GetTempPathA(MAX_PATH, tempPathBuffer);
        std::string base = (tempPathLen > 0 && tempPathLen < MAX_PATH) ? std::string(tempPathBuffer, tempPathLen) : std::string("C:\\Windows\\Temp\\");
        if (!base.empty() && base[base.size() - 1] != '\\')
        {
            base.push_back('\\');
        }

        std::ostringstream nameStream;
        nameStream << "pgpw_" << GetCurrentProcessId() << "_" << GetTickCount64() << "_" << (reinterpret_cast<std::uintptr_t>(this) & 0xFFFFu);
        homeDir = base + nameStream.str();

        std::error_code creationError;
        homeDirReady = std::filesystem::create_directories(homeDir, creationError) || std::filesystem::exists(homeDir);
    }
    catch (...)
    {
        gpgFound = false;
        homeDirReady = false;
    }
}
// -----------------------------------------------------------------------------

CPgpEngineWrapper::Impl::~Impl()
{
    try
    {
        if (!homeDir.empty() && !homeDirIsCallerOwned)
        {
            std::error_code removalError;
            std::filesystem::remove_all(homeDir, removalError);
        }
    }
    catch (...)
    {
    }
}
// -----------------------------------------------------------------------------

std::string CPgpEngineWrapper::Impl::makeTempPath(const char* suffix)
{
    ++tempFileCounter;
    std::ostringstream pathStream;
    pathStream << homeDir << "\\t" << tempFileCounter << suffix;
    return pathStream.str();
}
// -----------------------------------------------------------------------------

std::vector<std::string> CPgpEngineWrapper::Impl::baseArgs(void) const
{
    std::vector<std::string> args;
    args.push_back(gpgExePath);
    args.push_back("--homedir");
    args.push_back(homeDir);
    args.push_back("--batch");
    args.push_back("--yes");
    if (trustModel != PgpTrustModel::Default)
    {
        constexpr const char* models[] = {"", "auto", "pgp", "classic", "tofu", "tofu+pgp", "direct", "always"};
        args.insert(args.end(), {"--trust-model", models[static_cast<int>(trustModel)]});
    }
    return args;
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::setHomeDirInternal(const char* newHomeDir, const int newHomeDirSize)
{
    try
    {
        if (newHomeDir == nullptr || newHomeDirSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        const std::string newHomeDirStr(newHomeDir, static_cast<std::size_t>(newHomeDirSize));

        std::error_code creationError;
        const bool ready = std::filesystem::create_directories(newHomeDirStr, creationError) || std::filesystem::exists(newHomeDirStr);
        if (!ready)
        {
            return UNEXPECTED_ERROR;
        }

        // Clean up the constructor's auto-generated temp homedir (now abandoned, unused) -- but only
        // if it really was the auto-generated one, never a previously-set caller-owned directory.
        if (!homeDir.empty() && !homeDirIsCallerOwned && homeDir != newHomeDirStr)
        {
            std::error_code removalError;
            std::filesystem::remove_all(homeDir, removalError);
        }

        homeDir = newHomeDirStr;
        homeDirReady = true;
        homeDirIsCallerOwned = true;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::listOwnIdentityFingerprints(std::vector<std::string>& fingerprints) const
{
    if (!gpgFound)
    {
        return NOT_IMPLEMENTED;
    }
    if (!homeDirReady)
    {
        return UNEXPECTED_ERROR;
    }
    auto args = baseArgs();
    args.insert(args.end(), {"--with-colons", "--fingerprint", "--list-secret-keys"});
    const auto result = runGpgProcess(args, {});
    if (!result.started || result.exitCode != 0)
    {
        return UNEXPECTED_ERROR;
    }
    return collectSecretFingerprints(result.output, fingerprints) ? NO_ERROR : INVALID_DATA;
}

int CPgpEngineWrapper::Impl::loadOwnIdentityInternal(std::string fingerprint)
{
    std::vector<std::string> fingerprints;
    const int status = listOwnIdentityFingerprints(fingerprints);
    if (status != NO_ERROR)
    {
        return status;
    }
    if (fingerprint.empty())
    {
        if (fingerprints.size() != 1)
        {
            return INVALID_DATA;
        }
        fingerprint = fingerprints.front();
    }
    else if (std::find(fingerprints.begin(), fingerprints.end(), fingerprint) == fingerprints.end())
    {
        return INVALID_DATA;
    }

    auto args = baseArgs();
    args.insert(args.end(), {"--armor", "--export", fingerprint});
    auto result = runGpgProcess(args, {});
    if (!result.started || result.exitCode != 0 ||
        result.output.find("-----BEGIN PGP PUBLIC KEY BLOCK-----") == std::string::npos)
    {
        return UNEXPECTED_ERROR;
    }

    auto keyId = keyIdFromFingerprint(fingerprint);
    ownKeyId.swap(keyId);
    ownKeyFingerprint.swap(fingerprint);
    ownPublicKeyArmored.swap(result.output);
    ownSecretKeyArmored.clear();
    keyExpirationSeconds = 0;
    ownKeyGenerated = true;
    return NO_ERROR;
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::sendKeyCommon(const std::string& keyserverUrl)
{
    try
    {
        if (!ownKeyGenerated || keyserverUrl.empty())
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        args.push_back("--keyserver");
        args.push_back(keyserverUrl);
        args.push_back("--send-keys");
        args.push_back(ownKeyFingerprint);
        const GpgProcessResult result = runGpgProcess(args, std::string());
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::receiveKeyCommon(const std::string& keyserverUrl, const std::string& keyId)
{
    try
    {
        if (keyserverUrl.empty() || keyId.empty())
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        args.push_back("--keyserver");
        args.push_back(keyserverUrl);
        args.push_back("--recv-keys");
        args.push_back(keyId);
        const GpgProcessResult result = runGpgProcess(args, std::string());
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::refreshKeysCommon(const std::string& keyserverUrl)
{
    try
    {
        if (keyserverUrl.empty())
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        args.push_back("--keyserver");
        args.push_back(keyserverUrl);
        args.push_back("--refresh-keys");
        const GpgProcessResult result = runGpgProcess(args, std::string());
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::generateKeyPairInternal( const char* userId, const int userIdSize,
                                                      const char* password, const int passwordSize,
                                                      const unsigned int expirationSeconds, const char* curve, const std::string& revoker)
{
    try
    {
        if (userId == nullptr || userIdSize <= 0 || password == nullptr || passwordSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (curve == nullptr && rsaKeyBits != 1024 && rsaKeyBits != 2048 && rsaKeyBits != 3072 && rsaKeyBits != 4096)
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string userIdText(userId, static_cast<std::size_t>(userIdSize));
        const std::string passwordStr(password, static_cast<std::size_t>(passwordSize));
        if (userIdText.find_first_of("\r\n\0", 0, 3) != std::string::npos ||
            passwordStr.find_first_of("\r\n\0", 0, 3) != std::string::npos)
        {
            return INVALID_ARGUMENT;
        }
        std::string name;
        std::string email;
        parseUserIdNameEmail(userIdText, name, email);
        const std::string expireSpec = (expirationSeconds == 0) ? std::string("0") : (std::string("seconds=") + std::to_string(expirationSeconds));

        std::ostringstream batch;
        batch << "%echo generating key\n";
        if (curve != nullptr)
        {
            const bool ed25519 = std::strcmp(curve, "ed25519") == 0;
            batch << "Key-Type: " << (ed25519 ? "eddsa" : "ecdsa")
                  << "\nKey-Curve: " << curve << "\nKey-Usage: sign,cert\n";
            batch << "Subkey-Type: ecdh\nSubkey-Curve: " << (ed25519 ? "cv25519" : curve)
                  << "\nSubkey-Usage: encrypt\n";
        }
        else
        {
            batch << "Key-Type: RSA\nKey-Length: " << rsaKeyBits << "\nKey-Usage: sign,cert\n";
            batch << "Subkey-Type: RSA\nSubkey-Length: " << rsaKeyBits << "\nSubkey-Usage: encrypt\n";
        }
        batch << "Name-Real: " << name << "\n";
        batch << "Name-Email: " << email << "\n";
        batch << "Expire-Date: " << expireSpec << "\n";
        batch << "Passphrase: " << passwordStr << "\n";
        batch << "%commit\n";

        std::vector<std::string> genArgs = baseArgs();
        if (!revoker.empty())
        {
            genArgs.insert(genArgs.end(), {"--add-desig-revoker", revoker});
        }
        genArgs.insert(genArgs.end(), {"--status-fd", "1", "--gen-key"});
        const auto genResult = runGpgProcess(genArgs, batch.str());
        if (!genResult.started || genResult.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }
        std::string fingerprint;
        std::istringstream genLines(genResult.output);
        std::string line;
        constexpr char created[] = "[GNUPG:] KEY_CREATED B ";
        while (std::getline(genLines, line))
        {
            if (line.compare(0, sizeof(created) - 1, created) == 0 &&
                line.size() >= sizeof(created) - 1 + 40)
            {
                fingerprint = normalizeV4Fingerprint(line.data() + sizeof(created) - 1, 40);
                break;
            }
        }
        const std::string keyId = keyIdFromFingerprint(fingerprint);
        if (keyId.size() != 16)
        {
            return UNEXPECTED_ERROR;
        }

        std::vector<std::string> exportPubArgs = baseArgs();
        exportPubArgs.push_back("--armor");
        exportPubArgs.push_back("--export");
        exportPubArgs.push_back(keyId);
        const GpgProcessResult exportPubResult = runGpgProcess(exportPubArgs, std::string());
        if (!exportPubResult.started || exportPubResult.exitCode != 0 ||
            exportPubResult.output.find("-----BEGIN PGP PUBLIC KEY BLOCK-----") == std::string::npos)
        {
            return UNEXPECTED_ERROR;
        }

        std::vector<std::string> exportSecArgs = baseArgs();
        exportSecArgs.push_back("--pinentry-mode");
        exportSecArgs.push_back("loopback");
        exportSecArgs.push_back("--passphrase-fd");
        exportSecArgs.push_back("0");
        exportSecArgs.push_back("--armor");
        exportSecArgs.push_back("--export-secret-keys");
        exportSecArgs.push_back(keyId);
        std::string exportSecStdin = passwordStr;
        exportSecStdin.push_back('\n');
        const GpgProcessResult exportSecResult = runGpgProcess(exportSecArgs, exportSecStdin);
        if (!exportSecResult.started || exportSecResult.exitCode != 0 ||
            exportSecResult.output.find("-----BEGIN PGP PRIVATE KEY BLOCK-----") == std::string::npos)
        {
            return UNEXPECTED_ERROR;
        }

        ownKeyGenerated = true;
        ownKeyId = keyId;
        ownKeyFingerprint = fingerprint;
        ownPublicKeyArmored = exportPubResult.output;
        ownSecretKeyArmored = exportSecResult.output;
        keyExpirationSeconds = expirationSeconds;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::encryptCommon( const unsigned char* inputBuffer, const int inputBufferSize,
                                           const std::vector<std::string>& recipientIds, const bool armor,
                                           const int compressionAlgorithm, std::vector<unsigned char>& outBytes)
{
    try
    {
        if (recipientIds.empty())
        {
            return INVALID_ARGUMENT;
        }
        if (inputBufferSize < 0 || (inputBufferSize > 0 && inputBuffer == nullptr))
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string inPath = makeTempPath(".in");
        const std::string outPath = makeTempPath(armor ? ".asc" : ".gpg");
        if (!writeAllBytesToFile(inPath, inputBuffer, static_cast<std::size_t>(inputBufferSize)))
        {
            return FILE_IO_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        if (trustModel == PgpTrustModel::Default)
        {
            args.insert(args.end(), {"--trust-model", "always"});
        }
        // compressionAlgorithm < 0 means "no override" -- the command line is left byte-for-byte
        // identical to what it was before compression selection existed, so gpg's own default
        // (currently ZIP) applies exactly as it always has for every pre-existing caller.
        if (compressionAlgorithm >= 0)
        {
            args.push_back("--compress-algo");
            args.push_back(compressionAlgorithmToGpgName(compressionAlgorithm));
        }
        if (!cipherPreferenceOverride.empty())
        {
            args.push_back("--personal-cipher-preferences");
            args.push_back(cipherPreferenceOverride);
        }
        for (std::size_t i = 0; i < recipientIds.size(); ++i)
        {
            args.push_back("-r");
            args.push_back(recipientIds[i]);
        }
        if (armor)
        {
            args.push_back("--armor");
        }
        args.push_back("--output");
        args.push_back(outPath);
        args.push_back("--encrypt");
        args.push_back(inPath);

        const GpgProcessResult result = runGpgProcess(args, std::string());
        std::remove(inPath.c_str());
        if (!result.started || result.exitCode != 0)
        {
            std::remove(outPath.c_str());
            return UNEXPECTED_ERROR;
        }

        const bool readOk = readAllBytesFromFile(outPath, outBytes);
        std::remove(outPath.c_str());
        if (!readOk)
        {
            return FILE_IO_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::encryptAndSignCommon( const unsigned char* inputBuffer, const int inputBufferSize,
                                                  const std::vector<std::string>& recipientIds, const bool armor,
                                                  const char* password, const int passwordSize, std::vector<unsigned char>& outBytes)
{
    try
    {
        if (!ownKeyGenerated)
        {
            return INVALID_ARGUMENT;
        }
        if (recipientIds.empty())
        {
            return INVALID_ARGUMENT;
        }
        if (inputBufferSize < 0 || (inputBufferSize > 0 && inputBuffer == nullptr))
        {
            return INVALID_ARGUMENT;
        }
        if (password == nullptr || passwordSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string inPath = makeTempPath(".in");
        const std::string outPath = makeTempPath(armor ? ".asc" : ".gpg");
        if (!writeAllBytesToFile(inPath, inputBuffer, static_cast<std::size_t>(inputBufferSize)))
        {
            return FILE_IO_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        if (trustModel == PgpTrustModel::Default)
        {
            args.insert(args.end(), {"--trust-model", "always"});
        }
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        args.push_back("--local-user");
        args.push_back(ownKeyFingerprint);
        if (!cipherPreferenceOverride.empty())
        {
            args.push_back("--personal-cipher-preferences");
            args.push_back(cipherPreferenceOverride);
        }
        for (std::size_t i = 0; i < recipientIds.size(); ++i)
        {
            args.push_back("-r");
            args.push_back(recipientIds[i]);
        }
        if (armor)
        {
            args.push_back("--armor");
        }
        args.push_back("--output");
        args.push_back(outPath);
        args.push_back("--sign");
        args.push_back("--encrypt");
        args.push_back(inPath);

        std::string stdinData(password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');

        const GpgProcessResult result = runGpgProcess(args, stdinData);
        std::remove(inPath.c_str());
        if (!result.started || result.exitCode != 0)
        {
            std::remove(outPath.c_str());
            return UNEXPECTED_ERROR;
        }

        const bool readOk = readAllBytesFromFile(outPath, outBytes);
        std::remove(outPath.c_str());
        if (!readOk)
        {
            return FILE_IO_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::encryptSymmetricCommon( const char* passphrase, const int passphraseSize,
                                                    const unsigned char* inputBuffer, const int inputBufferSize,
                                                    const bool armor, std::vector<unsigned char>& outBytes)
{
    try
    {
        if (passphrase == nullptr || passphraseSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (inputBufferSize < 0 || (inputBufferSize > 0 && inputBuffer == nullptr))
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string inPath = makeTempPath(".in");
        const std::string outPath = makeTempPath(armor ? ".asc" : ".gpg");
        if (!writeAllBytesToFile(inPath, inputBuffer, static_cast<std::size_t>(inputBufferSize)))
        {
            return FILE_IO_ERROR;
        }

        // No "-r"/recipient and no "--trust-model always" here (irrelevant for a passphrase-only
        // message; there is no recipient public key to trust) -- otherwise the same
        // --pinentry-mode loopback / --passphrase-fd 0 plumbing decryptCommon below already uses,
        // just on the encrypt side and with "--symmetric" instead of "--decrypt"/"--encrypt".
        std::vector<std::string> args = baseArgs();
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        if (!cipherPreferenceOverride.empty())
        {
            args.push_back("--personal-cipher-preferences");
            args.push_back(cipherPreferenceOverride);
        }
        if (armor)
        {
            args.push_back("--armor");
        }
        args.push_back("--output");
        args.push_back(outPath);
        args.push_back("--symmetric");
        args.push_back(inPath);

        std::string stdinData(passphrase, static_cast<std::size_t>(passphraseSize));
        stdinData.push_back('\n');

        const GpgProcessResult result = runGpgProcess(args, stdinData);
        std::remove(inPath.c_str());
        if (!result.started || result.exitCode != 0)
        {
            std::remove(outPath.c_str());
            return UNEXPECTED_ERROR;
        }

        const bool readOk = readAllBytesFromFile(outPath, outBytes);
        std::remove(outPath.c_str());
        if (!readOk)
        {
            return FILE_IO_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::listKeyringColonOutput(std::string& colonOutputOut)
{
    try
    {
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        args.push_back("--with-colons");
        args.push_back("--fingerprint");
        args.push_back("--list-keys");
        const GpgProcessResult result = runGpgProcess(args, std::string());
        if (!result.started)
        {
            return UNEXPECTED_ERROR;
        }

        // Not checking result.exitCode here: gpg has been observed (see this class's header
        // comment and the ImportPeerPublicKey/RevokeKeyArmored quirk-tolerance notes elsewhere in
        // this file) to report a non-zero exit for unrelated trustdb bookkeeping even when the
        // listing itself succeeded -- the combined output text is the real verdict, same
        // philosophy applied consistently throughout this file.
        colonOutputOut = result.output;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::decryptCommon( const char* password, const int passwordSize,
                                           const unsigned char* inputBuffer, const int inputBufferSize,
                                           const char* tempSuffix, std::vector<unsigned char>& outPlain)
{
    try
    {
        // Deliberately NOT requiring ownKeyGenerated here (unlike signCommon/clearSignCommon,
        // which genuinely cannot do anything without this instance's own secret key): a
        // symmetric-only (SKESK) message from EncryptBufferSymmetric/EncryptStringArmoredSymmetric
        // needs no identity at all to decrypt, since real gpg's own "--decrypt" autodetects
        // SKESK vs. PKESK from the ciphertext and reads the passphrase off passphrase-fd either
        // way (verified against this machine's gpg.exe while adding symmetric-encryption support
        // to this class). A caller attempting to decrypt a genuine public-key-encrypted (PKESK)
        // message without ever having called GenerateKeyPair/GenerateKeyPairEcc still fails here,
        // just later and more honestly: gpg itself reports it has no matching secret key, which
        // this method surfaces below as INVALID_DATA exactly like any other decryption failure.
        if (password == nullptr || passwordSize <= 0 || inputBuffer == nullptr || inputBufferSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string inPath = makeTempPath(tempSuffix);
        const std::string outPath = makeTempPath(".out");
        if (!writeAllBytesToFile(inPath, inputBuffer, static_cast<std::size_t>(inputBufferSize)))
        {
            return FILE_IO_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        args.push_back("--output");
        args.push_back(outPath);
        args.push_back("--decrypt");
        args.push_back(inPath);

        std::string stdinData(password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');

        const GpgProcessResult result = runGpgProcess(args, stdinData);
        std::remove(inPath.c_str());
        if (!result.started || result.exitCode != 0)
        {
            std::remove(outPath.c_str());
            return INVALID_DATA;
        }

        const bool readOk = readAllBytesFromFile(outPath, outPlain);
        std::remove(outPath.c_str());
        if (!readOk)
        {
            return FILE_IO_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::decryptAndVerifyCommon( const char* password, const int passwordSize,
                                                     const unsigned char* inputBuffer, const int inputBufferSize,
                                                     const char* tempSuffix, std::vector<unsigned char>& outPlain, bool* isSignatureValid)
{
    try
    {
        if (peerKeyIds.empty() || password == nullptr || passwordSize <= 0 || inputBuffer == nullptr || inputBufferSize <= 0 || isSignatureValid == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string inPath = makeTempPath(tempSuffix);
        const std::string outPath = makeTempPath(".out");
        if (!writeAllBytesToFile(inPath, inputBuffer, static_cast<std::size_t>(inputBufferSize)))
        {
            return FILE_IO_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        args.push_back("--status-fd");
        args.push_back("1");
        args.push_back("--output");
        args.push_back(outPath);
        args.push_back("--decrypt");
        args.push_back(inPath);

        std::string stdinData(password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');

        const GpgProcessResult result = runGpgProcess(args, stdinData);
        std::remove(inPath.c_str());
        if (!result.started || result.exitCode != 0)
        {
            std::remove(outPath.c_str());
            return INVALID_DATA;
        }

        const bool readOk = readAllBytesFromFile(outPath, outPlain);
        std::remove(outPath.c_str());
        if (!readOk)
        {
            return FILE_IO_ERROR;
        }

        // "[GNUPG:] GOODSIG"/"[GNUPG:] BADSIG" status lines (captured on stdout via --status-fd 1
        // above) only appear when the decrypted content actually carried an embedded (one-pass)
        // signature -- their absence means this was a plain encrypted-only message, a structural
        // mismatch for this "and verify" method (use decryptCommon/DecryptBuffer instead).
        const bool sawGoodSig = result.output.find("[GNUPG:] GOODSIG") != std::string::npos;
        const bool sawBadSig = result.output.find("[GNUPG:] BADSIG") != std::string::npos;
        if (!sawGoodSig && !sawBadSig)
        {
            return INVALID_DATA;
        }
        *isSignatureValid = sawGoodSig && !sawBadSig;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::signCommon( const char* password, const int passwordSize,
                                        const unsigned char* inputBuffer, const int inputBufferSize,
                                        std::vector<unsigned char>& outSignature)
{
    try
    {
        if (!ownKeyGenerated)
        {
            return INVALID_ARGUMENT;
        }
        if (password == nullptr || passwordSize <= 0 || inputBufferSize < 0 || (inputBufferSize > 0 && inputBuffer == nullptr))
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string inPath = makeTempPath(".in");
        const std::string sigPath = makeTempPath(".sig");
        if (!writeAllBytesToFile(inPath, inputBuffer, static_cast<std::size_t>(inputBufferSize)))
        {
            return FILE_IO_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        args.push_back("--local-user");
        args.push_back(ownKeyFingerprint);
        args.push_back("--output");
        args.push_back(sigPath);
        args.push_back("--detach-sign");
        args.push_back(inPath);

        std::string stdinData(password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');

        const GpgProcessResult result = runGpgProcess(args, stdinData);
        std::remove(inPath.c_str());
        if (!result.started || result.exitCode != 0)
        {
            std::remove(sigPath.c_str());
            return UNEXPECTED_ERROR;
        }

        const bool readOk = readAllBytesFromFile(sigPath, outSignature);
        std::remove(sigPath.c_str());
        if (!readOk)
        {
            return FILE_IO_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::verifyDetachedCommon( const unsigned char* inputBuffer, const int inputBufferSize,
                                                  const unsigned char* signatureBuffer, const int signatureBufferSize, bool* isValid)
{
    try
    {
        if (peerKeyIds.empty() || isValid == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (inputBufferSize < 0 || (inputBufferSize > 0 && inputBuffer == nullptr) ||
            signatureBuffer == nullptr || signatureBufferSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string docPath = makeTempPath(".doc");
        const std::string sigPath = makeTempPath(".sig");
        if (!writeAllBytesToFile(docPath, inputBuffer, static_cast<std::size_t>(inputBufferSize)) ||
            !writeAllBytesToFile(sigPath, signatureBuffer, static_cast<std::size_t>(signatureBufferSize)))
        {
            std::remove(docPath.c_str());
            std::remove(sigPath.c_str());
            return FILE_IO_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        args.push_back("--verify");
        args.push_back(sigPath);
        args.push_back(docPath);

        const GpgProcessResult result = runGpgProcess(args, std::string());
        std::remove(docPath.c_str());
        std::remove(sigPath.c_str());
        if (!result.started)
        {
            return UNEXPECTED_ERROR;
        }

        *isValid = (result.exitCode == 0);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::clearSignCommon( const char* password, const int passwordSize,
                                             const char* inputString, const int inputStringSize,
                                             std::string& outArmored)
{
    try
    {
        if (!ownKeyGenerated)
        {
            return INVALID_ARGUMENT;
        }
        if (password == nullptr || passwordSize <= 0 || inputString == nullptr || inputStringSize < 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string inPath = makeTempPath(".txt");
        const std::string outPath = makeTempPath(".asc");
        if (!writeAllBytesToFile(inPath, reinterpret_cast<const unsigned char*>(inputString), static_cast<std::size_t>(inputStringSize)))
        {
            return FILE_IO_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        args.push_back("--local-user");
        args.push_back(ownKeyFingerprint);
        args.push_back("--output");
        args.push_back(outPath);
        args.push_back("--clear-sign");
        args.push_back(inPath);

        std::string stdinData(password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');

        const GpgProcessResult result = runGpgProcess(args, stdinData);
        std::remove(inPath.c_str());
        if (!result.started || result.exitCode != 0)
        {
            std::remove(outPath.c_str());
            return UNEXPECTED_ERROR;
        }

        std::vector<unsigned char> outBytes;
        const bool readOk = readAllBytesFromFile(outPath, outBytes);
        std::remove(outPath.c_str());
        if (!readOk)
        {
            return FILE_IO_ERROR;
        }
        outArmored.assign(outBytes.begin(), outBytes.end());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::verifyClearSignedCommon(const char* clearSignedString, const int clearSignedStringSize, bool* isValid)
{
    try
    {
        if (peerKeyIds.empty() || isValid == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (clearSignedString == nullptr || clearSignedStringSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string path = makeTempPath(".asc");
        if (!writeAllBytesToFile(path, reinterpret_cast<const unsigned char*>(clearSignedString), static_cast<std::size_t>(clearSignedStringSize)))
        {
            return FILE_IO_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        args.push_back("--verify");
        args.push_back(path);

        const GpgProcessResult result = runGpgProcess(args, std::string());
        std::remove(path.c_str());
        if (!result.started)
        {
            return UNEXPECTED_ERROR;
        }

        *isValid = (result.exitCode == 0);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::importPeerPublicKeyCommon(const unsigned char* keyBlockBuffer, const int keyBlockBufferSize, std::string& newKeyIdOut)
{
    try
    {
        if (keyBlockBuffer == nullptr || keyBlockBufferSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string path = makeTempPath(".key");
        if (!writeAllBytesToFile(path, keyBlockBuffer, static_cast<std::size_t>(keyBlockBufferSize)))
        {
            return FILE_IO_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        args.push_back("--status-fd");
        args.push_back("1");
        args.push_back("--import");
        args.push_back(path);

        const GpgProcessResult result = runGpgProcess(args, std::string());
        if (!result.started)
        {
            std::remove(path.c_str());
            return UNEXPECTED_ERROR;
        }

        std::string keyId;
        if (findFirstImportedKeyId(result.output, keyId))
        {
            // gpg has been observed (see this class's header comment and RevokeKeyArmored below)
            // to occasionally report success via its own status/output channel while still
            // exiting non-zero on unrelated trustdb bookkeeping -- an IMPORTED status line is
            // treated as the real verdict here regardless of exit code, same philosophy as
            // RevokeKeyArmored using "did the output file get written" as its own verdict.
            std::remove(path.c_str());
            newKeyIdOut = keyId;
            return NO_ERROR;
        }
        if (result.exitCode != 0)
        {
            std::remove(path.c_str());
            return UNEXPECTED_ERROR;
        }

        // No "IMPORTED" status line but exit code 0 -- gpg's own way of reporting a key that was
        // ALREADY present, unchanged (e.g. importing your own public key back as a "peer", the
        // self-encrypt/self-verify scenario). That is not a failure; read the key's own fingerprint
        // directly from the file (gpg --show-keys works offline, independent of keyring/import
        // state) rather than treating "nothing new imported" as an error.
        std::vector<std::string> showArgs = baseArgs();
        showArgs.push_back("--with-colons");
        showArgs.push_back("--show-keys");
        showArgs.push_back(path);
        const GpgProcessResult showResult = runGpgProcess(showArgs, std::string());
        std::remove(path.c_str());

        std::string fingerprint;
        if (showResult.started && findFirstFingerprintInColonOutput(showResult.output, fingerprint))
        {
            const std::string derivedKeyId = keyIdFromFingerprint(fingerprint);
            if (derivedKeyId.size() == 16)
            {
                newKeyIdOut = derivedKeyId;
                return NO_ERROR;
            }
        }
        return INVALID_DATA;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::revokeKeyCommon( const char* password, const int passwordSize,
                                             const unsigned char reasonCode, const char* reasonText, const int reasonTextSize,
                                             std::string& outArmored, const std::string& designatedTarget)
{
    try
    {
        if (!ownKeyGenerated)
        {
            return INVALID_ARGUMENT;
        }
        if ((passwordSize == 0 && designatedTarget.empty()) || passwordSize < 0 ||
            (passwordSize > 0 && password == nullptr))
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string outPath = makeTempPath(".rev");
        const int gpgMenuChoice = mapRevocationReasonToGpgMenu(reasonCode);
        std::string reasonTextStr = (reasonText != nullptr && reasonTextSize > 0) ? std::string(reasonText, static_cast<std::size_t>(reasonTextSize)) : std::string();
        reasonTextStr = sanitizeSingleLine(reasonTextStr);

        // gpg's "ask_revocation_reason.text" prompt is a multi-line entry terminated by one blank
        // line: when reasonTextStr is non-empty it occupies its own line before that blank
        // terminator, but when it is empty the SAME blank line serves as both the (empty) reason
        // text and its own terminator -- feeding an extra blank line in that case (verified
        // empirically against this machine's gpg.exe while building this class) desynchronizes
        // every prompt after it, including the passphrase read, and the whole script fails.
        std::ostringstream stdinScript;
        stdinScript << "y\n" << gpgMenuChoice << "\n";
        if (!reasonTextStr.empty())
        {
            stdinScript << reasonTextStr << "\n";
        }
        stdinScript << "\ny\n" << std::string(passwordSize == 0 ? "" : password, static_cast<std::size_t>(passwordSize)) << "\n";

        // NOT baseArgs() here: "--generate-revocation" drives an interactive command-fd/pinentry
        // script (see the stdinScript built above), and gpg rejects that combination outright
        // with "can't do this in batch mode" when --batch is also present (verified empirically
        // against this machine's gpg.exe while building this class) -- every other method in this
        // file uses --batch because it never needs an interactive prompt sequence, but this one
        // must omit it.
        std::vector<std::string> args;
        args.push_back(gpgExePath);
        args.push_back("--homedir");
        args.push_back(homeDir);
        args.push_back("--yes");
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--command-fd");
        args.push_back("0");
        args.push_back("--output");
        args.push_back(outPath);
        if (designatedTarget.empty())
        {
            args.insert(args.end(), {"--generate-revocation", ownKeyFingerprint});
        }
        else
        {
            args.insert(args.end(), {"--no-tty", "--local-user", ownKeyFingerprint + '!',
                                     "--generate-designated-revocation", designatedTarget});
        }

        const GpgProcessResult result = runGpgProcess(args, stdinScript.str());
        if (!result.started)
        {
            return UNEXPECTED_ERROR;
        }

        // Same quirk-tolerance philosophy as ImportPeerPublicKey above: the real verdict is
        // whether gpg actually produced a non-empty revocation certificate file, not its exit
        // code (observed, while building this class, to sometimes be non-zero on unrelated
        // trustdb bookkeeping even after a successful --generate-revocation).
        std::vector<unsigned char> outBytes;
        const bool readOk = readAllBytesFromFile(outPath, outBytes);
        std::remove(outPath.c_str());
        if (!readOk || outBytes.empty())
        {
            return UNEXPECTED_ERROR;
        }
        outArmored.assign(outBytes.begin(), outBytes.end());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::addUserIdCommon(const char* password, const int passwordSize, const std::string& newUserId, const bool makePrimary)
{
    try
    {
        if (!ownKeyGenerated || password == nullptr || passwordSize <= 0 || newUserId.empty())
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        std::string stdinData(password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');

        std::vector<std::string> args = baseArgs();
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        args.push_back("--quick-add-uid");
        args.push_back(ownKeyFingerprint);
        args.push_back(newUserId);
        const GpgProcessResult result = runGpgProcess(args, stdinData);
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }

        if (makePrimary)
        {
            return setPrimaryUserIdCommon(password, passwordSize, newUserId);
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::revokeUserIdCommon(const char* password, const int passwordSize, const std::string& userId)
{
    try
    {
        if (!ownKeyGenerated || password == nullptr || passwordSize <= 0 || userId.empty())
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        std::string stdinData(password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');

        std::vector<std::string> args = baseArgs();
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        args.push_back("--quick-revoke-uid");
        args.push_back(ownKeyFingerprint);
        args.push_back(userId);
        const GpgProcessResult result = runGpgProcess(args, stdinData);
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::setPrimaryUserIdCommon(const char* password, const int passwordSize, const std::string& userId)
{
    try
    {
        if (!ownKeyGenerated || password == nullptr || passwordSize <= 0 || userId.empty())
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        std::string stdinData(password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');

        std::vector<std::string> args = baseArgs();
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        args.push_back("--quick-set-primary-uid");
        args.push_back(ownKeyFingerprint);
        args.push_back(userId);
        const GpgProcessResult result = runGpgProcess(args, stdinData);
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::addKeyCommon(const char* password, const int passwordSize, const std::string& usageSpec, const unsigned int expirationSeconds)
{
    try
    {
        if (!ownKeyGenerated || password == nullptr || passwordSize <= 0 || usageSpec.empty())
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        // NOT the literal "default" keyword -- verified empirically against this machine's gpg.exe
        // (2.5.21) while building this method that omitting/defaulting the ALGO argument does NOT
        // reuse the primary key's own algorithm; it always falls back to gpg's own globally
        // configured default-new-key-algo (ed25519/cv25519), even for an RSA primary. To actually
        // match the primary key's own algorithm family (this method's documented contract, mirroring
        // native CPgpEngine::AddSubkey's no-algorithm-parameter design), query it explicitly from
        // "--with-colons --list-keys" own pub: record (field 3 = length-in-bits, field 4 = pubkey
        // algo id: 1 = RSA, 22 = EdDSA/ed25519, 18 = ECDH/cv25519) and pass gpg's own matching ALGO
        // keyword instead.
        std::vector<std::string> listArgs = baseArgs();
        listArgs.push_back("--with-colons");
        listArgs.push_back("--list-keys");
        listArgs.push_back(ownKeyFingerprint);
        const GpgProcessResult listResult = runGpgProcess(listArgs, std::string());
        if (!listResult.started)
        {
            return UNEXPECTED_ERROR;
        }
        std::string algoSpec;
        std::istringstream lineStream(listResult.output);
        std::string line;
        while (std::getline(lineStream, line))
        {
            if (line.rfind("pub:", 0) == 0)
            {
                std::vector<std::string> fields;
                std::istringstream fieldStream(line);
                std::string field;
                while (std::getline(fieldStream, field, ':'))
                {
                    fields.push_back(field);
                }
                if (fields.size() > 3)
                {
                    const int pubkeyAlgoId = std::atoi(fields[3].c_str());
                    if (pubkeyAlgoId == 1) // RSA
                    {
                        algoSpec = "rsa" + fields[2];
                    }
                    else if (pubkeyAlgoId == 22 || pubkeyAlgoId == 27)
                    {
                        algoSpec = (usageSpec.find("encrypt") != std::string::npos) ? "cv25519" : "ed25519";
                    }
                    else if (pubkeyAlgoId == 19 && fields.size() > 16)
                    {
                        algoSpec = fields[16];
                    }
                }
                break;
            }
        }
        if (algoSpec.empty())
        {
            return UNEXPECTED_ERROR;
        }

        const std::string expireSpec = (expirationSeconds == 0) ? std::string("0") : (std::string("seconds=") + std::to_string(expirationSeconds));

        std::string stdinData(password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');

        std::vector<std::string> args = baseArgs();
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        args.push_back("--quick-add-key");
        args.push_back(ownKeyFingerprint);
        args.push_back(algoSpec);
        args.push_back(usageSpec);
        args.push_back(expireSpec);
        const GpgProcessResult result = runGpgProcess(args, stdinData);
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::setExpireCommon(const char* password, const int passwordSize, const unsigned int expirationSeconds, const std::string& subkeyFingerprintOrEmpty)
{
    try
    {
        if (!ownKeyGenerated || password == nullptr || passwordSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string expireSpec = (expirationSeconds == 0) ? std::string("0") : (std::string("seconds=") + std::to_string(expirationSeconds));

        std::string stdinData(password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');

        std::vector<std::string> args = baseArgs();
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        args.push_back("--quick-set-expire");
        args.push_back(ownKeyFingerprint);
        args.push_back(expireSpec);
        if (!subkeyFingerprintOrEmpty.empty())
        {
            args.push_back(subkeyFingerprintOrEmpty);
        }
        const GpgProcessResult result = runGpgProcess(args, stdinData);
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

// "passwd" equivalent -- unlike every --quick-* command above (one single passphrase, suppliable
// via --passphrase-fd loopback), "--change-passphrase" needs the OLD passphrase and then the NEW
// one (typed twice, for confirmation) in sequence. Loopback pinentry answers every GET_PASSPHRASE
// request in a run with the SAME one value, so it cannot supply two different values -- this is
// why this method (like revokeKeyCommon/setKeyDisabledCommon below) drives gpg interactively over
// --command-fd instead, with NO --batch (same "can't do this in batch mode" constraint
// revokeKeyCommon's own comment documents).
int CPgpEngineWrapper::Impl::changePassphraseCommon(const char* oldPassword, const int oldPasswordSize, const char* newPassword, const int newPasswordSize)
{
    try
    {
        if (!ownKeyGenerated || oldPassword == nullptr || oldPasswordSize <= 0 || newPassword == nullptr || newPasswordSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        std::ostringstream stdinScript;
        stdinScript << std::string(oldPassword, static_cast<std::size_t>(oldPasswordSize)) << "\n"
                    << std::string(newPassword, static_cast<std::size_t>(newPasswordSize)) << "\n"
                    << std::string(newPassword, static_cast<std::size_t>(newPasswordSize)) << "\n";

        std::vector<std::string> args;
        args.push_back(gpgExePath);
        args.push_back("--homedir");
        args.push_back(homeDir);
        args.push_back("--yes");
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--command-fd");
        args.push_back("0");
        args.push_back("--change-passphrase");
        args.push_back(ownKeyFingerprint);

        const GpgProcessResult result = runGpgProcess(args, stdinScript.str());
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

// "disable"/"enable" equivalent -- a local public-keyring attribute only (no secret-key material
// touched, no passphrase needed), driven over the interactive "--edit-key" menu since there is no
// "--quick-*" shortcut for it. Same --command-fd-without---batch constraint as
// changePassphraseCommon/revokeKeyCommon above.
int CPgpEngineWrapper::Impl::setKeyDisabledCommon(const bool disabled)
{
    try
    {
        if (!ownKeyGenerated)
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        const std::string stdinScript = disabled ? std::string("disable\nsave\n") : std::string("enable\nsave\n");

        std::vector<std::string> args;
        args.push_back(gpgExePath);
        args.push_back("--homedir");
        args.push_back(homeDir);
        args.push_back("--yes");
        args.push_back("--command-fd");
        args.push_back("0");
        args.push_back("--edit-key");
        args.push_back(ownKeyFingerprint);

        const GpgProcessResult result = runGpgProcess(args, stdinScript);
        if (!result.started)
        {
            return UNEXPECTED_ERROR;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

constexpr unsigned int ownerTrustMask = 0x0F;
constexpr unsigned int ownerTrustDisabled = 0x80;

int CPgpEngineWrapper::Impl::readOwnerTrust(const std::string& fingerprint, unsigned int& value) const
{
    value = 0;
    if (!gpgFound)
    {
        return NOT_IMPLEMENTED;
    }
    if (!homeDirReady)
    {
        return UNEXPECTED_ERROR;
    }

    auto args = baseArgs();
    args.push_back("--export-ownertrust");
    auto result = runGpgProcess(args, {});
    if (result.started && result.exitCode != 0)
    {
        // Listing keys initializes the trust database in a fresh home directory.
        args.back() = "--list-keys";
        const auto initialized = runGpgProcess(args, {});
        if (initialized.started && initialized.exitCode == 0)
        {
            args.back() = "--export-ownertrust";
            result = runGpgProcess(args, {});
        }
    }
    if (!result.started || result.exitCode != 0)
    {
        return UNEXPECTED_ERROR;
    }

    const std::string prefix = fingerprint + ':';
    std::istringstream lines(result.output);
    std::string line;
    while (std::getline(lines, line))
    {
        if (line.compare(0, prefix.size(), prefix) == 0)
        {
            const auto end = line.find(':', prefix.size());
            if (end == std::string::npos)
            {
                return INVALID_DATA;
            }
            const auto parsed = std::from_chars(line.data() + prefix.size(), line.data() + end, value);
            return parsed.ec == std::errc{} && parsed.ptr == line.data() + end ? NO_ERROR : INVALID_DATA;
        }
    }
    return NO_ERROR;
}

int CPgpEngineWrapper::Impl::getKeyDisabledCommon(bool* isDisabledOut) const
{
    if (!ownKeyGenerated || isDisabledOut == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    unsigned int value = 0;
    const int status = readOwnerTrust(ownKeyFingerprint, value);
    if (status == NO_ERROR)
    {
        *isDisabledOut = (value & ownerTrustDisabled) != 0;
    }
    return status;
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::listPacketsCommon(const unsigned char* inputBuffer, const int inputBufferSize, GpgInspectedListing& outListing, std::string* rawListingTextOut)
{
    try
    {
        if (inputBuffer == nullptr || inputBufferSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        // A clear-signed message is mostly plain text, and gpg's own --list-packets reports only
        // its literal-text framing for the whole thing, never mentioning the signature -- so the
        // trailing armored signature block, which IS ordinary OpenPGP packets, is what gets handed
        // to gpg instead (verified against GnuPG 2.5.21: listing the extracted block reports the
        // signature packet with its sigclass and digest algorithm exactly as for a detached one).
        const unsigned char* listInput = inputBuffer;
        int listInputSize = inputBufferSize;
        std::string extractedSignatureBlock;
        if (inputBufferSize >= 34 && std::memcmp(inputBuffer, "-----BEGIN PGP SIGNED MESSAGE-----", 34) == 0)
        {
            const std::string text(reinterpret_cast<const char*>(inputBuffer), static_cast<std::size_t>(inputBufferSize));
            const std::size_t signatureBeginPos = text.find("-----BEGIN PGP SIGNATURE-----");
            if (signatureBeginPos == std::string::npos)
            {
                return INVALID_DATA;
            }
            extractedSignatureBlock = text.substr(signatureBeginPos);
            listInput = reinterpret_cast<const unsigned char*>(extractedSignatureBlock.data());
            listInputSize = static_cast<int>(extractedSignatureBlock.size());
        }

        const std::string inputPath = makeTempPath(".inspect");
        if (!writeAllBytesToFile(inputPath, listInput, static_cast<std::size_t>(listInputSize)))
        {
            return FILE_IO_ERROR;
        }

        std::vector<std::string> args = baseArgs();
        // Refusing the passphrase prompt up front is what keeps this genuinely read-only and fast;
        // see this method's section comment in the anonymous namespace above for the full
        // reasoning and the one unavoidable exception (an unprotected secret key in the keyring).
        args.push_back("--pinentry-mode");
        args.push_back("cancel");
        args.push_back("--list-packets");
        args.push_back(inputPath);
        const GpgProcessResult result = runGpgProcess(args, std::string());
        std::remove(inputPath.c_str());
        if (!result.started)
        {
            return UNEXPECTED_ERROR;
        }

        // Not checking result.exitCode, same reasoning as listKeyringColonOutput above and with an
        // extra reason of its own here: gpg exits non-zero whenever it could not decrypt the
        // message it just listed (which is the NORMAL, intended outcome for these read-only
        // methods), yet still prints the complete outer packet listing. The listing text is the
        // verdict.
        parseGpgPacketListing(result.output, outListing);
        if (rawListingTextOut != nullptr)
        {
            *rawListingTextOut = result.output;
        }
        if (!outListing.sawAnyPacket)
        {
            return INVALID_DATA;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

CPgpEngineWrapper::~CPgpEngineWrapper()
{
}
// -----------------------------------------------------------------------------

CPgpEngineWrapper::CPgpEngineWrapper()
{
    try
    {
        impl_.reset(new Impl());
    }
    catch (...)
    {
        impl_.reset();
    }
}
// -----------------------------------------------------------------------------

CPgpEngineWrapper::CPgpEngineWrapper(const int rsaKeyBits)
{
    try
    {
        impl_.reset(new Impl());
        if (impl_)
        {
            impl_->rsaKeyBits = rsaKeyBits;
        }
    }
    catch (...)
    {
        impl_.reset();
    }
}
// -----------------------------------------------------------------------------

bool CPgpEngineWrapper::IsGnuPgAvailable(void) const
{
    try
    {
        return impl_ && impl_->gpgFound;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::SetHomeDir(const char* homeDir, const int homeDirSize)
{
    try
    {
        if (!impl_)
        {
            return UNEXPECTED_ERROR;
        }
        return impl_->setHomeDirInternal(homeDir, homeDirSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::LoadOwnIdentity(void)
{
    try
    {
        if (!impl_)
        {
            return UNEXPECTED_ERROR;
        }
        return impl_->loadOwnIdentityInternal();
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::LoadOwnIdentity(const char* fingerprint, int fingerprintSize)
{
    try
    {
        auto normalized = normalizeV4Fingerprint(fingerprint, fingerprintSize);
        if (!impl_ || normalized.empty())
        {
            return INVALID_ARGUMENT;
        }
        return impl_->loadOwnIdentityInternal(std::move(normalized));
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}

int CPgpEngineWrapper::ListOwnIdentities(int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const
{
    if (outputBufferSize == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *outputBufferSize = 0;
    if (!impl_ || outputBufferCapacity < 0)
    {
        return INVALID_ARGUMENT;
    }
    try
    {
        std::vector<std::string> fingerprints;
        const int status = impl_->listOwnIdentityFingerprints(fingerprints);
        if (status != NO_ERROR)
        {
            return status;
        }
        std::string records;
        for (const auto& fingerprint : fingerprints)
        {
            records += fingerprint;
            records += '\n';
        }
        if (records.size() > INT_MAX)
        {
            return UNEXPECTED_ERROR;
        }
        return writeWrapperInspectionRecords(records, outputBufferCapacity, outputBuffer, outputBufferSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}

int CPgpEngineWrapper::SetCipherPreference(const char* cipherName, const int cipherNameSize)
{
    try
    {
        if (!impl_)
        {
            return UNEXPECTED_ERROR;
        }
        impl_->cipherPreferenceOverride = (cipherName != nullptr && cipherNameSize > 0)
            ? std::string(cipherName, static_cast<std::size_t>(cipherNameSize))
            : std::string();
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GenerateKeyPair(const char* userId, const int userIdSize, const char* password, const int passwordSize)
{
    return GenerateKeyPair(userId, userIdSize, password, passwordSize, 0);
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GenerateKeyPair(const char* userId, const int userIdSize, const char* password, const int passwordSize, const unsigned int expirationSeconds)
{
    try
    {
        if (!impl_)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->generateKeyPairInternal(userId, userIdSize, password, passwordSize, expirationSeconds, nullptr);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GenerateKeyPairEcc(const char* userId, const int userIdSize, const char* password, const int passwordSize)
{
    return GenerateKeyPairEcc(userId, userIdSize, password, passwordSize, 0);
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GenerateKeyPairEcc(const char* userId, const int userIdSize, const char* password, const int passwordSize, const unsigned int expirationSeconds)
{
    try
    {
        if (!impl_)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->generateKeyPairInternal(userId, userIdSize, password, passwordSize, expirationSeconds, "ed25519");
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

unsigned int CPgpEngineWrapper::GetKeyExpirationSeconds(void) const
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated)
        {
            return 0;
        }
        return impl_->keyExpirationSeconds;
    }
    catch (...)
    {
        return 0;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetPublicKeyArmoredSize(void) const
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated)
        {
            return 0;
        }
        return static_cast<int>(impl_->ownPublicKeyArmored.size());
    }
    catch (...)
    {
        return 0;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetSecretKeyArmoredSize(void) const
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated)
        {
            return 0;
        }
        return static_cast<int>(impl_->ownSecretKeyArmored.size());
    }
    catch (...)
    {
        return 0;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::ExportPublicKeyArmored(const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        const std::string& armored = impl_->ownPublicKeyArmored;
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(armored.size()))
        {
            *outputBufferSize = static_cast<int>(armored.size());
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, armored.data(), armored.size());
        *outputBufferSize = static_cast<int>(armored.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::ExportSecretKeyArmored(const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        const std::string& armored = impl_->ownSecretKeyArmored;
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(armored.size()))
        {
            *outputBufferSize = static_cast<int>(armored.size());
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, armored.data(), armored.size());
        *outputBufferSize = static_cast<int>(armored.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetKeyId(char* outputBuffer, const int outputBufferCapacity) const
{
    try
    {
        if (!impl_ || outputBuffer == nullptr || outputBufferCapacity < 17)
        {
            return BUFFER_TOO_SMALL;
        }
        if (!impl_->ownKeyGenerated)
        {
            outputBuffer[0] = '\0';
            return NO_ERROR;
        }
        std::memcpy(outputBuffer, impl_->ownKeyId.data(), 16);
        outputBuffer[16] = '\0';
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetKeyFingerprint(char* outputBuffer, const int outputBufferCapacity) const
{
    try
    {
        if (!impl_ || outputBuffer == nullptr || outputBufferCapacity < 41)
        {
            return BUFFER_TOO_SMALL;
        }
        if (!impl_->ownKeyGenerated || impl_->ownKeyFingerprint.size() != 40)
        {
            outputBuffer[0] = '\0';
            return NO_ERROR;
        }
        std::memcpy(outputBuffer, impl_->ownKeyFingerprint.data(), 40);
        outputBuffer[40] = '\0';
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::RevokeKeyArmored( const char* password, const int passwordSize,
                                        const unsigned char reasonCode, const char* reasonText, const int reasonTextSize,
                                        const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::string armored;
        const int status = impl_->revokeKeyCommon(password, passwordSize, reasonCode, reasonText, reasonTextSize, armored);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(armored.size()))
        {
            *outputBufferSize = static_cast<int>(armored.size());
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, armored.data(), armored.size());
        *outputBufferSize = static_cast<int>(armored.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::AddUserId(const char* password, const int passwordSize, const char* newUserId, const int newUserIdSize, const bool makePrimary)
{
    try
    {
        if (!impl_ || newUserId == nullptr || newUserIdSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->addUserIdCommon(password, passwordSize, std::string(newUserId, static_cast<std::size_t>(newUserIdSize)), makePrimary);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::RevokeUserId(const char* password, const int passwordSize, const char* userId, const int userIdSize)
{
    try
    {
        if (!impl_ || userId == nullptr || userIdSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->revokeUserIdCommon(password, passwordSize, std::string(userId, static_cast<std::size_t>(userIdSize)));
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::SetPrimaryUserId(const char* password, const int passwordSize, const char* userId, const int userIdSize)
{
    try
    {
        if (!impl_ || userId == nullptr || userIdSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->setPrimaryUserIdCommon(password, passwordSize, std::string(userId, static_cast<std::size_t>(userIdSize)));
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::AddSubkey(const char* password, const int passwordSize, const char* usageSpec, const int usageSpecSize, const unsigned int expirationSeconds)
{
    try
    {
        if (!impl_ || usageSpec == nullptr || usageSpecSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->addKeyCommon(password, passwordSize, std::string(usageSpec, static_cast<std::size_t>(usageSpecSize)), expirationSeconds);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::SetKeyExpiration(const char* password, const int passwordSize, const unsigned int expirationSeconds, const char* subkeyFingerprint, const int subkeyFingerprintSize)
{
    try
    {
        if (!impl_)
        {
            return INVALID_ARGUMENT;
        }
        const std::string subkeyFpr = (subkeyFingerprint != nullptr && subkeyFingerprintSize > 0) ? std::string(subkeyFingerprint, static_cast<std::size_t>(subkeyFingerprintSize)) : std::string();
        return impl_->setExpireCommon(password, passwordSize, expirationSeconds, subkeyFpr);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::ChangePassword(const char* oldPassword, const int oldPasswordSize, const char* newPassword, const int newPasswordSize)
{
    try
    {
        if (!impl_)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->changePassphraseCommon(oldPassword, oldPasswordSize, newPassword, newPasswordSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::SetKeyDisabled(const bool disabled)
{
    try
    {
        if (!impl_)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->setKeyDisabledCommon(disabled);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetKeyDisabled(bool* isDisabled) const
{
    try
    {
        if (!impl_ || isDisabled == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->getKeyDisabledCommon(isDisabled);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::ImportPeerPublicKey(const unsigned char* keyBlockBuffer, const int keyBlockBufferSize)
{
    try
    {
        if (!impl_)
        {
            return INVALID_ARGUMENT;
        }
        std::string newKeyId;
        const int status = impl_->importPeerPublicKeyCommon(keyBlockBuffer, keyBlockBufferSize, newKeyId);
        if (status != NO_ERROR)
        {
            return status;
        }
        impl_->peerKeyIds.push_back(newKeyId);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetPeerKeyId(char* outputBuffer, const int outputBufferCapacity) const
{
    try
    {
        if (!impl_ || outputBuffer == nullptr || outputBufferCapacity < 17)
        {
            return BUFFER_TOO_SMALL;
        }
        if (impl_->peerKeyIds.empty())
        {
            outputBuffer[0] = '\0';
            return NO_ERROR;
        }
        const std::string& lastId = impl_->peerKeyIds.back();
        std::memcpy(outputBuffer, lastId.data(), 16);
        outputBuffer[16] = '\0';
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetImportedPeerKeyCount(void) const
{
    try
    {
        if (!impl_)
        {
            return 0;
        }
        return static_cast<int>(impl_->peerKeyIds.size());
    }
    catch (...)
    {
        return 0;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetImportedPeerKeyId(const int peerIndex, char* outputBuffer, const int outputBufferCapacity) const
{
    try
    {
        if (!impl_ || peerIndex < 0 || peerIndex >= static_cast<int>(impl_->peerKeyIds.size()))
        {
            return INVALID_ARGUMENT;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < 17)
        {
            return BUFFER_TOO_SMALL;
        }
        const std::string& id = impl_->peerKeyIds[static_cast<std::size_t>(peerIndex)];
        std::memcpy(outputBuffer, id.data(), 16);
        outputBuffer[16] = '\0';
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetKeyringListing(const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::string colonOutput;
        const int status = impl_->listKeyringColonOutput(colonOutput);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(colonOutput.size()))
        {
            *outputBufferSize = static_cast<int>(colonOutput.size());
            return BUFFER_TOO_SMALL;
        }
        if (!colonOutput.empty())
        {
            std::memcpy(outputBuffer, colonOutput.data(), colonOutput.size());
        }
        *outputBufferSize = static_cast<int>(colonOutput.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetKeyringKeyCount(void) const
{
    try
    {
        if (!impl_)
        {
            return 0;
        }
        std::string colonOutput;
        if (impl_->listKeyringColonOutput(colonOutput) != NO_ERROR)
        {
            return 0;
        }
        std::vector<std::string> keyIds;
        parseKeyIdsFromColonListing(colonOutput, keyIds);
        return static_cast<int>(keyIds.size());
    }
    catch (...)
    {
        return 0;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetKeyringKeyId(const int keyIndex, char* outputBuffer, const int outputBufferCapacity) const
{
    try
    {
        if (!impl_ || keyIndex < 0)
        {
            return INVALID_ARGUMENT;
        }
        std::string colonOutput;
        if (impl_->listKeyringColonOutput(colonOutput) != NO_ERROR)
        {
            return UNEXPECTED_ERROR;
        }
        std::vector<std::string> keyIds;
        parseKeyIdsFromColonListing(colonOutput, keyIds);
        if (keyIndex >= static_cast<int>(keyIds.size()))
        {
            return INVALID_ARGUMENT;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < 17)
        {
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, keyIds[static_cast<std::size_t>(keyIndex)].data(), 16);
        outputBuffer[16] = '\0';
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::DeletePeerPublicKey(const char* keyId, const int keyIdSize)
{
    try
    {
        if (!impl_ || keyId == nullptr || keyIdSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        std::string id(keyId, static_cast<std::size_t>(keyIdSize));
        for (std::size_t i = 0; i < id.size(); ++i)
        {
            id[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(id[i])));
        }
        if (impl_->ownKeyGenerated && id == impl_->ownKeyId)
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!impl_->homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        std::vector<std::string> args = impl_->baseArgs();
        args.push_back("--delete-key");
        args.push_back(id);
        const GpgProcessResult result = runGpgProcess(args, std::string());
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }

        for (std::size_t i = 0; i < impl_->peerKeyIds.size(); ++i)
        {
            if (impl_->peerKeyIds[i] == id)
            {
                impl_->peerKeyIds.erase(impl_->peerKeyIds.begin() + static_cast<std::ptrdiff_t>(i));
                break;
            }
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::DeleteOwnIdentity(void)
{
    try
    {
        if (!impl_)
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->ownKeyGenerated)
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!impl_->homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        // Batch mode requires the full fingerprint for this specific command (a bare 16-hex-char
        // Key ID is rejected with "can't do this in batch mode" -- verified against this machine's
        // gpg.exe while building this feature), unlike --delete-key above and every other
        // key-id-taking gpg invocation elsewhere in this file.
        std::vector<std::string> args = impl_->baseArgs();
        args.push_back("--delete-secret-and-public-key");
        args.push_back(impl_->ownKeyFingerprint);
        const GpgProcessResult result = runGpgProcess(args, std::string());
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }

        impl_->ownKeyGenerated = false;
        impl_->ownKeyId.clear();
        impl_->ownKeyFingerprint.clear();
        impl_->ownPublicKeyArmored.clear();
        impl_->ownSecretKeyArmored.clear();
        impl_->keyExpirationSeconds = 0;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::SendKey(const char* keyserverUrl, const int keyserverUrlSize)
{
    try
    {
        if (!impl_ || keyserverUrl == nullptr || keyserverUrlSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->sendKeyCommon(std::string(keyserverUrl, static_cast<std::size_t>(keyserverUrlSize)));
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::ReceiveKey(const char* keyserverUrl, const int keyserverUrlSize, const char* keyId, const int keyIdSize)
{
    try
    {
        if (!impl_ || keyserverUrl == nullptr || keyserverUrlSize <= 0 || keyId == nullptr || keyIdSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->receiveKeyCommon( std::string(keyserverUrl, static_cast<std::size_t>(keyserverUrlSize)),
                                       std::string(keyId, static_cast<std::size_t>(keyIdSize)));
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::RefreshKeys(const char* keyserverUrl, const int keyserverUrlSize)
{
    try
    {
        if (!impl_ || keyserverUrl == nullptr || keyserverUrlSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->refreshKeysCommon(std::string(keyserverUrl, static_cast<std::size_t>(keyserverUrlSize)));
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptBuffer(const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (impl_->peerKeyIds.empty())
        {
            return INVALID_ARGUMENT;
        }
        std::vector<std::string> recipients(1, impl_->peerKeyIds.back());
        std::vector<unsigned char> cipherBytes;
        const int status = impl_->encryptCommon(inputBuffer, inputBufferSize, recipients, false, -1, cipherBytes);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(cipherBytes.size()))
        {
            *outputBufferSize = static_cast<int>(cipherBytes.size());
            return BUFFER_TOO_SMALL;
        }
        if (!cipherBytes.empty())
        {
            std::memcpy(outputBuffer, cipherBytes.data(), cipherBytes.size());
        }
        *outputBufferSize = static_cast<int>(cipherBytes.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptBuffer(const unsigned char* inputBuffer, const int inputBufferSize, const PgpCompressionAlgorithm compressionAlgorithm, const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (compressionAlgorithm < PGP_COMPRESSION_ALGORITHM_NONE || compressionAlgorithm > PGP_COMPRESSION_ALGORITHM_BZIP2)
        {
            return INVALID_ARGUMENT;
        }
        if (impl_->peerKeyIds.empty())
        {
            return INVALID_ARGUMENT;
        }
        std::vector<std::string> recipients(1, impl_->peerKeyIds.back());
        std::vector<unsigned char> cipherBytes;
        const int status = impl_->encryptCommon(inputBuffer, inputBufferSize, recipients, false, static_cast<int>(compressionAlgorithm), cipherBytes);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(cipherBytes.size()))
        {
            *outputBufferSize = static_cast<int>(cipherBytes.size());
            return BUFFER_TOO_SMALL;
        }
        if (!cipherBytes.empty())
        {
            std::memcpy(outputBuffer, cipherBytes.data(), cipherBytes.size());
        }
        *outputBufferSize = static_cast<int>(cipherBytes.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptStringArmored(const char* inputString, const int inputStringSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (impl_->peerKeyIds.empty())
        {
            return INVALID_ARGUMENT;
        }
        std::vector<std::string> recipients(1, impl_->peerKeyIds.back());
        std::vector<unsigned char> armoredBytes;
        const int status = impl_->encryptCommon(reinterpret_cast<const unsigned char*>(inputString), inputStringSize, recipients, true, -1, armoredBytes);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(armoredBytes.size()))
        {
            *outputBufferSize = static_cast<int>(armoredBytes.size());
            return BUFFER_TOO_SMALL;
        }
        if (!armoredBytes.empty())
        {
            std::memcpy(outputBuffer, armoredBytes.data(), armoredBytes.size());
        }
        *outputBufferSize = static_cast<int>(armoredBytes.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptStringArmored(const char* inputString, const int inputStringSize, const PgpCompressionAlgorithm compressionAlgorithm, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (compressionAlgorithm < PGP_COMPRESSION_ALGORITHM_NONE || compressionAlgorithm > PGP_COMPRESSION_ALGORITHM_BZIP2)
        {
            return INVALID_ARGUMENT;
        }
        if (impl_->peerKeyIds.empty())
        {
            return INVALID_ARGUMENT;
        }
        std::vector<std::string> recipients(1, impl_->peerKeyIds.back());
        std::vector<unsigned char> armoredBytes;
        const int status = impl_->encryptCommon(reinterpret_cast<const unsigned char*>(inputString), inputStringSize, recipients, true, static_cast<int>(compressionAlgorithm), armoredBytes);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(armoredBytes.size()))
        {
            *outputBufferSize = static_cast<int>(armoredBytes.size());
            return BUFFER_TOO_SMALL;
        }
        if (!armoredBytes.empty())
        {
            std::memcpy(outputBuffer, armoredBytes.data(), armoredBytes.size());
        }
        *outputBufferSize = static_cast<int>(armoredBytes.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptBufferSymmetric( const char* passphrase, const int passphraseSize,
                                              const unsigned char* inputBuffer, const int inputBufferSize,
                                              const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<unsigned char> cipherBytes;
        const int status = impl_->encryptSymmetricCommon(passphrase, passphraseSize, inputBuffer, inputBufferSize, false, cipherBytes);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(cipherBytes.size()))
        {
            *outputBufferSize = static_cast<int>(cipherBytes.size());
            return BUFFER_TOO_SMALL;
        }
        if (!cipherBytes.empty())
        {
            std::memcpy(outputBuffer, cipherBytes.data(), cipherBytes.size());
        }
        *outputBufferSize = static_cast<int>(cipherBytes.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptStringArmoredSymmetric( const char* passphrase, const int passphraseSize,
                                                     const char* inputString, const int inputStringSize,
                                                     const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<unsigned char> armoredBytes;
        const int status = impl_->encryptSymmetricCommon(passphrase, passphraseSize, reinterpret_cast<const unsigned char*>(inputString), inputStringSize, true, armoredBytes);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(armoredBytes.size()))
        {
            *outputBufferSize = static_cast<int>(armoredBytes.size());
            return BUFFER_TOO_SMALL;
        }
        if (!armoredBytes.empty())
        {
            std::memcpy(outputBuffer, armoredBytes.data(), armoredBytes.size());
        }
        *outputBufferSize = static_cast<int>(armoredBytes.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptBufferMultiRecipient( const unsigned char* inputBuffer, const int inputBufferSize,
                                                   const char* const* recipientKeyIds, const int recipientCount,
                                                   const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr || recipientKeyIds == nullptr || recipientCount <= 0)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<std::string> recipients;
        recipients.reserve(static_cast<std::size_t>(recipientCount));
        for (int i = 0; i < recipientCount; ++i)
        {
            if (recipientKeyIds[i] == nullptr)
            {
                return INVALID_ARGUMENT;
            }
            recipients.push_back(recipientKeyIds[i]);
        }
        std::vector<unsigned char> cipherBytes;
        const int status = impl_->encryptCommon(inputBuffer, inputBufferSize, recipients, false, -1, cipherBytes);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(cipherBytes.size()))
        {
            *outputBufferSize = static_cast<int>(cipherBytes.size());
            return BUFFER_TOO_SMALL;
        }
        if (!cipherBytes.empty())
        {
            std::memcpy(outputBuffer, cipherBytes.data(), cipherBytes.size());
        }
        *outputBufferSize = static_cast<int>(cipherBytes.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptBufferMultiRecipient( const unsigned char* inputBuffer, const int inputBufferSize,
                                                   const char* const* recipientKeyIds, const int recipientCount,
                                                   const PgpCompressionAlgorithm compressionAlgorithm,
                                                   const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr || recipientKeyIds == nullptr || recipientCount <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (compressionAlgorithm < PGP_COMPRESSION_ALGORITHM_NONE || compressionAlgorithm > PGP_COMPRESSION_ALGORITHM_BZIP2)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<std::string> recipients;
        recipients.reserve(static_cast<std::size_t>(recipientCount));
        for (int i = 0; i < recipientCount; ++i)
        {
            if (recipientKeyIds[i] == nullptr)
            {
                return INVALID_ARGUMENT;
            }
            recipients.push_back(recipientKeyIds[i]);
        }
        std::vector<unsigned char> cipherBytes;
        const int status = impl_->encryptCommon(inputBuffer, inputBufferSize, recipients, false, static_cast<int>(compressionAlgorithm), cipherBytes);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(cipherBytes.size()))
        {
            *outputBufferSize = static_cast<int>(cipherBytes.size());
            return BUFFER_TOO_SMALL;
        }
        if (!cipherBytes.empty())
        {
            std::memcpy(outputBuffer, cipherBytes.data(), cipherBytes.size());
        }
        *outputBufferSize = static_cast<int>(cipherBytes.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptStringArmoredMultiRecipient( const char* inputString, const int inputStringSize,
                                                          const char* const* recipientKeyIds, const int recipientCount,
                                                          const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr || recipientKeyIds == nullptr || recipientCount <= 0)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<std::string> recipients;
        recipients.reserve(static_cast<std::size_t>(recipientCount));
        for (int i = 0; i < recipientCount; ++i)
        {
            if (recipientKeyIds[i] == nullptr)
            {
                return INVALID_ARGUMENT;
            }
            recipients.push_back(recipientKeyIds[i]);
        }
        std::vector<unsigned char> armoredBytes;
        const int status = impl_->encryptCommon(reinterpret_cast<const unsigned char*>(inputString), inputStringSize, recipients, true, -1, armoredBytes);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(armoredBytes.size()))
        {
            *outputBufferSize = static_cast<int>(armoredBytes.size());
            return BUFFER_TOO_SMALL;
        }
        if (!armoredBytes.empty())
        {
            std::memcpy(outputBuffer, armoredBytes.data(), armoredBytes.size());
        }
        *outputBufferSize = static_cast<int>(armoredBytes.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptStringArmoredMultiRecipient( const char* inputString, const int inputStringSize,
                                                          const char* const* recipientKeyIds, const int recipientCount,
                                                          const PgpCompressionAlgorithm compressionAlgorithm,
                                                          const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr || recipientKeyIds == nullptr || recipientCount <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (compressionAlgorithm < PGP_COMPRESSION_ALGORITHM_NONE || compressionAlgorithm > PGP_COMPRESSION_ALGORITHM_BZIP2)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<std::string> recipients;
        recipients.reserve(static_cast<std::size_t>(recipientCount));
        for (int i = 0; i < recipientCount; ++i)
        {
            if (recipientKeyIds[i] == nullptr)
            {
                return INVALID_ARGUMENT;
            }
            recipients.push_back(recipientKeyIds[i]);
        }
        std::vector<unsigned char> armoredBytes;
        const int status = impl_->encryptCommon(reinterpret_cast<const unsigned char*>(inputString), inputStringSize, recipients, true, static_cast<int>(compressionAlgorithm), armoredBytes);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(armoredBytes.size()))
        {
            *outputBufferSize = static_cast<int>(armoredBytes.size());
            return BUFFER_TOO_SMALL;
        }
        if (!armoredBytes.empty())
        {
            std::memcpy(outputBuffer, armoredBytes.data(), armoredBytes.size());
        }
        *outputBufferSize = static_cast<int>(armoredBytes.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptAndSignBuffer( const char* password, const int passwordSize,
                                            const unsigned char* inputBuffer, const int inputBufferSize,
                                            const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (impl_->peerKeyIds.empty())
        {
            return INVALID_ARGUMENT;
        }
        std::vector<std::string> recipients(1, impl_->peerKeyIds.back());
        std::vector<unsigned char> cipherBytes;
        const int status = impl_->encryptAndSignCommon(inputBuffer, inputBufferSize, recipients, false, password, passwordSize, cipherBytes);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(cipherBytes.size()))
        {
            *outputBufferSize = static_cast<int>(cipherBytes.size());
            return BUFFER_TOO_SMALL;
        }
        if (!cipherBytes.empty())
        {
            std::memcpy(outputBuffer, cipherBytes.data(), cipherBytes.size());
        }
        *outputBufferSize = static_cast<int>(cipherBytes.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptAndSignStringArmored( const char* password, const int passwordSize,
                                                   const char* inputString, const int inputStringSize,
                                                   const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (impl_->peerKeyIds.empty())
        {
            return INVALID_ARGUMENT;
        }
        std::vector<std::string> recipients(1, impl_->peerKeyIds.back());
        std::vector<unsigned char> armoredBytes;
        const int status = impl_->encryptAndSignCommon( reinterpret_cast<const unsigned char*>(inputString), inputStringSize,
                                                        recipients, true, password, passwordSize, armoredBytes);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(armoredBytes.size()))
        {
            *outputBufferSize = static_cast<int>(armoredBytes.size());
            return BUFFER_TOO_SMALL;
        }
        if (!armoredBytes.empty())
        {
            std::memcpy(outputBuffer, armoredBytes.data(), armoredBytes.size());
        }
        *outputBufferSize = static_cast<int>(armoredBytes.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::DecryptBuffer( const char* password, const int passwordSize,
                                     const unsigned char* inputBuffer, const int inputBufferSize,
                                     const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<unsigned char> plaintext;
        const int status = impl_->decryptCommon(password, passwordSize, inputBuffer, inputBufferSize, ".gpg", plaintext);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(plaintext.size()))
        {
            *outputBufferSize = static_cast<int>(plaintext.size());
            return BUFFER_TOO_SMALL;
        }
        if (!plaintext.empty())
        {
            std::memcpy(outputBuffer, plaintext.data(), plaintext.size());
        }
        *outputBufferSize = static_cast<int>(plaintext.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::DecryptStringArmored( const char* password, const int passwordSize,
                                            const char* inputString, const int inputStringSize,
                                            const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<unsigned char> plaintext;
        const int status = impl_->decryptCommon(password, passwordSize, reinterpret_cast<const unsigned char*>(inputString), inputStringSize, ".asc", plaintext);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(plaintext.size()))
        {
            *outputBufferSize = static_cast<int>(plaintext.size());
            return BUFFER_TOO_SMALL;
        }
        if (!plaintext.empty())
        {
            std::memcpy(outputBuffer, plaintext.data(), plaintext.size());
        }
        *outputBufferSize = static_cast<int>(plaintext.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::DecryptAndVerifyBuffer( const char* password, const int passwordSize,
                                              const unsigned char* inputBuffer, const int inputBufferSize,
                                              const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize,
                                              bool* isSignatureValid)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr || isSignatureValid == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<unsigned char> plaintext;
        const int status = impl_->decryptAndVerifyCommon(password, passwordSize, inputBuffer, inputBufferSize, ".gpg", plaintext, isSignatureValid);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(plaintext.size()))
        {
            *outputBufferSize = static_cast<int>(plaintext.size());
            return BUFFER_TOO_SMALL;
        }
        if (!plaintext.empty())
        {
            std::memcpy(outputBuffer, plaintext.data(), plaintext.size());
        }
        *outputBufferSize = static_cast<int>(plaintext.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::DecryptAndVerifyStringArmored( const char* password, const int passwordSize,
                                                      const char* inputString, const int inputStringSize,
                                                      const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize,
                                                      bool* isSignatureValid)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr || isSignatureValid == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<unsigned char> plaintext;
        const int status = impl_->decryptAndVerifyCommon( password, passwordSize,
                                                          reinterpret_cast<const unsigned char*>(inputString), inputStringSize,
                                                          ".asc", plaintext, isSignatureValid);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(plaintext.size()))
        {
            *outputBufferSize = static_cast<int>(plaintext.size());
            return BUFFER_TOO_SMALL;
        }
        if (!plaintext.empty())
        {
            std::memcpy(outputBuffer, plaintext.data(), plaintext.size());
        }
        *outputBufferSize = static_cast<int>(plaintext.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::SignBuffer( const char* password, const int passwordSize,
                                  const unsigned char* inputBuffer, const int inputBufferSize,
                                  const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<unsigned char> signature;
        const int status = impl_->signCommon(password, passwordSize, inputBuffer, inputBufferSize, signature);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(signature.size()))
        {
            *outputBufferSize = static_cast<int>(signature.size());
            return BUFFER_TOO_SMALL;
        }
        if (!signature.empty())
        {
            std::memcpy(outputBuffer, signature.data(), signature.size());
        }
        *outputBufferSize = static_cast<int>(signature.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::VerifyBuffer( const unsigned char* inputBuffer, const int inputBufferSize,
                                    const unsigned char* signatureBuffer, const int signatureBufferSize, bool* isValid)
{
    try
    {
        if (!impl_)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->verifyDetachedCommon(inputBuffer, inputBufferSize, signatureBuffer, signatureBufferSize, isValid);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::ClearSignString( const char* password, const int passwordSize,
                                       const char* inputString, const int inputStringSize,
                                       const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::string armored;
        const int status = impl_->clearSignCommon(password, passwordSize, inputString, inputStringSize, armored);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(armored.size()))
        {
            *outputBufferSize = static_cast<int>(armored.size());
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, armored.data(), armored.size());
        *outputBufferSize = static_cast<int>(armored.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::VerifyClearSignedString(const char* clearSignedString, const int clearSignedStringSize, bool* isValid)
{
    try
    {
        if (!impl_)
        {
            return INVALID_ARGUMENT;
        }
        return impl_->verifyClearSignedCommon(clearSignedString, clearSignedStringSize, isValid);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::EncryptFile(const char* inputFilePath, const char* outputFilePath, ProgressCallback onProgress, void* progressUserData)
{
    try
    {
        if (!impl_ || inputFilePath == nullptr || outputFilePath == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (impl_->peerKeyIds.empty())
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!impl_->homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }
        if (!fileExistsUtf8(inputFilePath))
        {
            return FILE_IO_ERROR;
        }
        if (onProgress != nullptr && !onProgress(0, 0, 0.0, progressUserData))
        {
            return OPERATION_CANCELLED;
        }

        std::vector<std::string> args = impl_->baseArgs();
        if (impl_->trustModel == PgpTrustModel::Default)
        {
            args.insert(args.end(), {"--trust-model", "always"});
        }
        args.push_back("-r");
        args.push_back(impl_->peerKeyIds.back());
        args.push_back("--output");
        args.push_back(outputFilePath);
        args.push_back("--encrypt");
        args.push_back(inputFilePath);

        const GpgProcessResult result = runGpgProcess(args, std::string());
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }

        if (onProgress != nullptr)
        {
            onProgress(1, 1, 100.0, progressUserData);
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::DecryptFile( const char* password, const int passwordSize,
                                   const char* inputFilePath, const char* outputFilePath,
                                   ProgressCallback onProgress, void* progressUserData)
{
    try
    {
        if (!impl_ || password == nullptr || passwordSize <= 0 || inputFilePath == nullptr || outputFilePath == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->ownKeyGenerated)
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!impl_->homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }
        if (!fileExistsUtf8(inputFilePath))
        {
            return FILE_IO_ERROR;
        }
        if (onProgress != nullptr && !onProgress(0, 0, 0.0, progressUserData))
        {
            return OPERATION_CANCELLED;
        }

        std::vector<std::string> args = impl_->baseArgs();
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        args.push_back("--output");
        args.push_back(outputFilePath);
        args.push_back("--decrypt");
        args.push_back(inputFilePath);

        std::string stdinData(password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');

        const GpgProcessResult result = runGpgProcess(args, stdinData);
        if (!result.started || result.exitCode != 0)
        {
            return INVALID_DATA;
        }

        if (onProgress != nullptr)
        {
            onProgress(1, 1, 100.0, progressUserData);
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::SignFile( const char* password, const int passwordSize,
                                const char* inputFilePath, const char* signatureFilePath,
                                ProgressCallback onProgress, void* progressUserData)
{
    try
    {
        if (!impl_ || password == nullptr || passwordSize <= 0 || inputFilePath == nullptr || signatureFilePath == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->ownKeyGenerated)
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!impl_->homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }
        if (!fileExistsUtf8(inputFilePath))
        {
            return FILE_IO_ERROR;
        }
        if (onProgress != nullptr && !onProgress(0, 0, 0.0, progressUserData))
        {
            return OPERATION_CANCELLED;
        }

        std::vector<std::string> args = impl_->baseArgs();
        args.push_back("--pinentry-mode");
        args.push_back("loopback");
        args.push_back("--passphrase-fd");
        args.push_back("0");
        args.push_back("--local-user");
        args.push_back(impl_->ownKeyFingerprint);
        args.push_back("--output");
        args.push_back(signatureFilePath);
        args.push_back("--detach-sign");
        args.push_back(inputFilePath);

        std::string stdinData(password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');

        const GpgProcessResult result = runGpgProcess(args, stdinData);
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }

        if (onProgress != nullptr)
        {
            onProgress(1, 1, 100.0, progressUserData);
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::VerifyFile( const char* inputFilePath, const char* signatureFilePath,
                                  bool* isValid, ProgressCallback onProgress, void* progressUserData)
{
    try
    {
        if (!impl_ || inputFilePath == nullptr || signatureFilePath == nullptr || isValid == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (impl_->peerKeyIds.empty())
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!impl_->homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }
        if (!fileExistsUtf8(inputFilePath) || !fileExistsUtf8(signatureFilePath))
        {
            return FILE_IO_ERROR;
        }
        if (onProgress != nullptr && !onProgress(0, 0, 0.0, progressUserData))
        {
            return OPERATION_CANCELLED;
        }

        std::vector<std::string> args = impl_->baseArgs();
        args.push_back("--verify");
        args.push_back(signatureFilePath);
        args.push_back(inputFilePath);

        const GpgProcessResult result = runGpgProcess(args, std::string());
        if (!result.started)
        {
            return UNEXPECTED_ERROR;
        }

        *isValid = (result.exitCode == 0);

        if (onProgress != nullptr)
        {
            onProgress(1, 1, 100.0, progressUserData);
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::IsPublicKeyEncrypted(const unsigned char* inputBuffer, const int inputBufferSize, bool* isPublicKeyEncrypted) const
{
    try
    {
        if (!impl_ || inputBuffer == nullptr || inputBufferSize <= 0 || isPublicKeyEncrypted == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        GpgInspectedListing listing;
        const int status = impl_->listPacketsCommon(inputBuffer, inputBufferSize, listing);
        if (status != NO_ERROR)
        {
            return status;
        }
        *isPublicKeyEncrypted = listing.hasPkesk;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::IsPasswordEncrypted(const unsigned char* inputBuffer, const int inputBufferSize, bool* isPasswordEncrypted) const
{
    try
    {
        if (!impl_ || inputBuffer == nullptr || inputBufferSize <= 0 || isPasswordEncrypted == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        GpgInspectedListing listing;
        const int status = impl_->listPacketsCommon(inputBuffer, inputBufferSize, listing);
        if (status != NO_ERROR)
        {
            return status;
        }
        *isPasswordEncrypted = listing.hasSkesk;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::IsIntegrityProtected(const unsigned char* inputBuffer, const int inputBufferSize, bool* isIntegrityProtected) const
{
    try
    {
        if (!impl_ || inputBuffer == nullptr || inputBufferSize <= 0 || isIntegrityProtected == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        GpgInspectedListing listing;
        const int status = impl_->listPacketsCommon(inputBuffer, inputBufferSize, listing);
        if (status != NO_ERROR)
        {
            return status;
        }
        *isIntegrityProtected = listing.hasIntegrityProtectedData;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetCompression(const unsigned char* inputBuffer, const int inputBufferSize, int* compressionAlgorithm) const
{
    try
    {
        if (!impl_ || inputBuffer == nullptr || inputBufferSize <= 0 || compressionAlgorithm == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        GpgInspectedListing listing;
        const int status = impl_->listPacketsCommon(inputBuffer, inputBufferSize, listing);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (listing.hasCompressedData)
        {
            *compressionAlgorithm = listing.compressionAlgorithm;
        }
        else if (listing.hasIntegrityProtectedData || listing.hasUnprotectedEncryptedData)
        {
            *compressionAlgorithm = PGP_WRAPPER_COMPRESSION_UNKNOWN_NEEDS_DECRYPTION;
        }
        else
        {
            *compressionAlgorithm = PGP_WRAPPER_COMPRESSION_NOT_PRESENT;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::ListEncryptionKeyIds(const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize, int* keyIdCount) const
{
    try
    {
        if (!impl_ || inputBuffer == nullptr || inputBufferSize <= 0 || outputBufferSize == nullptr || keyIdCount == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        GpgInspectedListing listing;
        const int status = impl_->listPacketsCommon(inputBuffer, inputBufferSize, listing);
        if (status != NO_ERROR)
        {
            return status;
        }

        std::string records;
        records.reserve(listing.recipientKeyIds.size() * static_cast<std::size_t>(PGP_WRAPPER_KEY_ID_RECORD_SIZE));
        for (std::size_t i = 0; i < listing.recipientKeyIds.size(); ++i)
        {
            records += listing.recipientKeyIds[i];
            records.push_back('\0');
        }
        *keyIdCount = static_cast<int>(listing.recipientKeyIds.size());
        return writeWrapperInspectionRecords(records, outputBufferCapacity, outputBuffer, outputBufferSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::ListSigningKeyIds(const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize, int* keyIdCount) const
{
    try
    {
        if (!impl_ || inputBuffer == nullptr || inputBufferSize <= 0 || outputBufferSize == nullptr || keyIdCount == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        GpgInspectedListing listing;
        const int status = impl_->listPacketsCommon(inputBuffer, inputBufferSize, listing);
        if (status != NO_ERROR)
        {
            return status;
        }

        std::string records;
        records.reserve(listing.signatures.size() * static_cast<std::size_t>(PGP_WRAPPER_KEY_ID_RECORD_SIZE));
        for (std::size_t i = 0; i < listing.signatures.size(); ++i)
        {
            records += listing.signatures[i].issuerKeyId;
            records.push_back('\0');
        }
        *keyIdCount = static_cast<int>(listing.signatures.size());
        return writeWrapperInspectionRecords(records, outputBufferCapacity, outputBuffer, outputBufferSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::ListSignatures(const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize, int* signatureCount) const
{
    try
    {
        if (!impl_ || inputBuffer == nullptr || inputBufferSize <= 0 || outputBufferSize == nullptr || signatureCount == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        GpgInspectedListing listing;
        const int status = impl_->listPacketsCommon(inputBuffer, inputBufferSize, listing);
        if (status != NO_ERROR)
        {
            return status;
        }

        std::string records;
        records.reserve(listing.signatures.size() * static_cast<std::size_t>(PGP_WRAPPER_SIGNATURE_RECORD_SIZE));
        for (std::size_t i = 0; i < listing.signatures.size(); ++i)
        {
            records += listing.signatures[i].issuerKeyId;
            records.push_back(':');
            records += formatWrapperOctetHex(listing.signatures[i].signatureType);
            records.push_back(':');
            records += formatWrapperOctetHex(listing.signatures[i].hashAlgorithm);
            records.push_back('\0');
        }
        *signatureCount = static_cast<int>(listing.signatures.size());
        return writeWrapperInspectionRecords(records, outputBufferCapacity, outputBuffer, outputBufferSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

// Real gpg's own unparsed "gpg --list-packets" text, verbatim -- the same text
// IsPublicKeyEncrypted/GetCompression/ListSignatures/etc. above already derive their narrow
// booleans/counts from, surfaced here as the full human-readable dump instead. Same
// --pinentry-mode cancel / read-only / envelope-only behavior as those methods (see
// Impl::listPacketsCommon's own comment) -- does not decrypt, so packets nested inside an
// encrypted container are only shown if gpg's own keyring can decrypt them without a passphrase
// prompt (an unprotected secret key), matching this class's other inspection methods exactly.
int CPgpEngineWrapper::GetPacketListing(const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const
{
    try
    {
        if (!impl_ || inputBuffer == nullptr || inputBufferSize <= 0 || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        GpgInspectedListing listing;
        std::string rawText;
        const int status = impl_->listPacketsCommon(inputBuffer, inputBufferSize, listing, &rawText);
        if (status != NO_ERROR)
        {
            return status;
        }
        return writeWrapperInspectionRecords(rawText, outputBufferCapacity, outputBuffer, outputBufferSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::SearchKeys(const char* keyserverUrl, int keyserverUrlSize, const char* query, int querySize,
                                  int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const
{
    if (outputBufferSize == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *outputBufferSize = 0;
    if (!impl_ || keyserverUrl == nullptr || keyserverUrlSize <= 0 || query == nullptr || querySize <= 0 ||
        outputBufferCapacity < 0 || std::memchr(keyserverUrl, '\0', keyserverUrlSize) != nullptr ||
        std::memchr(query, '\0', querySize) != nullptr)
    {
        return INVALID_ARGUMENT;
    }
    if (!impl_->gpgFound)
    {
        return NOT_IMPLEMENTED;
    }
    if (!impl_->homeDirReady)
    {
        return UNEXPECTED_ERROR;
    }
    try
    {
        auto args = impl_->baseArgs();
        args.insert(args.end(), {"--no-tty", "--with-colons", "--keyserver",
                                std::string(keyserverUrl, keyserverUrlSize), "--search-keys", "--",
                                std::string(query, querySize)});
        const auto result = runGpgProcess(args, std::string());
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }

        // The process helper captures diagnostics on the same pipe as the result records.
        std::istringstream lines(result.output);
        std::string line;
        std::string records;
        while (std::getline(lines, line))
        {
            if (!line.empty() && line.back() == '\r')
            {
                line.pop_back();
            }
            if (line.compare(0, 5, "info:") == 0 || line.compare(0, 4, "pub:") == 0 || line.compare(0, 4, "uid:") == 0)
            {
                records += line;
                records += '\n';
            }
        }
        if (records.compare(0, 5, "info:") != 0 || records.size() > INT_MAX)
        {
            return UNEXPECTED_ERROR;
        }
        return writeWrapperInspectionRecords(records, outputBufferCapacity, outputBuffer, outputBufferSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetOwnerTrust(const char* fingerprint, int fingerprintSize, PgpOwnerTrust* trust) const
{
    if (!impl_ || trust == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *trust = PGP_OWNERTRUST_UNKNOWN;
    try
    {
        const auto normalized = normalizeV4Fingerprint(fingerprint, fingerprintSize);
        if (normalized.empty())
        {
            return INVALID_ARGUMENT;
        }
        unsigned int value = 0;
        const int status = impl_->readOwnerTrust(normalized, value);
        if (status != NO_ERROR)
        {
            return status;
        }
        const auto level = value & ownerTrustMask;
        if (level > PGP_OWNERTRUST_ULTIMATE)
        {
            return INVALID_DATA;
        }
        *trust = static_cast<PgpOwnerTrust>(level);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}

int CPgpEngineWrapper::SetOwnerTrust(const char* fingerprint, int fingerprintSize, PgpOwnerTrust trust)
{
    if (!impl_ || trust < PGP_OWNERTRUST_UNDEFINED || trust > PGP_OWNERTRUST_ULTIMATE)
    {
        return INVALID_ARGUMENT;
    }
    try
    {
        const auto normalized = normalizeV4Fingerprint(fingerprint, fingerprintSize);
        if (normalized.empty())
        {
            return INVALID_ARGUMENT;
        }
        unsigned int oldValue = 0;
        const int status = impl_->readOwnerTrust(normalized, oldValue);
        if (status != NO_ERROR)
        {
            return status;
        }
        const auto value = (oldValue & ~ownerTrustMask) | static_cast<unsigned int>(trust);
        if (value == oldValue)
        {
            return NO_ERROR;
        }
        auto args = impl_->baseArgs();
        args.push_back("--import-ownertrust");
        const auto result = runGpgProcess(args, normalized + ':' + std::to_string(value) + ":\n");
        return result.started && result.exitCode == 0 ? NO_ERROR : UNEXPECTED_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}

// -----------------------------------------------------------------------------

int CPgpEngineWrapper::CertifyPublicKey(const char* fingerprint, int fingerprintSize, bool localOnly, const char* password, int passwordSize)
{
    try
    {
        return runCertificationCommand(localOnly ? "--quick-lsign-key" : "--quick-sign-key",
                                       fingerprint, fingerprintSize, password, passwordSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::RevokePublicKeyCertification(const char* fingerprint, int fingerprintSize, const char* password, int passwordSize)
{
    try
    {
        return runCertificationCommand("--quick-revoke-sig", fingerprint, fingerprintSize, password, passwordSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::runCertificationCommand(const char* command, const char* fingerprint, int fingerprintSize, const char* password, int passwordSize)
{
    try
    {
        const auto target = normalizeV4Fingerprint(fingerprint, fingerprintSize);
        if (!impl_ || target.empty() || passwordSize < 0 || passwordSize > 4095 ||
            (passwordSize > 0 && (password == nullptr ||
             std::memchr(password, '\r', passwordSize) != nullptr ||
             std::memchr(password, '\n', passwordSize) != nullptr ||
             std::memchr(password, '\0', passwordSize) != nullptr)))
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!impl_->homeDirReady || !impl_->ownKeyGenerated)
        {
            return UNEXPECTED_ERROR;
        }
        if (target == impl_->ownKeyFingerprint)
        {
            return INVALID_ARGUMENT;
        }

        auto args = impl_->baseArgs();
        args.insert(args.end(), {"--no-tty", "--pinentry-mode", "loopback", "--passphrase-fd", "0",
                                 "--local-user", impl_->ownKeyFingerprint, command, target});
        if (std::strcmp(command, "--quick-revoke-sig") == 0)
        {
            args.push_back(impl_->ownKeyFingerprint);
        }
        std::string stdinData(passwordSize == 0 ? "" : password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');
        const auto result = runGpgProcess(args, stdinData);
        return result.started && result.exitCode == 0 ? NO_ERROR : UNEXPECTED_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::SetTrustModel(PgpTrustModel model)
{
    try
    {
        if (!impl_ || model < PgpTrustModel::Default || model > PgpTrustModel::Always)
        {
            return INVALID_ARGUMENT;
        }
        impl_->trustModel = model;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

PgpTrustModel CPgpEngineWrapper::GetTrustModel(void) const
{
    try
    {
        return impl_ ? impl_->trustModel : PgpTrustModel::Default;
    }
    catch (...)
    {
        return PgpTrustModel::Default;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::SetTofuPolicy(const char* fingerprint, int fingerprintSize, PgpTofuPolicy policy)
{
    try
    {
        if (policy < PgpTofuPolicy::Auto || policy > PgpTofuPolicy::Ask)
        {
            return INVALID_ARGUMENT;
        }
        int size = 0;
        const int status = GetKeyTrustRecords(fingerprint, fingerprintSize, false, 0, nullptr, &size);
        if (status != BUFFER_TOO_SMALL)
        {
            return status;
        }
        constexpr const char* policies[] = {"auto", "good", "unknown", "bad", "ask"};
        auto args = impl_->baseArgs();
        args.insert(args.end(), {"--tofu-policy", policies[static_cast<int>(policy)],
                                 normalizeV4Fingerprint(fingerprint, fingerprintSize)});
        const auto result = runGpgProcess(args, {});
        return result.started && result.exitCode == 0 ? NO_ERROR : UNEXPECTED_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::CheckTrustDatabase(void)
{
    try
    {
        if (!impl_ || !impl_->homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }
        if (!impl_->gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        auto args = impl_->baseArgs();
        args.insert(args.end(), {"--no-tty", "--check-trustdb"});
        const auto result = runGpgProcess(args, {});
        return result.started && result.exitCode == 0 ? NO_ERROR : UNEXPECTED_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GetKeyTrustRecords(const char* fingerprint, int fingerprintSize, bool checkCertifications, int capacity, char* output, int* outputSize) const
{
    if (outputSize == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *outputSize = 0;
    try
    {
        const auto target = normalizeV4Fingerprint(fingerprint, fingerprintSize);
        if (!impl_ || target.empty() || capacity < 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!impl_->homeDirReady)
        {
            return UNEXPECTED_ERROR;
        }

        auto args = impl_->baseArgs();
        args.insert(args.end(), {"--no-tty", "--no-auto-key-retrieve", "--with-colons", "--with-tofu-info",
                                 checkCertifications ? "--check-sigs" : "--list-keys", target});
        const auto result = runGpgProcess(args, {});
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }
        std::string records;
        std::istringstream lines(result.output);
        std::string line;
        bool primarySeen = false;
        bool primaryMatched = false;
        while (std::getline(lines, line))
        {
            if (!line.empty() && line.back() == '\r')
            {
                line.pop_back();
            }
            const auto type = line.substr(0, line.find(':'));
            if (type == "pub")
            {
                if (primarySeen)
                {
                    return INVALID_DATA;
                }
                primarySeen = true;
            }
            if (type == "fpr" && primarySeen && !primaryMatched)
            {
                primaryMatched = line.compare(0, 12, "fpr:::::::::") == 0 &&
                                 line.compare(12, target.size() + 1, target + ':') == 0;
                if (!primaryMatched)
                {
                    return INVALID_DATA;
                }
            }
            if (type == "pub" || type == "uid" || type == "uat" || type == "sub" ||
                type == "fpr" || type == "sig" || type == "rev" || type == "tfs")
            {
                records += line;
                records += '\n';
            }
        }
        if (!primaryMatched || records.size() > INT_MAX)
        {
            return INVALID_DATA;
        }
        return writeWrapperInspectionRecords(records, capacity, output, outputSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GenerateKeyPairForCurve(PgpEccCurve curve, const char* userId, int userIdSize, const char* password, int passwordSize, unsigned int expirationSeconds)
{
    try
    {
        if (!impl_ || curve < PgpEccCurve::Curve25519 || curve > PgpEccCurve::BrainpoolP512)
        {
            return INVALID_ARGUMENT;
        }
        constexpr const char* curves[] = {"ed25519", "nistp256", "nistp384", "nistp521",
                                          "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"};
        return impl_->generateKeyPairInternal(userId, userIdSize, password, passwordSize, expirationSeconds,
                                              curves[static_cast<int>(curve)]);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GenerateKeyPairWithRevoker(const char* userId, int userIdSize, const char* password, int passwordSize, unsigned int expirationSeconds, const char* revokerFingerprint, int fingerprintSize)
{
    try
    {
        int size = 0;
        const int status = GetKeyTrustRecords(revokerFingerprint, fingerprintSize, false, 0, nullptr, &size);
        if (status != BUFFER_TOO_SMALL)
        {
            return status;
        }
        return impl_->generateKeyPairInternal(userId, userIdSize, password, passwordSize, expirationSeconds,
                                              nullptr, normalizeV4Fingerprint(revokerFingerprint, fingerprintSize));
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::AddAdditionalDecryptionSubkey(const char* subkeyFingerprint, int fingerprintSize, const char* password, int passwordSize)
{
    try
    {
        const auto fingerprint = normalizeV4Fingerprint(subkeyFingerprint, fingerprintSize);
        if (!impl_ || fingerprint.empty() || passwordSize < 0 || passwordSize > 4095 ||
            (passwordSize > 0 && (password == nullptr ||
             std::memchr(password, '\r', passwordSize) != nullptr ||
             std::memchr(password, '\n', passwordSize) != nullptr ||
             std::memchr(password, '\0', passwordSize) != nullptr)))
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!impl_->homeDirReady || !impl_->ownKeyGenerated)
        {
            return UNEXPECTED_ERROR;
        }

        auto args = impl_->baseArgs();
        args.insert(args.end(), {"--no-tty", "--pinentry-mode", "loopback", "--passphrase-fd", "0",
                                 "--quick-add-adsk", impl_->ownKeyFingerprint, fingerprint});
        std::string stdinData(passwordSize == 0 ? "" : password, static_cast<std::size_t>(passwordSize));
        stdinData.push_back('\n');
        const auto result = runGpgProcess(args, stdinData);
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }

        return impl_->refreshOwnExportSnapshots(stdinData, false);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::Impl::refreshOwnExportSnapshots(const std::string& passphraseLine, bool requirePublicChange)
{
    try
    {
        auto args = baseArgs();
        args.insert(args.end(), {"--armor", "--export", ownKeyFingerprint});
        auto publicBlock = runGpgProcess(args, {});
        if (!publicBlock.started || publicBlock.exitCode != 0 ||
            publicBlock.output.find("-----BEGIN PGP PUBLIC KEY BLOCK-----") == std::string::npos)
        {
            return UNEXPECTED_ERROR;
        }
        if (requirePublicChange && ownPublicKeyArmored == publicBlock.output)
        {
            return INVALID_DATA;
        }
        ownPublicKeyArmored.swap(publicBlock.output);
        if (!ownSecretKeyArmored.empty())
        {
            args = baseArgs();
            args.insert(args.end(), {"--pinentry-mode", "loopback", "--passphrase-fd", "0", "--armor",
                                     "--export-secret-keys", ownKeyFingerprint});
            auto secretBlock = runGpgProcess(args, passphraseLine);
            if (!secretBlock.started || secretBlock.exitCode != 0 ||
                secretBlock.output.find("-----BEGIN PGP PRIVATE KEY BLOCK-----") == std::string::npos)
            {
                ownSecretKeyArmored.clear();
                return UNEXPECTED_ERROR;
            }
            ownSecretKeyArmored.swap(secretBlock.output);
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::AddPhotoId(const char* jpegPath, const char* password, int passwordSize)
{
    try
    {
        if (!impl_ || jpegPath == nullptr || jpegPath[0] == '\0' || passwordSize < 0 || passwordSize > 4095 ||
            (passwordSize > 0 && (password == nullptr ||
             std::memchr(password, '\r', passwordSize) != nullptr ||
             std::memchr(password, '\n', passwordSize) != nullptr ||
             std::memchr(password, '\0', passwordSize) != nullptr)))
        {
            return INVALID_ARGUMENT;
        }
        if (!impl_->gpgFound)
        {
            return NOT_IMPLEMENTED;
        }
        if (!impl_->homeDirReady || !impl_->ownKeyGenerated)
        {
            return UNEXPECTED_ERROR;
        }

        std::wstring inputPathWide;
        if (!utf8ToWide(std::string(jpegPath), inputPathWide))
        {
            return INVALID_ARGUMENT;
        }
        const auto fullPath = std::filesystem::absolute(std::filesystem::path(inputPathWide));
        std::string path;
        if (!wideToUtf8(fullPath.wstring(), path) || path.find_first_of("\r\n") != std::string::npos)
        {
            return INVALID_ARGUMENT;
        }
        std::ifstream image(fullPath, std::ios::binary);
        unsigned char marker[2]{};
        if (!image.read(reinterpret_cast<char*>(marker), sizeof(marker)) || marker[0] != 0xFF || marker[1] != 0xD8)
        {
            return INVALID_DATA;
        }
        image.close();

        std::string passphraseLine(passwordSize == 0 ? "" : password, static_cast<std::size_t>(passwordSize));
        passphraseLine.push_back('\n');
        auto args = impl_->baseArgs();
        args.insert(args.end(), {"--no-tty", "--pinentry-mode", "loopback", "--passphrase-fd", "0",
                                 "--command-fd", "0", "--edit-key", impl_->ownKeyFingerprint});
        const auto result = runGpgProcess(args, passphraseLine + "addphoto\n" + path + "\nsave\n");
        if (!result.started || result.exitCode != 0)
        {
            return UNEXPECTED_ERROR;
        }
        return impl_->refreshOwnExportSnapshots(passphraseLine, true);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngineWrapper::GenerateDesignatedRevocation(const char* fingerprint, int fingerprintSize, const char* password, int passwordSize, int capacity, char* output, int* outputSize)
{
    if (outputSize == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *outputSize = 0;
    try
    {
        const auto target = normalizeV4Fingerprint(fingerprint, fingerprintSize);
        if (!impl_ || target.empty() || target == impl_->ownKeyFingerprint || capacity < 0 ||
            passwordSize < 0 || passwordSize > 4095 ||
            (passwordSize > 0 && (password == nullptr ||
             std::memchr(password, '\r', passwordSize) != nullptr ||
             std::memchr(password, '\n', passwordSize) != nullptr ||
             std::memchr(password, '\0', passwordSize) != nullptr)))
        {
            return INVALID_ARGUMENT;
        }
        int size = 0;
        const int lookup = GetKeyTrustRecords(fingerprint, fingerprintSize, false, 0, nullptr, &size);
        if (lookup != BUFFER_TOO_SMALL)
        {
            return lookup;
        }
        std::string armored;
        const int status = impl_->revokeKeyCommon(password, passwordSize, 0, nullptr, 0, armored, target);
        if (status != NO_ERROR)
        {
            return status;
        }
        return writeWrapperInspectionRecords(armored, capacity, output, outputSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

} // namespace CryptoApiNS
