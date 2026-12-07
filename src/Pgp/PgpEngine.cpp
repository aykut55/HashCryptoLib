#include "PgpEngine.h"
#include "Definitions/Definitions.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winhttp.h>
#ifdef EncryptFile
#undef EncryptFile
#endif
#ifdef DecryptFile
#undef DecryptFile
#endif

#include "openssl/evp.h"

#include "cryptopp890/aes.h"
#include "cryptopp890/blowfish.h"
#include "cryptopp890/camellia.h"
#include "cryptopp890/cast.h"
#include "cryptopp890/des.h"
#include "cryptopp890/idea.h"
#include "cryptopp890/twofish.h"
#include "cryptopp890/eccrypto.h"
#include "cryptopp890/filters.h"
#include "cryptopp890/oids.h"
#include "cryptopp890/integer.h"
#include "cryptopp890/hkdf.h"
#include "cryptopp890/modes.h"
#include "cryptopp890/osrng.h"
#include "cryptopp890/rsa.h"
#include "cryptopp890/sha.h"
#include "cryptopp890/xed25519.h"
#include "cryptopp890/zdeflate.h"
#include "cryptopp890/zinflate.h"
#include "cryptopp890/zlib.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <set>
#include <string>
#include <type_traits>
#include <vector>

namespace CryptoApiNS
{

// RFC 4880 packet tags this engine reads/writes. Packet headers can be either RFC 4880 format
// (produced by writePacket below) or old format (only accepted, never produced -- see
// readPacketHeader's own comment for why real-world producers like GnuPG still use it).
namespace
{
    const unsigned char PGP_TAG_PKESK           = 1;
    const unsigned char PGP_TAG_SIGNATURE       = 2;
    const unsigned char PGP_TAG_SKESK           = 3;
    const unsigned char PGP_TAG_ONE_PASS_SIG    = 4;
    const unsigned char PGP_TAG_SECRET_KEY      = 5;
    const unsigned char PGP_TAG_PUBLIC_KEY      = 6;
    const unsigned char PGP_TAG_SECRET_SUBKEY   = 7;
    const unsigned char PGP_TAG_COMPRESSED_DATA = 8;
    const unsigned char PGP_TAG_SED             = 9;
    const unsigned char PGP_TAG_USER_ID         = 13;
    const unsigned char PGP_TAG_LITERAL_DATA    = 11;
    const unsigned char PGP_TAG_PUBLIC_SUBKEY   = 14;
    const unsigned char PGP_TAG_USER_ATTRIBUTE  = 17;
    const unsigned char PGP_TAG_SEIP            = 18;
    const unsigned char PGP_TAG_AEAD            = 20;
    const unsigned char PGP_TAG_PADDING         = 21;
}

namespace
{
    // Converts a std::filesystem::path to a UTF-8-encoded std::string without relying on
    // std::u8string/char8_t (C++20-only, unavailable on this toolchain's STL) -- WideCharToMultiByte
    // is the unambiguous byte-accurate equivalent for a native (wchar_t) Windows path.
    std::string pathToUtf8(const std::filesystem::path& p)
    {
        const std::wstring wide = p.wstring();
        if (wide.empty())
        {
            return std::string();
        }
        const int utf8Size = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
        if (utf8Size <= 0)
        {
            return std::string();
        }
        std::string result(static_cast<std::size_t>(utf8Size), '\0');
        WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), &result[0], utf8Size, nullptr, nullptr);
        return result;
    }
}

// One encryption-only recipient (RFC 4880 Public-Key Encrypted Session Key, tag 1) -- either an
// RSA key or an Ed25519/X25519 identity's X25519 encryption subkey, each recipient's own algorithm
// detected independently at import time (see parsePublicKeyBlock below). Used both for the primary
// peer's encryption subkey (impl_->peerSubkeyAlgorithm/peerSubkeyPublicKey/peerX25519PublicKey/
// peerSubkeyKeyId/peerSubkeyFingerprint fields below, kept as separate Impl members for backward
// compatibility with the pre-multi-recipient single-peer field layout) and for every
// ImportAdditionalRecipientPublicKey() addition (impl_->additionalRecipients below).
using PgpEcdsaPublicKey = CryptoPP::DL_PublicKey_EC<CryptoPP::ECP>;

struct PgpPrimeEcdhPublicKey
{
    std::shared_ptr<const PgpEcdsaPublicKey> key;
    std::vector<unsigned char> oid;
    unsigned char hash;
    unsigned char wrap;
};

using PgpPrimePrivateKey = CryptoPP::DL_PrivateKey_EC<CryptoPP::ECP>;

struct PgpOwnPrimeKey
{
    PgpPrimePrivateKey secret;
    std::vector<unsigned char> publicBody;
    std::shared_ptr<const PgpPrimeEcdhPublicKey> ecdh;
    unsigned char hash = 0;
};

enum class PgpDataFormat
{
    SeipdV1,
    LibrePgpOcb,
    SeipdV2
};

struct PgpEncryptionRecipient
{
    std::shared_ptr<const PgpPrimeEcdhPublicKey> ecdhKey;
    PgpKeyAlgorithm algorithm;
    CryptoPP::RSA::PublicKey rsaPublicKey;
    unsigned char rsaKeyId[8];
    unsigned char rsaFingerprint[20]{};
    unsigned char x25519PublicKey[32];
    unsigned char x25519KeyId[8];
    unsigned char x25519Fingerprint[20]; // needed as-is by the ECDH KDF's "param" (RFC 6637 section 7).

    PgpEncryptionRecipient() : algorithm(PGP_KEY_ALGORITHM_RSA)
    {
        std::memset(rsaKeyId, 0, 8);
        std::memset(x25519PublicKey, 0, 32);
        std::memset(x25519KeyId, 0, 8);
        std::memset(x25519Fingerprint, 0, 20);
    }
};

// One of this instance's own User IDs (RFC 4880 multi-UID support -- gpg --edit-key adduid/deluid/
// primary parity, see AddUserId/RevokeUserId/SetPrimaryUserId below). certSigPacket/
// revocationSigPacket are cached as produced (not re-derived at export time) because a signature
// packet embeds its own creation-time subpacket, which is not deterministically re-derivable from
// state alone.
struct PgpOwnSignedPacket
{
    std::vector<unsigned char> body;
    std::vector<unsigned char> certification;
};

struct PgpOwnUserId
{
    std::string uidText;
    std::uint32_t certCreationTime;
    std::vector<unsigned char> certSigPacket;        // full tag-2 packet, signature type 0x13
    bool isPrimary;
    bool isRevoked;
    std::vector<unsigned char> revocationSigPacket;   // signature type 0x30, empty if !isRevoked

    PgpOwnUserId() : certCreationTime(0), isPrimary(false), isRevoked(false) {}
};

// One of this instance's own subkeys beyond the single subkey GenerateKeyPair always creates
// (multi-subkey support -- gpg --edit-key addkey/expire parity, see AddSubkey/RevokeSubkey/
// SetKeyExpiration below). Only the fields matching this engine instance's fixed keyAlgorithm
// family are ever populated/used (see CPgpEngine::Impl::keyAlgorithm) -- for an Ed25519/X25519-
// family instance a subkey is either X25519 (encrypt, keyFlags==0x0C) or Ed25519 (sign,
// keyFlags==0x02), distinguished by isEd25519Sign since both share the same coarse
// PGP_KEY_ALGORITHM_ED25519_X25519 family value (see AddSubkey's own comment). secretPacketBody is
// the encrypted (not cleartext) tag-7 body, cached the same way ownMasterSecretPacketBody below is.
struct PgpOwnSubkey
{
    CryptoPP::RSA::PrivateKey rsaPrivateKey;
    CryptoPP::RSA::PublicKey  rsaPublicKey;
    unsigned char x25519PrivateKey[32];
    unsigned char x25519PublicKey[32];
    unsigned char ed25519PrivateKey[32];               // populated only when isEd25519Sign (Ed25519-family sign subkey)
    unsigned char ed25519PublicKey[32];
    std::shared_ptr<const PgpOwnPrimeKey> primeKey;
    bool isEd25519Sign;                                // true selects ed25519Private/PublicKey over x25519 in an Ed25519-family instance; meaningless for RSA-family (always rsaPrivateKey/rsaPublicKey there)
    unsigned char keyId[8];
    unsigned char fingerprint[20];
    std::uint32_t creationTime;
    std::uint32_t expirationSeconds;                  // 0 = never
    unsigned char keyFlags;                           // RFC 4880 5.2.3.21: 0x02 sign, 0x0C encrypt, 0x20 auth
    std::vector<unsigned char> bindingSigPacket;       // signature type 0x18, cached
    bool isRevoked;
    std::vector<unsigned char> revocationSigPacket;    // signature type 0x28, empty if !isRevoked
    std::vector<unsigned char> secretPacketBody;       // encrypted tag-7 body, cached

    PgpOwnSubkey() : isEd25519Sign(false), creationTime(0), expirationSeconds(0), keyFlags(0), isRevoked(false)
    {
        std::memset(x25519PrivateKey, 0, 32);
        std::memset(x25519PublicKey, 0, 32);
        std::memset(ed25519PrivateKey, 0, 32);
        std::memset(ed25519PublicKey, 0, 32);
        std::memset(keyId, 0, 8);
        std::memset(fingerprint, 0, 20);
    }
};

// One of a peer's User IDs, collected by parsePeerPublicKeyBlock (multi-UID peer support). Declared
// here (rather than next to parsePeerPublicKeyBlock itself, further down this file) so
// CPgpEngine::Impl below can hold a std::vector<PgpPeerUserId> member.
struct PgpPeerUserId
{
    std::string uidText;
    bool isRevoked;

    PgpPeerUserId() : isRevoked(false) {}
};

// One of a peer's subkeys, collected by parsePeerPublicKeyBlock (multi-subkey peer support). See
// that function's own comment for how creationTime/keyFlags/expirationSeconds feed the "which
// subkey do we pick" rule.
struct PgpPeerSubkey
{
    std::vector<unsigned char> publicBody;
    std::vector<unsigned char> binding;
    std::vector<unsigned char> revocation;
    bool isAdsk = false;
    std::shared_ptr<const PgpPrimeEcdhPublicKey> ecdhKey;
    std::shared_ptr<const PgpEcdsaPublicKey> ecdsaKey;
    PgpKeyAlgorithm algorithm;
    CryptoPP::RSA::PublicKey rsaKey;
    unsigned char x25519Key[32];
    unsigned char ed25519Key[32];       // populated only when isEd25519 (peer's Ed25519 sign subkey, algorithm octet 22)
    bool isEd25519;                     // distinguishes an Ed25519 (EdDSA, sign) subkey from an X25519 (ECDH, encrypt) one -- both share algorithm==PGP_KEY_ALGORITHM_ED25519_X25519
    unsigned char keyId[8];
    unsigned char fingerprint[20];
    std::uint32_t creationTime;
    bool haveKeyFlags;
    unsigned char keyFlags;             // RFC 4880 5.2.3.21, from the subkey's own 0x18 binding sig if present
    bool haveExpiration;
    std::uint32_t expirationSeconds;    // from the subkey's own 0x18 binding sig if present; 0 if absent/never
    bool isRevoked;

    PgpPeerSubkey() : algorithm(PGP_KEY_ALGORITHM_RSA), isEd25519(false), creationTime(0), haveKeyFlags(false), keyFlags(0),
                       haveExpiration(false), expirationSeconds(0), isRevoked(false)
    {
        std::memset(x25519Key, 0, 32);
        std::memset(ed25519Key, 0, 32);
        std::memset(keyId, 0, 8);
        std::memset(fingerprint, 0, 20);
    }
};

struct PgpS2kParameters
{
    unsigned char countCoded = 0x60;
    PgpS2kHashAlgorithm hash = PGP_S2K_HASH_SHA256;
    PgpSymmetricAlgorithm cipher = PGP_SYMMETRIC_AES256;
};

struct CPgpEngine::Impl
{
    PgpKeyAlgorithm keyAlgorithm; // this instance's OWN identity algorithm; fixed at construction.
    int rsaKeyBits;
    bool ownKeyGenerated;

    // Own key material -- only the fields matching keyAlgorithm are ever populated/used.
    CryptoPP::RSA::PrivateKey ownMasterPrivateKey;
    CryptoPP::RSA::PublicKey  ownMasterPublicKey;
    CryptoPP::RSA::PrivateKey ownSubkeyPrivateKey;
    CryptoPP::RSA::PublicKey  ownSubkeyPublicKey;
    unsigned char ownEd25519PrivateKey[32];
    unsigned char ownEd25519PublicKey[32];
    unsigned char ownX25519PrivateKey[32];
    unsigned char ownX25519PublicKey[32];

    unsigned char ownMasterKeyId[8];
    unsigned char ownSubkeyKeyId[8];
    unsigned char ownMasterFingerprint[20]; // full RFC 4880 v4 fingerprint, exposed via GetKeyFingerprint -- ownMasterKeyId above is just its low 8 bytes.
    unsigned char ownSubkeyFingerprint[20]; // needed by the ECDH KDF when decrypting a PKESK addressed to our own X25519 encryption subkey.
    unsigned char passwordCheckHash[32];
    std::uint32_t keyCreationTime;   // seconds since epoch, as embedded in the exported public key packet -- reused by RevokeKeyArmored so its recomputed public-key-packet body byte-matches the one already exported (and therefore fingerprints/Key-IDs the same).
    std::uint32_t keyExpirationSeconds; // 0 = never expires; otherwise seconds after keyCreationTime, as set by GenerateKeyPair's expiration overload.
    PgpDataFormat dataFormat = PgpDataFormat::SeipdV1;
    PgpSymmetricAlgorithm symmetricCipherPreference; // see SetSymmetricCipherPreference's own doc comment.
    PgpS2kParameters s2k;

    bool peerKeyImported;
    PgpKeyAlgorithm peerMasterAlgorithm; // algorithm of the imported peer's MASTER (verify) key.
    PgpKeyAlgorithm peerSubkeyAlgorithm; // algorithm of the imported peer's ENCRYPTION SUBKEY -- independent of peerMasterAlgorithm in principle, though every identity this engine or GnuPG's own "ed25519" default produces keeps both in the same family.
    CryptoPP::RSA::PublicKey peerMasterPublicKey;
    CryptoPP::RSA::PublicKey peerSubkeyPublicKey;
    std::shared_ptr<const PgpEcdsaPublicKey> peerEcdsaKey;
    std::shared_ptr<const PgpPrimeEcdhPublicKey> peerPrimeEcdhKey;
    bool peerCanEncrypt = false;
    unsigned char peerEd25519PublicKey[32];
    unsigned char peerX25519PublicKey[32];
    unsigned char peerMasterKeyId[8];
    unsigned char peerMasterFingerprint[20];
    unsigned char peerSubkeyKeyId[8];
    unsigned char peerSubkeyFingerprint[20]; // needed by the ECDH KDF when peerSubkeyAlgorithm==ED25519_X25519.

    // Every UID/subkey the most recently imported peer block actually contained (multi-UID/multi-
    // subkey peer support) -- the flat peerSubkey*/peerMaster* fields above stay populated
    // unchanged (from the "which subkey do we pick" rule, see parsePeerPublicKeyBlock), for every
    // pre-existing Encrypt/Verify call site.
    std::vector<PgpPeerUserId> peerUserIds;
    std::vector<PgpPeerSubkey> peerSubkeys;

    // ImportAdditionalRecipientPublicKey() additions -- encryption-only, never used for verify.
    std::vector<PgpEncryptionRecipient> additionalRecipients;
    std::vector<PgpEncryptionRecipient> peerAdsks;

    // Multi-UID/multi-subkey own-identity state (see PgpOwnUserId/PgpOwnSubkey above). GenerateKeyPair
    // seeds these with exactly one entry each (mirroring the flat ownMaster*/ownSubkey* fields above,
    // which stay populated unchanged for backward compatibility with every existing Encrypt/Sign/
    // Verify/ClearSign call site); AddUserId/AddSubkey append further entries. ownMasterSecretPacketBody
    // is the encrypted (not cleartext) tag-5 body, the master-key analogue of PgpOwnSubkey::secretPacketBody.
    std::vector<PgpOwnUserId> ownUserIds;
    std::vector<PgpOwnSignedPacket> ownPhotos;
    std::vector<PgpOwnSignedPacket> ownAdsks;
    std::vector<std::vector<unsigned char>> ownDirectSignatures;
    std::vector<PgpOwnSubkey> ownSubkeys;
    std::shared_ptr<const PgpOwnPrimeKey> ownPrimeMaster;
    std::vector<unsigned char> ownMasterSecretPacketBody;

    Impl() : keyAlgorithm(PGP_KEY_ALGORITHM_RSA), rsaKeyBits(2048), ownKeyGenerated(false), keyCreationTime(0), keyExpirationSeconds(0),
             symmetricCipherPreference(PGP_SYMMETRIC_AES256),
             peerKeyImported(false), peerMasterAlgorithm(PGP_KEY_ALGORITHM_RSA), peerSubkeyAlgorithm(PGP_KEY_ALGORITHM_RSA)
    {
        std::memset(ownEd25519PrivateKey, 0, 32);
        std::memset(ownEd25519PublicKey, 0, 32);
        std::memset(ownX25519PrivateKey, 0, 32);
        std::memset(ownX25519PublicKey, 0, 32);
        std::memset(ownMasterKeyId, 0, 8);
        std::memset(ownSubkeyKeyId, 0, 8);
        std::memset(ownMasterFingerprint, 0, 20);
        std::memset(ownSubkeyFingerprint, 0, 20);
        std::memset(passwordCheckHash, 0, 32);
        std::memset(peerEd25519PublicKey, 0, 32);
        std::memset(peerX25519PublicKey, 0, 32);
        std::memset(peerMasterKeyId, 0, 8);
        std::memset(peerSubkeyKeyId, 0, 8);
        std::memset(peerMasterFingerprint, 0, 20);
        std::memset(peerSubkeyFingerprint, 0, 20);
    }
};

namespace
{

// ================================================================================================
// UTF-8 file path + raw Win32 file I/O plumbing for the streaming EncryptFile/DecryptFile/
// SignFile/VerifyFile methods below -- same conventions CryptoApi.cpp's own EncryptFile/
// DecryptFile use (UTF-8 path, chunked ReadFile/WriteFile, best-effort cleanup on failure).
// ================================================================================================

// 1 MiB streaming chunk size for the File-based methods below -- chosen independently of
// CryptoApi.cpp's own (differently-named) FILE_CHUNK_SIZE constant, not shared with it.
const std::size_t PGP_FILE_CHUNK_SIZE = 1048576;

bool convertUtf8PathToWide(const char* utf8Path, std::wstring& widePath)
{
    try
    {
        if (utf8Path == nullptr)
        {
            return false;
        }

        const int widePathSize = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8Path, -1, nullptr, 0);
        if (widePathSize <= 0)
        {
            return false;
        }

        std::vector<wchar_t> widePathBuffer(static_cast<std::size_t>(widePathSize));
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8Path, -1, &widePathBuffer[0], widePathSize) <= 0)
        {
            return false;
        }

        widePath.assign(&widePathBuffer[0]);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

bool readFileExact(HANDLE fileHandle, unsigned char* buffer, const DWORD size)
{
    try
    {
        DWORD bytesReadTotal = 0;
        while (bytesReadTotal < size)
        {
            DWORD bytesRead = 0;
            if (!ReadFile(fileHandle, buffer + bytesReadTotal, size - bytesReadTotal, &bytesRead, nullptr) || bytesRead == 0)
            {
                return false;
            }
            bytesReadTotal += bytesRead;
        }
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

bool writeFileExact(HANDLE fileHandle, const unsigned char* buffer, const DWORD size)
{
    try
    {
        DWORD bytesWrittenTotal = 0;
        while (bytesWrittenTotal < size)
        {
            DWORD bytesWritten = 0;
            if (!WriteFile(fileHandle, buffer + bytesWrittenTotal, size - bytesWrittenTotal, &bytesWritten, nullptr) || bytesWritten == 0)
            {
                return false;
            }
            bytesWrittenTotal += bytesWritten;
        }
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// ================================================================================================
// Byte/integer plumbing -- big-endian fields, RFC 4880 MPI encoding (section 3.2), new-format
// packet/subpacket length encoding (section 4.2.2 / 5.2.3.1).
// ================================================================================================

void appendAll(std::vector<unsigned char>& out, const std::vector<unsigned char>& in)
{
    out.insert(out.end(), in.begin(), in.end());
}
// -----------------------------------------------------------------------------

void appendBigEndian16(std::vector<unsigned char>& out, const std::uint16_t value)
{
    out.push_back(static_cast<unsigned char>((value >> 8) & 0xFF));
    out.push_back(static_cast<unsigned char>(value & 0xFF));
}
// -----------------------------------------------------------------------------

void appendBigEndian32(std::vector<unsigned char>& out, const std::uint32_t value)
{
    out.push_back(static_cast<unsigned char>((value >> 24) & 0xFF));
    out.push_back(static_cast<unsigned char>((value >> 16) & 0xFF));
    out.push_back(static_cast<unsigned char>((value >> 8) & 0xFF));
    out.push_back(static_cast<unsigned char>(value & 0xFF));
}
// -----------------------------------------------------------------------------

std::size_t readBigEndian16(const std::vector<unsigned char>& data, const std::size_t pos)
{
    return (static_cast<std::size_t>(data[pos]) << 8) | static_cast<std::size_t>(data[pos + 1]);
}
// -----------------------------------------------------------------------------

void appendNewFormatLength(std::vector<unsigned char>& out, const std::size_t length)
{
    if (length < 192)
    {
        out.push_back(static_cast<unsigned char>(length));
    }
    else if (length < 8384)
    {
        const std::size_t adjusted = length - 192;
        out.push_back(static_cast<unsigned char>((adjusted >> 8) + 192));
        out.push_back(static_cast<unsigned char>(adjusted & 0xFF));
    }
    else
    {
        out.push_back(0xFF);
        appendBigEndian32(out, static_cast<std::uint32_t>(length));
    }
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> writePacket(const unsigned char tag, const std::vector<unsigned char>& body)
{
    std::vector<unsigned char> out;
    out.push_back(static_cast<unsigned char>(0xC0 | tag));
    appendNewFormatLength(out, body.size());
    appendAll(out, body);
    return out;
}
// -----------------------------------------------------------------------------

// Writers in this file (writePacket below) only ever produce new-format headers, but real-world
// OpenPGP producers (confirmed against GnuPG 2.5.21's own output) still emit OLD-format headers
// (RFC 4880 section 4.2.1) for packets whose tag fits in 4 bits -- e.g. GnuPG encodes a PKESK
// (tag 1) with an old-format 3-byte header but a SEIP (tag 18, too large for old format's 4-bit
// tag field) with a new-format header, in the very same message. GnuPG also encodes the
// Compressed Data packet nested inside a decrypted SEIP body with an old-format "indeterminate
// length" header (length-type 3, RFC 4880 section 4.2.1) -- no length field at all, the body
// simply runs to the end of the enclosing context. dataEnd supplies that context boundary (the
// caller's own end-of-buffer, or an inner boundary like the byte just before the MDC trailer);
// it defaults to data.size() for ordinary top-level parsing.
//
// New-format PARTIAL body lengths (first length byte 224-254, RFC 4880 section 4.2.2.4 -- a body
// split into a sequence of power-of-two-sized chunks, each preceded by its own length octet(s),
// terminated by one final chunk carrying an ordinary definite length) are reported ONLY to callers
// that opt in by passing a non-null isPartialLength. Those callers get bodyLength = the FIRST
// chunk's size together with *isPartialLength = true, and take on the job of walking the rest of
// the chunk sequence themselves (see decodeNewFormatBodyLength/reassemblePartialBodyLengthRange/
// dechunkPartialBody below, which do exactly that). Every caller that passes nullptr -- i.e. every
// caller that wants one already-contiguous packet body -- keeps the original behavior of rejecting
// such a header outright, so definite-length and old-format input is parsed byte-for-byte the way
// it always was.
bool readPacketHeader(const std::vector<unsigned char>& data, std::size_t& pos, unsigned char& tag, std::size_t& bodyLength, const std::size_t dataEnd = static_cast<std::size_t>(-1), bool* isPartialLength = nullptr)
{
    try
    {
        if (isPartialLength != nullptr)
        {
            *isPartialLength = false;
        }

        const std::size_t effectiveEnd = (dataEnd == static_cast<std::size_t>(-1)) ? data.size() : dataEnd;
        if (pos >= data.size() || (data[pos] & 0x80) == 0)
        {
            return false;
        }

        const unsigned char first = data[pos];
        pos += 1;

        if ((first & 0x40) != 0)
        {
            // New format (RFC 4880 section 4.2.2).
            tag = first & 0x3F;
            if (pos >= data.size())
            {
                return false;
            }

            const unsigned char lenFirst = data[pos];
            if (lenFirst < 192)
            {
                bodyLength = lenFirst;
                pos += 1;
            }
            else if (lenFirst < 224)
            {
                if (pos + 1 >= data.size())
                {
                    return false;
                }
                bodyLength = (static_cast<std::size_t>(lenFirst - 192) << 8) + data[pos + 1] + 192;
                pos += 2;
            }
            else if (lenFirst < 255)
            {
                // Partial body length (RFC 4880 section 4.2.2.4) -- opt-in only, see the comment
                // above: bodyLength is just this FIRST chunk, not the whole packet body.
                if (isPartialLength == nullptr)
                {
                    return false;
                }
                bodyLength = static_cast<std::size_t>(1) << (lenFirst & 0x1F);
                *isPartialLength = true;
                pos += 1;
            }
            else
            {
                if (pos + 4 >= data.size())
                {
                    return false;
                }
                bodyLength = (static_cast<std::size_t>(data[pos + 1]) << 24) | (static_cast<std::size_t>(data[pos + 2]) << 16) |
                             (static_cast<std::size_t>(data[pos + 3]) << 8)  |  static_cast<std::size_t>(data[pos + 4]);
                pos += 5;
            }
        }
        else
        {
            // Old format (RFC 4880 section 4.2.1): tag is only 4 bits, length-type is 2 bits.
            tag = (first >> 2) & 0x0F;
            const unsigned char lengthType = first & 0x03;
            if (lengthType == 0)
            {
                if (pos >= data.size())
                {
                    return false;
                }
                bodyLength = data[pos];
                pos += 1;
            }
            else if (lengthType == 1)
            {
                if (pos + 1 >= data.size())
                {
                    return false;
                }
                bodyLength = (static_cast<std::size_t>(data[pos]) << 8) | data[pos + 1];
                pos += 2;
            }
            else if (lengthType == 2)
            {
                if (pos + 3 >= data.size())
                {
                    return false;
                }
                bodyLength = (static_cast<std::size_t>(data[pos]) << 24) | (static_cast<std::size_t>(data[pos + 1]) << 16) |
                             (static_cast<std::size_t>(data[pos + 2]) << 8) |  static_cast<std::size_t>(data[pos + 3]);
                pos += 4;
            }
            else
            {
                // Indeterminate length: body runs to the end of the enclosing context.
                if (pos > effectiveEnd)
                {
                    return false;
                }
                bodyLength = effectiveEnd - pos;
            }
        }
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// How many octets the new-format body-length header starting with `first` occupies (RFC 4880
// section 4.2.2): 1 for a one-octet length (0-191) or a partial length (224-254), 2 for a
// two-octet length (192-223), 5 for the five-octet form (255).
std::size_t newFormatBodyLengthHeaderSize(const unsigned char first)
{
    try
    {
        if (first < 192)
        {
            return 1;
        }
        if (first < 224)
        {
            return 2;
        }
        if (first < 255)
        {
            return 1;
        }
        return 5;
    }
    catch (...)
    {
        return 5;
    }
}
// -----------------------------------------------------------------------------

// Decodes ONE new-format body-length header (RFC 4880 section 4.2.2) from `header` -- the bare
// length octet(s) with no packet tag octet in front, which is exactly what precedes every partial
// body chunk after the first one (section 4.2.2.4). Returns false when availableSize is smaller
// than the encoding the first octet announces, so an incremental caller can simply wait for more
// bytes. isPartial says whether yet another chunk follows this one (first octet 224-254) or this
// is the packet's final, definite-length chunk.
bool decodeNewFormatBodyLength(const unsigned char* header, const std::size_t availableSize, std::size_t& headerSize, std::size_t& chunkLength, bool& isPartial)
{
    try
    {
        if (header == nullptr || availableSize == 0)
        {
            return false;
        }

        const unsigned char first = header[0];
        if (first < 192)
        {
            headerSize = 1;
            chunkLength = first;
            isPartial = false;
            return true;
        }
        if (first < 224)
        {
            if (availableSize < 2)
            {
                return false;
            }
            headerSize = 2;
            chunkLength = (static_cast<std::size_t>(first - 192) << 8) + static_cast<std::size_t>(header[1]) + 192;
            isPartial = false;
            return true;
        }
        if (first < 255)
        {
            headerSize = 1;
            chunkLength = static_cast<std::size_t>(1) << (first & 0x1F);
            isPartial = true;
            return true;
        }
        if (availableSize < 5)
        {
            return false;
        }
        headerSize = 5;
        chunkLength = (static_cast<std::size_t>(header[1]) << 24) | (static_cast<std::size_t>(header[2]) << 16) |
                      (static_cast<std::size_t>(header[3]) << 8)  |  static_cast<std::size_t>(header[4]);
        isPartial = false;
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Strips the per-chunk length headers of a new-format partial-body-length packet body (RFC 4880
// section 4.2.2.4) out of `raw`, appending the de-framed content octets to `content`. Consumes as
// much of `raw` as it can and leaves any incomplete trailing chunk header in place for the next
// call, so a streaming reader can keep feeding it whatever bytes have arrived so far. chunkRemaining
// / finalChunk carry the chunk-sequence state across calls: the caller seeds them from the packet's
// own (first) header, and finalChunk turns true once the terminating definite-length chunk has been
// entered.
bool dechunkPartialBody(std::vector<unsigned char>& raw, std::size_t& chunkRemaining, bool& finalChunk, std::vector<unsigned char>& content)
{
    try
    {
        std::size_t pos = 0;
        while (pos < raw.size())
        {
            if (chunkRemaining > 0)
            {
                const std::size_t available = raw.size() - pos;
                const std::size_t take = (chunkRemaining < available) ? chunkRemaining : available;
                content.insert(content.end(), raw.begin() + pos, raw.begin() + pos + take);
                pos += take;
                chunkRemaining -= take;
                continue;
            }
            if (finalChunk)
            {
                break;
            }
            const std::size_t needed = newFormatBodyLengthHeaderSize(raw[pos]);
            if (raw.size() - pos < needed)
            {
                break;
            }
            std::size_t headerSize = 0;
            std::size_t chunkLength = 0;
            bool isPartial = false;
            if (!decodeNewFormatBodyLength(&raw[pos], raw.size() - pos, headerSize, chunkLength, isPartial))
            {
                return false;
            }
            pos += headerSize;
            chunkRemaining = chunkLength;
            finalChunk = !isPartial;
        }
        raw.erase(raw.begin(), raw.begin() + pos);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Rewrites data[begin, end) -- a sequence of whole OpenPGP packets already held in one contiguous
// buffer -- into `out`, splicing every new-format partial-body-length packet (RFC 4880 section
// 4.2.2.4) back together into a single ordinary definite-length new-format packet, so all the
// buffer-based readers in this file can keep treating a packet body as one contiguous range.
// Packets that are not partial-length framed are copied through byte-for-byte, header included.
// Returns true ONLY when at least one partial-length packet was actually found and rewritten; on
// false `out` is meaningless and the caller must keep using the original bytes -- that is what
// guarantees definite-length/old-format input never even sees a copy, let alone a behavior change.
bool reassemblePartialBodyLengthRange(const std::vector<unsigned char>& data, const std::size_t begin, const std::size_t end, std::vector<unsigned char>& out)
{
    try
    {
        if (begin > end || end > data.size())
        {
            return false;
        }

        out.clear();
        bool rewroteAny = false;
        std::size_t pos = begin;
        while (pos < end)
        {
            const std::size_t headerStart = pos;
            unsigned char tag = 0;
            std::size_t bodyLength = 0;
            bool isPartial = false;
            if (!readPacketHeader(data, pos, tag, bodyLength, end, &isPartial))
            {
                // Trailing bytes that are not a packet header at all (the armor decoder's own
                // padding, a truncated tail, ...): pass them through untouched, exactly as the
                // original buffer would have presented them.
                out.insert(out.end(), data.begin() + headerStart, data.begin() + end);
                pos = end;
                break;
            }

            if (!isPartial)
            {
                const std::size_t remaining = end - pos;
                const std::size_t bodyEnd = (bodyLength > remaining) ? end : (pos + bodyLength);
                out.insert(out.end(), data.begin() + headerStart, data.begin() + bodyEnd);
                pos = bodyEnd;
                continue;
            }

            std::vector<unsigned char> body;
            std::size_t chunkLength = bodyLength;
            bool moreChunks = true;
            while (true)
            {
                if (chunkLength > end - pos)
                {
                    return false;
                }
                body.insert(body.end(), data.begin() + pos, data.begin() + pos + chunkLength);
                pos += chunkLength;
                if (!moreChunks)
                {
                    break;
                }
                if (pos >= end)
                {
                    return false;
                }
                std::size_t headerSize = 0;
                bool nextPartial = false;
                if (!decodeNewFormatBodyLength(&data[pos], end - pos, headerSize, chunkLength, nextPartial))
                {
                    return false;
                }
                pos += headerSize;
                moreChunks = nextPartial;
            }

            out.push_back(static_cast<unsigned char>(0xC0 | tag));
            appendNewFormatLength(out, body.size());
            appendAll(out, body);
            rewroteAny = true;
        }
        return rewroteAny;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Whole-buffer convenience form of reassemblePartialBodyLengthRange above.
bool reassemblePartialBodyLengths(const std::vector<unsigned char>& data, std::vector<unsigned char>& out)
{
    try
    {
        return reassemblePartialBodyLengthRange(data, 0, data.size(), out);
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

void appendSubpacket(std::vector<unsigned char>& out, const unsigned char type, const std::vector<unsigned char>& body)
{
    appendNewFormatLength(out, body.size() + 1);
    out.push_back(type);
    appendAll(out, body);
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> encodeMpi(const CryptoPP::Integer& value)
{
    try
    {
        const std::size_t bitCount = static_cast<std::size_t>(value.BitCount());
        const std::size_t byteCount = (bitCount + 7) / 8;

        std::vector<unsigned char> out;
        appendBigEndian16(out, static_cast<std::uint16_t>(bitCount));
        if (byteCount > 0)
        {
            std::vector<unsigned char> bytes(byteCount);
            value.Encode(bytes.data(), byteCount);
            appendAll(out, bytes);
        }
        return out;
    }
    catch (...)
    {
        return std::vector<unsigned char>();
    }
}
// -----------------------------------------------------------------------------

bool readMpi(const std::vector<unsigned char>& data, std::size_t& pos, CryptoPP::Integer& out)
{
    try
    {
        if (pos + 2 > data.size())
        {
            return false;
        }
        const std::size_t bitLength = readBigEndian16(data, pos);
        pos += 2;
        const std::size_t byteLength = (bitLength + 7) / 8;
        if (pos + byteLength > data.size())
        {
            return false;
        }
        out = CryptoPP::Integer(&data[pos], byteLength);
        pos += byteLength;
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

std::size_t rsaModulusByteLength(const CryptoPP::Integer& modulus)
{
    return static_cast<std::size_t>(modulus.MinEncodedSize());
}
// -----------------------------------------------------------------------------

// ================================================================================================
// CRC24 (RFC 4880 section 6.1) + Radix-64 base64 + ASCII armor (section 6.2).
// ================================================================================================

std::uint32_t crc24(const std::vector<unsigned char>& data)
{
    std::uint32_t crc = 0xB704CEUL;
    for (std::size_t i = 0; i < data.size(); ++i)
    {
        crc ^= (static_cast<std::uint32_t>(data[i]) << 16);
        for (int bit = 0; bit < 8; ++bit)
        {
            crc <<= 1;
            if (crc & 0x1000000UL)
            {
                crc ^= 0x1864CFBUL;
            }
        }
    }
    return crc & 0xFFFFFFUL;
}
// -----------------------------------------------------------------------------

std::string base64Encode(const std::vector<unsigned char>& data)
{
    static const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    std::size_t i = 0;
    while (i + 3 <= data.size())
    {
        const unsigned int n = (static_cast<unsigned int>(data[i]) << 16) | (static_cast<unsigned int>(data[i + 1]) << 8) | data[i + 2];
        out += alphabet[(n >> 18) & 0x3F];
        out += alphabet[(n >> 12) & 0x3F];
        out += alphabet[(n >> 6) & 0x3F];
        out += alphabet[n & 0x3F];
        i += 3;
    }
    const std::size_t rem = data.size() - i;
    if (rem == 1)
    {
        const unsigned int n = static_cast<unsigned int>(data[i]) << 16;
        out += alphabet[(n >> 18) & 0x3F];
        out += alphabet[(n >> 12) & 0x3F];
        out += "==";
    }
    else if (rem == 2)
    {
        const unsigned int n = (static_cast<unsigned int>(data[i]) << 16) | (static_cast<unsigned int>(data[i + 1]) << 8);
        out += alphabet[(n >> 18) & 0x3F];
        out += alphabet[(n >> 12) & 0x3F];
        out += alphabet[(n >> 6) & 0x3F];
        out += "=";
    }
    return out;
}
// -----------------------------------------------------------------------------

bool base64Decode(const std::string& text, std::vector<unsigned char>& out)
{
    try
    {
        static const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        int lookup[256];
        for (int i = 0; i < 256; ++i)
        {
            lookup[i] = -1;
        }
        for (int i = 0; i < 64; ++i)
        {
            lookup[static_cast<unsigned char>(alphabet[i])] = i;
        }

        std::vector<int> digits;
        digits.reserve(text.size());
        for (std::size_t i = 0; i < text.size(); ++i)
        {
            const unsigned char c = static_cast<unsigned char>(text[i]);
            if (c == '=')
            {
                break;
            }
            const int v = lookup[c];
            if (v >= 0)
            {
                digits.push_back(v);
            }
        }

        out.clear();
        std::size_t i = 0;
        while (i + 4 <= digits.size())
        {
            const unsigned int n = (static_cast<unsigned int>(digits[i]) << 18) | (static_cast<unsigned int>(digits[i + 1]) << 12) |
                                   (static_cast<unsigned int>(digits[i + 2]) << 6) | static_cast<unsigned int>(digits[i + 3]);
            out.push_back(static_cast<unsigned char>((n >> 16) & 0xFF));
            out.push_back(static_cast<unsigned char>((n >> 8) & 0xFF));
            out.push_back(static_cast<unsigned char>(n & 0xFF));
            i += 4;
        }
        const std::size_t rem = digits.size() - i;
        if (rem == 2)
        {
            const unsigned int n = (static_cast<unsigned int>(digits[i]) << 18) | (static_cast<unsigned int>(digits[i + 1]) << 12);
            out.push_back(static_cast<unsigned char>((n >> 16) & 0xFF));
        }
        else if (rem == 3)
        {
            const unsigned int n = (static_cast<unsigned int>(digits[i]) << 18) | (static_cast<unsigned int>(digits[i + 1]) << 12) |
                                   (static_cast<unsigned int>(digits[i + 2]) << 6);
            out.push_back(static_cast<unsigned char>((n >> 16) & 0xFF));
            out.push_back(static_cast<unsigned char>((n >> 8) & 0xFF));
        }
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

std::string armorEncode(const std::string& label, const std::vector<unsigned char>& data, bool includeChecksum = true)
{
    try
    {
        std::string out;
        out += "-----BEGIN " + label + "-----\r\n";
        out += "Version: HashCryptoLib CPgpEngine\r\n\r\n";

        const std::string b64 = base64Encode(data);
        std::size_t i = 0;
        while (i < b64.size())
        {
            const std::size_t chunk = (std::min)(static_cast<std::size_t>(64), b64.size() - i);
            out.append(b64, i, chunk);
            out += "\r\n";
            i += chunk;
        }

        if (includeChecksum)
        {
            const std::uint32_t crc = crc24(data);
            unsigned char crcBytes[3];
            crcBytes[0] = static_cast<unsigned char>((crc >> 16) & 0xFF);
            crcBytes[1] = static_cast<unsigned char>((crc >> 8) & 0xFF);
            crcBytes[2] = static_cast<unsigned char>(crc & 0xFF);
            out += "=" + base64Encode(std::vector<unsigned char>(crcBytes, crcBytes + 3)) + "\r\n";
        }
        out += "-----END " + label + "-----\r\n";
        return out;
    }
    catch (...)
    {
        return std::string();
    }
}
// -----------------------------------------------------------------------------

// Parses one armored block starting at the first "-----BEGIN " found in text. blockTypeOut
// receives the label between "-----BEGIN " and "-----" (e.g. "PGP PUBLIC KEY BLOCK"); dataOut
// receives the decoded binary payload. The trailing "=<4-char-crc24>" line is verified against
// the decoded payload when present; a mismatching checksum is treated as a parse failure.
bool armorDecode(const std::string& text, std::string& blockTypeOut, std::vector<unsigned char>& dataOut)
{
    try
    {
        const std::size_t beginPos = text.find("-----BEGIN ");
        if (beginPos == std::string::npos)
        {
            return false;
        }
        const std::size_t labelStart = beginPos + 11;
        const std::size_t labelEnd = text.find("-----", labelStart);
        if (labelEnd == std::string::npos)
        {
            return false;
        }
        blockTypeOut = text.substr(labelStart, labelEnd - labelStart);

        const std::size_t headerAreaStart = labelEnd + 5;
        const std::size_t blankLf = text.find("\n\n", headerAreaStart);
        const std::size_t blankCrLf = text.find("\r\n\r\n", headerAreaStart);
        std::size_t dataStart;
        if (blankCrLf != std::string::npos && (blankLf == std::string::npos || blankCrLf <= blankLf))
        {
            dataStart = blankCrLf + 4;
        }
        else if (blankLf != std::string::npos)
        {
            dataStart = blankLf + 2;
        }
        else
        {
            return false;
        }

        const std::string endMarker = "-----END " + blockTypeOut + "-----";
        const std::size_t endPos = text.find(endMarker, dataStart);
        if (endPos == std::string::npos)
        {
            return false;
        }

        const std::string section = text.substr(dataStart, endPos - dataStart);
        std::vector<std::string> lines;
        {
            std::string current;
            for (std::size_t i = 0; i < section.size(); ++i)
            {
                const char c = section[i];
                if (c == '\n')
                {
                    lines.push_back(current);
                    current.clear();
                }
                else if (c != '\r')
                {
                    current += c;
                }
            }
            if (!current.empty())
            {
                lines.push_back(current);
            }
        }

        std::string dataB64;
        std::string crcB64;
        for (std::size_t i = 0; i < lines.size(); ++i)
        {
            if (lines[i].empty())
            {
                continue;
            }
            if (lines[i][0] == '=' && crcB64.empty())
            {
                crcB64 = lines[i].substr(1);
            }
            else
            {
                dataB64 += lines[i];
            }
        }

        if (!base64Decode(dataB64, dataOut))
        {
            return false;
        }

        if (!crcB64.empty())
        {
            std::vector<unsigned char> crcBytes;
            if (base64Decode(crcB64, crcBytes) && crcBytes.size() == 3)
            {
                const std::uint32_t storedCrc = (static_cast<std::uint32_t>(crcBytes[0]) << 16) |
                                                 (static_cast<std::uint32_t>(crcBytes[1]) << 8) | crcBytes[2];
                if (crc24(dataOut) != storedCrc)
                {
                    return false;
                }
            }
        }
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// ================================================================================================
// RFC 4880 v4 key packets (section 5.5) -- fingerprint/Key ID (section 12.2), String-to-Key
// (section 3.7.1.3, Iterated+Salted) secret-key protection (section 5.5.3, usage octet 254).
// ================================================================================================

void computeFingerprintAndKeyId(const std::vector<unsigned char>& publicKeyPacketBody, unsigned char fingerprintOut[20], unsigned char keyIdOut[8])
{
    try
    {
        std::vector<unsigned char> data;
        data.push_back(0x99);
        appendBigEndian16(data, static_cast<std::uint16_t>(publicKeyPacketBody.size()));
        appendAll(data, publicKeyPacketBody);
        CryptoPP::SHA1().CalculateDigest(fingerprintOut, data.data(), data.size());
        std::memcpy(keyIdOut, fingerprintOut + 12, 8);
    }
    catch (...)
    {
        std::memset(fingerprintOut, 0, 20);
        std::memset(keyIdOut, 0, 8);
    }
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> buildKeyHashPrefix(const std::vector<unsigned char>& publicKeyPacketBody)
{
    std::vector<unsigned char> out;
    out.push_back(0x99);
    appendBigEndian16(out, static_cast<std::uint16_t>(publicKeyPacketBody.size()));
    appendAll(out, publicKeyPacketBody);
    return out;
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> buildRsaPublicKeyPacketBody(const std::uint32_t creationTime, const CryptoPP::Integer& n, const CryptoPP::Integer& e)
{
    std::vector<unsigned char> body;
    body.push_back(4);
    appendBigEndian32(body, creationTime);
    body.push_back(1);
    appendAll(body, encodeMpi(n));
    appendAll(body, encodeMpi(e));
    return body;
}
// -----------------------------------------------------------------------------

bool parseRsaPublicKeyPacketBody(const std::vector<unsigned char>& body, CryptoPP::Integer& n, CryptoPP::Integer& e, unsigned char keyIdOut[8])
{
    try
    {
        if (body.size() < 6 || body[0] != 4 || body[5] != 1)
        {
            return false;
        }
        std::size_t pos = 6;
        if (!readMpi(body, pos, n) || !readMpi(body, pos, e))
        {
            return false;
        }
        unsigned char fingerprint[20];
        computeFingerprintAndKeyId(body, fingerprint, keyIdOut);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// ================================================================================================
// RFC 4880bis / crypto-refresh EdDSA Legacy (algorithm 22, Ed25519) and ECDH (algorithm 18, here
// only used with Curve25519/X25519) public key packet bodies -- byte layout confirmed by
// generating a real Ed25519+Cv25519 identity with a local GnuPG 2.5.21 install and inspecting its
// exported packets directly (gpg --list-packets / hex dump), not from the spec text alone,
// since GnuPG is this engine's actual interop target. Both curve OIDs below are DER content
// octets only (no universal tag 0x06, no separate outer length -- the packet format's own 1-byte
// "OID length" field IS the length prefix): Ed25519 = 1.3.6.1.4.1.11591.15.1 (9 octets), Curve25519
// = 1.3.6.1.4.1.3029.1.5.1 (10 octets). The EC point itself is stored "native" -- CryptoPP's
// ed25519/x25519 raw 32-byte byte arrays copied verbatim, no endianness conversion -- prefixed
// with 0x40 and then MPI-encoded by treating the resulting 33-byte blob as one big-endian integer
// for bit-counting purposes only (this is the same quirk real implementations use: the blob is
// semantically a little-endian-encoded point, but the MPI wrapper around it is computed as if it
// were plain big-endian bytes). Secret scalars (in buildEd25519SecretKeyCleartext/
// buildX25519SecretKeyCleartext below) use the same native-bytes-as-MPI convention but WITHOUT the
// 0x40 prefix (only public POINTS get that prefix, per RFC 4880bis 5.6.5/5.6.6).
// ================================================================================================

const unsigned char PGP_ED25519_OID[9] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01 };
const unsigned char PGP_X25519_OID[10] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01 };
const unsigned char PGP_ALGO_RSA      = 1;
const unsigned char PGP_ALGO_EDDSA    = 22;
const unsigned char PGP_ALGO_ECDSA = 19;
const unsigned char PGP_ALGO_ECDH     = 18;

std::vector<unsigned char> encodeNativePointMpi(const unsigned char point[32])
{
    unsigned char blob[33];
    blob[0] = 0x40;
    std::memcpy(blob + 1, point, 32);
    const CryptoPP::Integer blobInt(blob, 33);
    return encodeMpi(blobInt);
}
// -----------------------------------------------------------------------------

struct PgpPrimeCurve
{
    std::vector<unsigned char> oid;
    CryptoPP::OID parameters;
    unsigned char hash;
};
const PgpPrimeCurve pgpPrimeCurves[] = {
    {{0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}, CryptoPP::ASN1::secp256r1(), 8},
    {{0x2B, 0x81, 0x04, 0x00, 0x22}, CryptoPP::ASN1::secp384r1(), 9},
    {{0x2B, 0x81, 0x04, 0x00, 0x23}, CryptoPP::ASN1::secp521r1(), 10},
    {{0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07}, CryptoPP::ASN1::brainpoolP256r1(), 8},
    {{0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B}, CryptoPP::ASN1::brainpoolP384r1(), 9},
    {{0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D}, CryptoPP::ASN1::brainpoolP512r1(), 10}
};

std::shared_ptr<const PgpEcdsaPublicKey> parsePrimeEcPoint(const std::vector<unsigned char>& body, unsigned char algorithm)
{
    try
    {
        if (body.size() < 9 || body[0] != 4 || body[5] != algorithm)
        {
            return {};
        }
        const auto oidSize = body[6];
        if (static_cast<std::size_t>(oidSize) > body.size() - 9)
        {
            return {};
        }
        const auto curve = std::find_if(std::begin(pgpPrimeCurves), std::end(pgpPrimeCurves), [&](const PgpPrimeCurve& candidate)
        {
            return candidate.oid.size() == oidSize && std::equal(candidate.oid.begin(), candidate.oid.end(), body.begin() + 7);
        });
        if (curve == std::end(pgpPrimeCurves))
        {
            return {};
        }
        const std::size_t mpi = 7 + oidSize;
        const std::size_t pointSize = body.size() - mpi - 2;
        CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP> parameters(curve->parameters);
        const auto& ec = parameters.GetCurve();
        CryptoPP::ECP::Point point;
        if (pointSize != ec.EncodedPointSize(false) || body[mpi + 2] != 4 ||
            readBigEndian16(body, mpi) != (pointSize - 1) * 8 + 3 ||
            !ec.DecodePoint(point, body.data() + mpi + 2, pointSize) || point.identity || !ec.VerifyPoint(point))
        {
            return {};
        }
        auto key = std::make_shared<PgpEcdsaPublicKey>();
        key->Initialize(parameters, point);
        return key;
    }
    catch (...)
    {
        return {};
    }
}
// -----------------------------------------------------------------------------

std::shared_ptr<const PgpPrimeEcdhPublicKey> parsePrimeEcdhPublicKey(const std::vector<unsigned char>& body)
{
    try
    {
        if (body.size() < 13 || body[body.size() - 4] != 3 || body[body.size() - 3] != 1)
        {
            return {};
        }
        const auto hash = body[body.size() - 2];
        const auto wrap = body.back();
        if (hash < 8 || hash > 10 || wrap < 7 || wrap > 9)
        {
            return {};
        }
        const std::vector<unsigned char> publicPoint(body.begin(), body.end() - 4);
        auto key = parsePrimeEcPoint(publicPoint, PGP_ALGO_ECDH);
        if (!key)
        {
            return {};
        }
        const auto width = key->GetGroupParameters().GetCurve().GetField().MaxElementByteLength();
        if ((width > 32 && hash == 8) || (width > 48 && hash == 9))
        {
            return {};
        }
        const auto oidEnd = body.begin() + 7 + body[6];
        return std::make_shared<PgpPrimeEcdhPublicKey>(PgpPrimeEcdhPublicKey{
            std::move(key), {body.begin() + 6, oidEnd}, hash, wrap});
    }
    catch (...)
    {
        return {};
    }
}
// -----------------------------------------------------------------------------

bool readNativePointMpi(const std::vector<unsigned char>& body, std::size_t& pos, unsigned char pointOut[32])
{
    try
    {
        if (pos + 2 > body.size())
        {
            return false;
        }
        const std::size_t bitLength = readBigEndian16(body, pos);
        pos += 2;
        const std::size_t byteLength = (bitLength + 7) / 8;
        if (byteLength != 33 || pos + byteLength > body.size() || body[pos] != 0x40)
        {
            return false;
        }
        std::memcpy(pointOut, &body[pos + 1], 32);
        pos += byteLength;
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> buildEd25519PublicKeyPacketBody(const std::uint32_t creationTime, const unsigned char publicKey[32])
{
    std::vector<unsigned char> body;
    body.push_back(4);
    appendBigEndian32(body, creationTime);
    body.push_back(PGP_ALGO_EDDSA);
    body.push_back(static_cast<unsigned char>(sizeof(PGP_ED25519_OID)));
    appendAll(body, std::vector<unsigned char>(PGP_ED25519_OID, PGP_ED25519_OID + sizeof(PGP_ED25519_OID)));
    appendAll(body, encodeNativePointMpi(publicKey));
    return body;
}
// -----------------------------------------------------------------------------

// KDF parameters (RFC 6637 section 8): 1-octet size of the following fields, then reserved(1)=1,
// KDF hash algorithm, and the symmetric key-wrap algorithm -- SHA-256 (8) / AES-128 (7) below match
// real GnuPG's own default pairing for Curve25519 (confirmed by inspecting a real exported cv25519
// subkey), so computeEcdhKek/aesKeyWrap below hardcode the same pairing rather than negotiating.
std::vector<unsigned char> buildX25519PublicKeyPacketBody(const std::uint32_t creationTime, const unsigned char publicKey[32])
{
    std::vector<unsigned char> body;
    body.push_back(4);
    appendBigEndian32(body, creationTime);
    body.push_back(PGP_ALGO_ECDH);
    body.push_back(static_cast<unsigned char>(sizeof(PGP_X25519_OID)));
    appendAll(body, std::vector<unsigned char>(PGP_X25519_OID, PGP_X25519_OID + sizeof(PGP_X25519_OID)));
    appendAll(body, encodeNativePointMpi(publicKey));
    body.push_back(3);
    body.push_back(1);
    body.push_back(8);
    body.push_back(7);
    return body;
}
// -----------------------------------------------------------------------------

bool parseEd25519PublicKeyPacketBody(const std::vector<unsigned char>& body, unsigned char publicKeyOut[32], unsigned char keyIdOut[8])
{
    try
    {
        if (body.size() < 7 || body[0] != 4 || body[5] != PGP_ALGO_EDDSA)
        {
            return false;
        }
        if (body[6] != sizeof(PGP_ED25519_OID) || body.size() < 7 + sizeof(PGP_ED25519_OID) ||
            std::memcmp(&body[7], PGP_ED25519_OID, sizeof(PGP_ED25519_OID)) != 0)
        {
            return false;
        }
        std::size_t pos = 7 + sizeof(PGP_ED25519_OID);
        if (!readNativePointMpi(body, pos, publicKeyOut))
        {
            return false;
        }
        unsigned char fingerprint[20];
        computeFingerprintAndKeyId(body, fingerprint, keyIdOut);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

bool parseX25519PublicKeyPacketBody(const std::vector<unsigned char>& body, unsigned char publicKeyOut[32], unsigned char keyIdOut[8], unsigned char fingerprintOut[20])
{
    try
    {
        if (body.size() < 7 || body[0] != 4 || body[5] != PGP_ALGO_ECDH)
        {
            return false;
        }
        if (body[6] != sizeof(PGP_X25519_OID) || body.size() < 7 + sizeof(PGP_X25519_OID) ||
            std::memcmp(&body[7], PGP_X25519_OID, sizeof(PGP_X25519_OID)) != 0)
        {
            return false;
        }
        std::size_t pos = 7 + sizeof(PGP_X25519_OID);
        if (!readNativePointMpi(body, pos, publicKeyOut))
        {
            return false;
        }
        // KDF params field (length-prefixed, 4 bytes total for the SHA-256/AES-128 pairing this
        // engine always writes/expects) intentionally not validated here -- see this section's own
        // top comment: this engine hardcodes SHA-256/AES-128 for every X25519 peer regardless of
        // what its own KDF params advertise, matching the overwhelming real-world convention.
        computeFingerprintAndKeyId(body, fingerprintOut, keyIdOut);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> buildEd25519SecretKeyCleartext(const unsigned char privateKey[32])
{
    const CryptoPP::Integer scalarInt(privateKey, 32);
    return encodeMpi(scalarInt);
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> buildX25519SecretKeyCleartext(const unsigned char privateKey[32])
{
    const CryptoPP::Integer scalarInt(privateKey, 32);
    return encodeMpi(scalarInt);
}
// -----------------------------------------------------------------------------

// ================================================================================================
// RFC 3394 AES Key Wrap -- used only by the ECDH (X25519) PKESK path to wrap the AES session key
// under the ECDH-derived KEK (RFC 6637 section 8). This CryptoPP version (8.9) ships no ready-made
// key-wrap primitive, so it is hand-implemented directly against the RFC's own pseudocode using
// CryptoPP::AES's raw single-block interface.
// ================================================================================================

std::vector<unsigned char> aesKeyWrap(const unsigned char* kek, const std::size_t kekLength, const std::vector<unsigned char>& plaintext)
{
    try
    {
        if (plaintext.empty() || plaintext.size() % 8 != 0)
        {
            return std::vector<unsigned char>();
        }
        const std::size_t n = plaintext.size() / 8;

        CryptoPP::AES::Encryption aes;
        aes.SetKey(kek, kekLength);

        unsigned char a[8] = { 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6 };
        std::vector<unsigned char> r(plaintext);

        for (unsigned int j = 0; j <= 5; ++j)
        {
            for (std::size_t i = 1; i <= n; ++i)
            {
                unsigned char block[16];
                std::memcpy(block, a, 8);
                std::memcpy(block + 8, &r[(i - 1) * 8], 8);
                unsigned char encrypted[16];
                aes.ProcessBlock(block, encrypted);
                std::memcpy(a, encrypted, 8);
                const std::uint64_t t = static_cast<std::uint64_t>(n) * static_cast<std::uint64_t>(j) + static_cast<std::uint64_t>(i);
                for (int b = 0; b < 8; ++b)
                {
                    a[7 - b] = static_cast<unsigned char>(a[7 - b] ^ static_cast<unsigned char>((t >> (8 * b)) & 0xFF));
                }
                std::memcpy(&r[(i - 1) * 8], encrypted + 8, 8);
            }
        }

        std::vector<unsigned char> out(8 + plaintext.size());
        std::memcpy(&out[0], a, 8);
        std::memcpy(&out[8], r.data(), r.size());
        return out;
    }
    catch (...)
    {
        return std::vector<unsigned char>();
    }
}
// -----------------------------------------------------------------------------

bool aesKeyUnwrap(const unsigned char* kek, const std::size_t kekLength, const std::vector<unsigned char>& ciphertext, std::vector<unsigned char>& outPlaintext)
{
    try
    {
        if (ciphertext.size() < 16 || ciphertext.size() % 8 != 0)
        {
            return false;
        }
        const std::size_t n = (ciphertext.size() / 8) - 1;

        CryptoPP::AES::Decryption aes;
        aes.SetKey(kek, kekLength);

        unsigned char a[8];
        std::memcpy(a, &ciphertext[0], 8);
        std::vector<unsigned char> r(ciphertext.begin() + 8, ciphertext.end());

        for (int j = 5; j >= 0; --j)
        {
            for (std::size_t i = n; i >= 1; --i)
            {
                const std::uint64_t t = static_cast<std::uint64_t>(n) * static_cast<std::uint64_t>(j) + static_cast<std::uint64_t>(i);
                unsigned char aXor[8];
                std::memcpy(aXor, a, 8);
                for (int b = 0; b < 8; ++b)
                {
                    aXor[7 - b] = static_cast<unsigned char>(aXor[7 - b] ^ static_cast<unsigned char>((t >> (8 * b)) & 0xFF));
                }
                unsigned char block[16];
                std::memcpy(block, aXor, 8);
                std::memcpy(block + 8, &r[(i - 1) * 8], 8);
                unsigned char decrypted[16];
                aes.ProcessBlock(block, decrypted);
                std::memcpy(a, decrypted, 8);
                std::memcpy(&r[(i - 1) * 8], decrypted + 8, 8);
            }
        }

        static const unsigned char expectedIv[8] = { 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6 };
        if (std::memcmp(a, expectedIv, 8) != 0)
        {
            return false;
        }
        outPlaintext = r;
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// RFC 6637 section 7 KDF: Z = leading kekLength octets of HASH(00000001 || sharedSecret || param).
// sharedSecret is the raw, native-byte-order X25519 shared secret (RFC 7748 output, exactly as
// CryptoPP::x25519::Agree produces it) -- Curve25519 is a documented special case in the crypto-
// refresh draft where this raw fixed-size octet string is used directly as the KDF's "X(S)" input,
// unlike classical Weierstrass curves (P-256 etc.) where X(S) is instead the shared point's
// x-coordinate MPI-stripped of its length prefix. Verified empirically below via a real round-trip
// against GnuPG (see RunPgpGnuPgX25519InteropTest), not from spec text alone.
std::vector<unsigned char> computeEcdhKek(const unsigned char sharedSecret[32], const std::vector<unsigned char>& param, const std::size_t kekLength)
{
    try
    {
        std::vector<unsigned char> hashInput;
        appendBigEndian32(hashInput, 1);
        hashInput.insert(hashInput.end(), sharedSecret, sharedSecret + 32);
        appendAll(hashInput, param);
        unsigned char digest[32];
        CryptoPP::SHA256().CalculateDigest(digest, hashInput.data(), hashInput.size());
        return std::vector<unsigned char>(digest, digest + kekLength);
    }
    catch (...)
    {
        return std::vector<unsigned char>();
    }
}
// -----------------------------------------------------------------------------

// RFC 6637 section 7 "param": curve OID (length-prefixed) || public key algorithm ID (18) || the
// same 4-byte KDF-params field written into the key (03 01 08 07, see buildX25519PublicKeyPacketBody)
// || the fixed 20-octet ASCII string "Anonymous Sender    " || the recipient encryption subkey's
// own 20-byte v4 fingerprint.
std::vector<unsigned char> buildEcdhKdfParam(const unsigned char recipientSubkeyFingerprint[20])
{
    std::vector<unsigned char> param;
    param.push_back(static_cast<unsigned char>(sizeof(PGP_X25519_OID)));
    appendAll(param, std::vector<unsigned char>(PGP_X25519_OID, PGP_X25519_OID + sizeof(PGP_X25519_OID)));
    param.push_back(PGP_ALGO_ECDH);
    param.push_back(3);
    param.push_back(1);
    param.push_back(8);
    param.push_back(7);
    static const unsigned char anonymousSender[20] =
    {
        'A', 'n', 'o', 'n', 'y', 'm', 'o', 'u', 's', ' ', 'S', 'e', 'n', 'd', 'e', 'r', ' ', ' ', ' ', ' '
    };
    param.insert(param.end(), anonymousSender, anonymousSender + 20);
    param.insert(param.end(), recipientSubkeyFingerprint, recipientSubkeyFingerprint + 20);
    return param;
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> buildKeyFlagsSubpacket(const unsigned char flags)
{
    std::vector<unsigned char> sub;
    std::vector<unsigned char> body(1, flags);
    appendSubpacket(sub, 27, body);
    return sub;
}
// -----------------------------------------------------------------------------

// RFC 4880 section 5.2.3.6 (type 9): number of seconds after the signed key's own creation time
// that it expires. Only meaningful appended to a self-certification (0x13, primary key
// expiration) or subkey-binding (0x18, subkey expiration) signature's hashed subpackets --
// omitted entirely (not this subpacket with value 0) means "never expires" by RFC 4880
// convention, so callers should simply not append this when expirationSeconds is 0.
std::vector<unsigned char> buildKeyExpirationSubpacket(const std::uint32_t expirationSeconds)
{
    std::vector<unsigned char> sub;
    std::vector<unsigned char> body;
    appendBigEndian32(body, expirationSeconds);
    appendSubpacket(sub, 9, body);
    return sub;
}
// -----------------------------------------------------------------------------

// RFC 4880 section 5.2.3.23 (type 29): 1-byte machine-readable reason code followed by an
// optional UTF-8 human-readable reason. Appended to a revocation signature's (0x20/0x28) hashed
// subpackets by RevokeKeyArmored.
std::vector<unsigned char> buildRevocationReasonSubpacket(const unsigned char reasonCode, const char* reasonText, const int reasonTextSize)
{
    std::vector<unsigned char> sub;
    std::vector<unsigned char> body;
    body.push_back(reasonCode);
    if (reasonText != nullptr && reasonTextSize > 0)
    {
        body.insert(body.end(), reasonText, reasonText + reasonTextSize);
    }
    appendSubpacket(sub, 29, body);
    return sub;
}
// -----------------------------------------------------------------------------

// Iterated+Salted S2K (RFC 4880 3.7.1.3): the (salt||passphrase) octets are hashed repeatedly
// until "codedCount" octets have been fed to the hash. The default encoding 0x60 yields 65536.
constexpr unsigned int decodeS2kCount(const unsigned char coded)
{
    return (16u + (coded & 15u)) << ((coded >> 4) + 6);
}

std::size_t pgpSymmetricSessionKeyLength(unsigned char cipherAlgorithmOctet);

std::vector<unsigned char> deriveS2kKey(const char* password, const int passwordSize, const unsigned char salt[8],
                                       const PgpS2kParameters& s2k, const std::size_t keySize)
{
    try
    {
        const std::size_t codedCount = decodeS2kCount(s2k.countCoded);

        std::vector<unsigned char> saltedPassword;
        appendAll(saltedPassword, std::vector<unsigned char>(salt, salt + 8));
        saltedPassword.insert(saltedPassword.end(), reinterpret_cast<const unsigned char*>(password), reinterpret_cast<const unsigned char*>(password) + passwordSize);

        std::unique_ptr<CryptoPP::HashTransformation> hash;
        switch (s2k.hash)
        {
            case PGP_S2K_HASH_SHA224: hash = std::make_unique<CryptoPP::SHA224>(); break;
            case PGP_S2K_HASH_SHA256: hash = std::make_unique<CryptoPP::SHA256>(); break;
            case PGP_S2K_HASH_SHA384: hash = std::make_unique<CryptoPP::SHA384>(); break;
            case PGP_S2K_HASH_SHA512: hash = std::make_unique<CryptoPP::SHA512>(); break;
            default: return {};
        }

        std::vector<unsigned char> key;
        key.reserve(keySize);
        std::vector<unsigned char> digest(hash->DigestSize());
        // Each additional digest starts with one more zero octet than the preceding digest.
        for (std::size_t block = 0; key.size() < keySize; ++block)
        {
            for (std::size_t prefix = 0; prefix < block; ++prefix)
            {
                const unsigned char zero = 0;
                hash->Update(&zero, 1);
            }
            std::size_t remaining = std::max(codedCount, saltedPassword.size());
            while (remaining > 0)
            {
                const std::size_t chunk = std::min(remaining, saltedPassword.size());
                hash->Update(saltedPassword.data(), chunk);
                remaining -= chunk;
            }
            hash->Final(digest.data());
            const std::size_t take = std::min(digest.size(), keySize - key.size());
            key.insert(key.end(), digest.begin(), digest.begin() + take);
        }
        return key;
    }
    catch (...)
    {
        return std::vector<unsigned char>();
    }
}
// -----------------------------------------------------------------------------

// RFC 4880 5.5.3 requires the two secret primes be written smaller-first (p < q) and the trailing
// MPI be u = p^-1 mod q (the inverse of the FIRST written prime, modulo the second) -- CryptoPP's
// own GetMultiplicativeInverseOfPrime2ModPrime1() computes the OPPOSITE direction (its own PKCS#1
// CRT "qInv" convention, q^-1 mod p) and CryptoPP does not guarantee GetPrime1() < GetPrime2()
// either, so both must be handled explicitly here rather than trusting the CryptoPP accessor
// names to already match OpenPGP's convention. Verified against real GnuPG 2.5.21: a key exported
// with the naive (wrong-direction, unsorted) encoding imports and lists fine (gpg's own
// --list-keys never touches the encrypted secret payload) but fails to actually SIGN with real
// gpg ("Bad secret key" with the correct passphrase, or "Bad signature" once the passphrase itself
// checks out) -- this bug was invisible to every previous internal-only or list-keys-only PGP test.
std::vector<unsigned char> buildRsaSecretKeyCleartext(const CryptoPP::RSA::PrivateKey& privateKey)
{
    std::vector<unsigned char> cleartext;
    const CryptoPP::Integer& prime1 = privateKey.GetPrime1();
    const CryptoPP::Integer& prime2 = privateKey.GetPrime2();
    const CryptoPP::Integer& p = (prime1 < prime2) ? prime1 : prime2;
    const CryptoPP::Integer& q = (prime1 < prime2) ? prime2 : prime1;
    const CryptoPP::Integer u = p.InverseMod(q);

    appendAll(cleartext, encodeMpi(privateKey.GetPrivateExponent()));
    appendAll(cleartext, encodeMpi(p));
    appendAll(cleartext, encodeMpi(q));
    appendAll(cleartext, encodeMpi(u));
    return cleartext;
}
// -----------------------------------------------------------------------------

// Iterated+Salted, SHA-1-checksummed (usage octet 254) secret-key protection envelope (RFC 4880
// 5.5.3) -- algorithm-agnostic: cleartext is the already-built concatenation of the secret key's
// own MPI(s) (RSA's 4 MPIs d/p/q/u, or a single raw-scalar MPI for Ed25519/X25519, see
// buildRsaSecretKeyCleartext/buildEd25519SecretKeyCleartext/buildX25519SecretKeyCleartext above).
std::vector<unsigned char> encryptSecretKeyMaterial(const std::vector<unsigned char>& publicKeyPacketBody, const std::vector<unsigned char>& cleartext, const char* password, const int passwordSize, const PgpS2kParameters& s2k)
{
    try
    {
        CryptoPP::AutoSeededRandomPool rng;

        unsigned char sha1Check[20];
        CryptoPP::SHA1().CalculateDigest(sha1Check, cleartext.data(), cleartext.size());
        std::vector<unsigned char> plainWithCheck = cleartext;
        appendAll(plainWithCheck, std::vector<unsigned char>(sha1Check, sha1Check + 20));

        unsigned char salt[8];
        rng.GenerateBlock(salt, 8);
        const std::size_t keySize = pgpSymmetricSessionKeyLength(static_cast<unsigned char>(s2k.cipher));
        const std::vector<unsigned char> s2kKey = deriveS2kKey(password, passwordSize, salt, s2k, keySize);
        if (s2kKey.size() != keySize)
        {
            return std::vector<unsigned char>();
        }

        unsigned char iv[16];
        rng.GenerateBlock(iv, 16);

        std::vector<unsigned char> encrypted(plainWithCheck.size());
        CryptoPP::CFB_Mode<CryptoPP::AES>::Encryption enc;
        enc.SetKeyWithIV(s2kKey.data(), s2kKey.size(), iv, 16);
        enc.ProcessData(encrypted.data(), plainWithCheck.data(), plainWithCheck.size());

        std::vector<unsigned char> body;
        appendAll(body, publicKeyPacketBody);
        body.push_back(254);
        body.push_back(static_cast<unsigned char>(s2k.cipher));
        body.push_back(3);
        body.push_back(static_cast<unsigned char>(s2k.hash));
        appendAll(body, std::vector<unsigned char>(salt, salt + 8));
        body.push_back(s2k.countCoded);
        appendAll(body, std::vector<unsigned char>(iv, iv + 16));
        appendAll(body, encrypted);
        return body;
    }
    catch (...)
    {
        return std::vector<unsigned char>();
    }
}
// -----------------------------------------------------------------------------

bool checkPasswordHash(const unsigned char storedHash[32], const char* password, const int passwordSize)
{
    try
    {
        unsigned char computed[32];
        CryptoPP::SHA256().CalculateDigest(computed, reinterpret_cast<const CryptoPP::byte*>(password), static_cast<std::size_t>(passwordSize));
        return std::memcmp(computed, storedHash, 32) == 0;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// ================================================================================================
// RFC 4880 v4 signature packets (section 5.2) -- construction (self-cert/subkey-binding/detached/
// clear-sign all share this) and verification.
// ================================================================================================

std::vector<unsigned char> buildSignaturePacket(const CryptoPP::RSA::PrivateKey& signingKey, const unsigned char signatureType, const std::vector<unsigned char>& documentData, const std::vector<unsigned char>& extraHashedSubpacket, const unsigned char issuerKeyId[8])
{
    try
    {
        CryptoPP::AutoSeededRandomPool rng;
        const std::uint32_t now = static_cast<std::uint32_t>(std::time(nullptr));

        std::vector<unsigned char> hashedSubpackets;
        {
            std::vector<unsigned char> timeBody;
            appendBigEndian32(timeBody, now);
            appendSubpacket(hashedSubpackets, 2, timeBody);
        }
        appendAll(hashedSubpackets, extraHashedSubpacket);

        std::vector<unsigned char> unhashedSubpackets;
        {
            std::vector<unsigned char> issuerBody(issuerKeyId, issuerKeyId + 8);
            appendSubpacket(unhashedSubpackets, 16, issuerBody);
        }

        std::vector<unsigned char> toBeHashed;
        appendAll(toBeHashed, documentData);
        toBeHashed.push_back(4);
        toBeHashed.push_back(signatureType);
        toBeHashed.push_back(1);
        toBeHashed.push_back(8);
        appendBigEndian16(toBeHashed, static_cast<std::uint16_t>(hashedSubpackets.size()));
        appendAll(toBeHashed, hashedSubpackets);

        const std::size_t hashedPortionLength = 6 + hashedSubpackets.size();
        toBeHashed.push_back(4);
        toBeHashed.push_back(0xFF);
        appendBigEndian32(toBeHashed, static_cast<std::uint32_t>(hashedPortionLength));

        unsigned char leftHash[32];
        CryptoPP::SHA256().CalculateDigest(leftHash, toBeHashed.data(), toBeHashed.size());

        CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA256>::Signer signer(signingKey);
        std::vector<unsigned char> rawSignature(signer.SignatureLength());
        signer.SignMessage(rng, toBeHashed.data(), toBeHashed.size(), rawSignature.data());
        const CryptoPP::Integer sigInt(rawSignature.data(), rawSignature.size());
        const std::vector<unsigned char> sigMpi = encodeMpi(sigInt);

        std::vector<unsigned char> body;
        body.push_back(4);
        body.push_back(signatureType);
        body.push_back(1);
        body.push_back(8);
        appendBigEndian16(body, static_cast<std::uint16_t>(hashedSubpackets.size()));
        appendAll(body, hashedSubpackets);
        appendBigEndian16(body, static_cast<std::uint16_t>(unhashedSubpackets.size()));
        appendAll(body, unhashedSubpackets);
        body.push_back(leftHash[0]);
        body.push_back(leftHash[1]);
        appendAll(body, sigMpi);

        return writePacket(PGP_TAG_SIGNATURE, body);
    }
    catch (...)
    {
        return std::vector<unsigned char>();
    }
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> buildV3RsaSignature(const CryptoPP::RSA::PrivateKey& key, const std::vector<unsigned char>& document, const unsigned char issuer[8])
{
    try
    {
        std::vector<unsigned char> body{3, 5, 0};
        appendBigEndian32(body, static_cast<std::uint32_t>(std::time(nullptr)));
        auto hashed = document;
        hashed.insert(hashed.end(), body.begin() + 2, body.end());

        unsigned char digest[CryptoPP::SHA256::DIGESTSIZE];
        CryptoPP::SHA256().CalculateDigest(digest, hashed.data(), hashed.size());
        CryptoPP::AutoSeededRandomPool rng;
        CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA256>::Signer signer(key);
        std::vector<unsigned char> signature(signer.SignatureLength());
        signer.SignMessage(rng, hashed.data(), hashed.size(), signature.data());

        body.insert(body.end(), issuer, issuer + 8);
        body.push_back(PGP_ALGO_RSA);
        body.push_back(8); // SHA-256
        body.insert(body.end(), digest, digest + 2);
        appendAll(body, encodeMpi(CryptoPP::Integer(signature.data(), signature.size())));
        return writePacket(PGP_TAG_SIGNATURE, body);
    }
    catch (...)
    {
        return {};
    }
}
// -----------------------------------------------------------------------------

// pkAlgorithm/hashAlgorithm are no longer hardcoded to RSA/SHA-256 here -- this parser accepts
// both this engine's two supported combinations (RSA+SHA-256, algorithm octet 1/hash octet 8; or
// EdDSA+SHA-512, algorithm octet 22/hash octet 10, matching real GnuPG's own Ed25519 signatures)
// and leaves the algorithm-specific interpretation of the trailing MPI(s) to the caller:
// signatureMpiValue is RSA's single signature-integer MPI OR EdDSA's "r" MPI; signatureMpiValue2
// is only populated (and only meaningful) for EdDSA, holding its second "s" MPI.
struct ParsedSignature
{
    bool valid;
    unsigned char pkAlgorithm;
    unsigned char signatureType;
    unsigned char hashAlgorithm;
    std::vector<unsigned char> hashedSubpackets;
    std::vector<unsigned char> signatureMpiValue;
    std::vector<unsigned char> signatureMpiValue2;

    ParsedSignature() : valid(false), pkAlgorithm(0), signatureType(0), hashAlgorithm(0) {}
};
// -----------------------------------------------------------------------------

ParsedSignature parseSignaturePacketBody(const std::vector<unsigned char>& body)
{
    ParsedSignature result;
    try
    {
        if (body.size() < 6 || body[0] != 4)
        {
            return result;
        }
        std::size_t pos = 1;
        result.signatureType = body[pos]; pos += 1;
        result.pkAlgorithm = body[pos]; pos += 1;
        if (result.pkAlgorithm != PGP_ALGO_RSA && result.pkAlgorithm != PGP_ALGO_EDDSA && result.pkAlgorithm != PGP_ALGO_ECDSA)
        {
            return result;
        }
        result.hashAlgorithm = body[pos]; pos += 1;
        if (result.hashAlgorithm != 8 && result.hashAlgorithm != 9 && result.hashAlgorithm != 10)
        {
            return result;
        }

        if (pos + 2 > body.size())
        {
            return result;
        }
        const std::size_t hashedLength = readBigEndian16(body, pos);
        pos += 2;
        if (pos + hashedLength > body.size())
        {
            return result;
        }
        result.hashedSubpackets.assign(body.begin() + pos, body.begin() + pos + hashedLength);
        pos += hashedLength;

        if (pos + 2 > body.size())
        {
            return result;
        }
        const std::size_t unhashedLength = readBigEndian16(body, pos);
        pos += 2;
        if (pos + unhashedLength > body.size())
        {
            return result;
        }
        pos += unhashedLength;

        if (pos + 2 > body.size())
        {
            return result;
        }
        pos += 2;

        if (pos + 2 > body.size())
        {
            return result;
        }
        const std::size_t sigBitLength = readBigEndian16(body, pos);
        pos += 2;
        const std::size_t sigByteLength = (sigBitLength + 7) / 8;
        if (pos + sigByteLength > body.size())
        {
            return result;
        }
        result.signatureMpiValue.assign(body.begin() + pos, body.begin() + pos + sigByteLength);
        pos += sigByteLength;

        if (result.pkAlgorithm == PGP_ALGO_EDDSA || result.pkAlgorithm == PGP_ALGO_ECDSA)
        {
            if (pos + 2 > body.size())
            {
                return result;
            }
            const std::size_t sigBitLength2 = readBigEndian16(body, pos);
            pos += 2;
            const std::size_t sigByteLength2 = (sigBitLength2 + 7) / 8;
            if (pos + sigByteLength2 > body.size())
            {
                return result;
            }
            result.signatureMpiValue2.assign(body.begin() + pos, body.begin() + pos + sigByteLength2);
            if (result.pkAlgorithm == PGP_ALGO_ECDSA && pos + sigByteLength2 != body.size())
            {
                return result;
            }
        }

        result.valid = true;
        return result;
    }
    catch (...)
    {
        result.valid = false;
        return result;
    }
}
// -----------------------------------------------------------------------------

// signaturePacketBytes is a full packet (header+body). Returns false only on a parse/technical
// failure (isValid left untouched); a cryptographically invalid signature is reported as
// *isValid=false with a true return (same NO_ERROR/*isValid split CCryptoApi::VerifyBuffer uses).
template<class Hash, class Feed>
int verifyEcdsa(const PgpEcdsaPublicKey& key, const ParsedSignature& parsed, const std::vector<unsigned char>& signature, Feed&& feed, bool* isValid)
{
    typename CryptoPP::ECDSA<CryptoPP::ECP, Hash>::Verifier verifier(key);
    std::unique_ptr<CryptoPP::PK_MessageAccumulator> accumulator(verifier.NewVerificationAccumulator());
    verifier.InputSignature(*accumulator, signature.data(), signature.size());
    const int status = feed(*accumulator);
    if (status != NO_ERROR)
    {
        return status;
    }
    std::vector<unsigned char> trailer{4, parsed.signatureType, PGP_ALGO_ECDSA, parsed.hashAlgorithm};
    appendBigEndian16(trailer, static_cast<std::uint16_t>(parsed.hashedSubpackets.size()));
    appendAll(trailer, parsed.hashedSubpackets);
    const auto hashedSize = static_cast<std::uint32_t>(trailer.size());
    trailer.insert(trailer.end(), {4, 0xFF});
    appendBigEndian32(trailer, hashedSize);
    accumulator->Update(trailer.data(), trailer.size());
    *isValid = verifier.Verify(accumulator.release());
    return NO_ERROR;
}
// -----------------------------------------------------------------------------

template<class Feed>
int verifyEcdsaPacket(const PgpEcdsaPublicKey& key, const std::vector<unsigned char>& packet, Feed&& feed, bool* isValid)
{
    try
    {
        *isValid = false;
        std::size_t pos = 0;
        std::size_t length = 0;
        unsigned char tag = 0;
        if (!readPacketHeader(packet, pos, tag, length) || tag != PGP_TAG_SIGNATURE || length != packet.size() - pos)
        {
            return INVALID_DATA;
        }
        const auto parsed = parseSignaturePacketBody(std::vector<unsigned char>(packet.begin() + pos, packet.end()));
        const auto& order = key.GetGroupParameters().GetSubgroupOrder();
        const std::size_t width = order.ByteCount();
        if (!parsed.valid || parsed.pkAlgorithm != PGP_ALGO_ECDSA || parsed.signatureMpiValue.empty() ||
            parsed.signatureMpiValue2.empty() || parsed.signatureMpiValue.size() > width ||
            parsed.signatureMpiValue2.size() > width || (width > 32 && parsed.hashAlgorithm == 8) ||
            (width > 48 && parsed.hashAlgorithm == 9))
        {
            return INVALID_DATA;
        }
        std::vector<unsigned char> signature(width * 2, 0);
        std::copy_backward(parsed.signatureMpiValue.begin(), parsed.signatureMpiValue.end(), signature.begin() + width);
        std::copy_backward(parsed.signatureMpiValue2.begin(), parsed.signatureMpiValue2.end(), signature.end());
        switch (parsed.hashAlgorithm)
        {
            case 8: return verifyEcdsa<CryptoPP::SHA256>(key, parsed, signature, feed, isValid);
            case 9: return verifyEcdsa<CryptoPP::SHA384>(key, parsed, signature, feed, isValid);
            case 10: return verifyEcdsa<CryptoPP::SHA512>(key, parsed, signature, feed, isValid);
            default: return INVALID_DATA;
        }
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

bool verifyEcdsaDocument(const PgpEcdsaPublicKey& key, const std::vector<unsigned char>& document, const std::vector<unsigned char>& signature, bool* valid)
{
    return verifyEcdsaPacket(key, signature, [&](CryptoPP::PK_MessageAccumulator& accumulator)
    {
        if (!document.empty())
        {
            accumulator.Update(document.data(), document.size());
        }
        return NO_ERROR;
    }, valid) == NO_ERROR;
}
// -----------------------------------------------------------------------------

template<class Hash, class Feed>
int signPrimePacket(const PgpOwnPrimeKey& key, unsigned char type, const std::vector<unsigned char>& extra,
                    const unsigned char issuer[8], Feed&& feed, std::vector<unsigned char>& output)
{
    typename CryptoPP::ECDSA<CryptoPP::ECP, Hash>::Signer signer(key.secret);
    CryptoPP::AutoSeededRandomPool rng;
    std::unique_ptr<CryptoPP::PK_MessageAccumulator> accumulator(signer.NewSignatureAccumulator(rng));
    Hash digest;
    const int status = feed(*accumulator, digest);
    if (status != NO_ERROR)
    {
        return status;
    }

    std::vector<unsigned char> hashed;
    std::vector<unsigned char> timestamp;
    appendBigEndian32(timestamp, static_cast<std::uint32_t>(std::time(nullptr)));
    appendSubpacket(hashed, 2, timestamp);
    appendAll(hashed, extra);

    std::vector<unsigned char> body{4, type, PGP_ALGO_ECDSA, key.hash};
    appendBigEndian16(body, static_cast<std::uint16_t>(hashed.size()));
    appendAll(body, hashed);
    auto trailer = body;
    trailer.insert(trailer.end(), {4, 0xFF});
    appendBigEndian32(trailer, static_cast<std::uint32_t>(body.size()));
    accumulator->Update(trailer.data(), trailer.size());
    digest.Update(trailer.data(), trailer.size());

    std::vector<unsigned char> signature(signer.MaxSignatureLength());
    const auto length = signer.Sign(rng, accumulator.release(), signature.data());
    if (length == 0 || length % 2 != 0)
    {
        return UNEXPECTED_ERROR;
    }
    unsigned char digestPrefix[2];
    digest.TruncatedFinal(digestPrefix, sizeof(digestPrefix));
    std::vector<unsigned char> unhashed;
    appendSubpacket(unhashed, 16, {issuer, issuer + 8});
    appendBigEndian16(body, static_cast<std::uint16_t>(unhashed.size()));
    appendAll(body, unhashed);
    body.insert(body.end(), digestPrefix, digestPrefix + sizeof(digestPrefix));
    const auto half = length / 2;
    appendAll(body, encodeMpi(CryptoPP::Integer(signature.data(), half)));
    appendAll(body, encodeMpi(CryptoPP::Integer(signature.data() + half, half)));
    output = writePacket(PGP_TAG_SIGNATURE, body);
    return NO_ERROR;
}
// -----------------------------------------------------------------------------

template<class Feed>
int signPrimePacket(const PgpOwnPrimeKey& key, unsigned char type, const std::vector<unsigned char>& extra,
                    const unsigned char issuer[8], Feed&& feed, std::vector<unsigned char>& output)
{
    switch (key.hash)
    {
        case 8: return signPrimePacket<CryptoPP::SHA256>(key, type, extra, issuer, feed, output);
        case 9: return signPrimePacket<CryptoPP::SHA384>(key, type, extra, issuer, feed, output);
        case 10: return signPrimePacket<CryptoPP::SHA512>(key, type, extra, issuer, feed, output);
        default: return INVALID_DATA;
    }
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> buildPrimeSignature(const PgpOwnPrimeKey& key, unsigned char type, const std::vector<unsigned char>& document, const std::vector<unsigned char>& extra, const unsigned char issuer[8])
{
    std::vector<unsigned char> packet;
    signPrimePacket(key, type, extra, issuer, [&](auto& accumulator, auto& digest)
    {
        if (!document.empty())
        {
            accumulator.Update(document.data(), document.size());
            digest.Update(document.data(), document.size());
        }
        return NO_ERROR;
    }, packet);
    return packet;
}
// -----------------------------------------------------------------------------

std::shared_ptr<const PgpOwnPrimeKey> generatePrimeKey(const PgpPrimeCurve& curve, std::uint32_t created, bool encrypt)
{
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP> parameters(curve.parameters);
    auto key = std::make_shared<PgpOwnPrimeKey>();
    key->secret.Initialize(rng, parameters);
    key->hash = curve.hash;
    PgpEcdsaPublicKey publicKey;
    key->secret.MakePublicKey(publicKey);
    std::vector<unsigned char> point(parameters.GetCurve().EncodedPointSize(false));
    parameters.GetCurve().EncodePoint(point.data(), publicKey.GetPublicElement(), false);
    key->publicBody.push_back(4);
    appendBigEndian32(key->publicBody, created);
    key->publicBody.push_back(encrypt ? PGP_ALGO_ECDH : PGP_ALGO_ECDSA);
    key->publicBody.push_back(static_cast<unsigned char>(curve.oid.size()));
    appendAll(key->publicBody, curve.oid);
    appendAll(key->publicBody, encodeMpi(CryptoPP::Integer(point.data(), point.size())));
    if (encrypt)
    {
        key->publicBody.insert(key->publicBody.end(), {3, 1, curve.hash, static_cast<unsigned char>(curve.hash - 1)});
        key->ecdh = parsePrimeEcdhPublicKey(key->publicBody);
        if (!key->ecdh)
        {
            return {};
        }
    }
    return key;
}
// -----------------------------------------------------------------------------

std::unique_ptr<CryptoPP::PK_Verifier> makeRsaVerifier(const CryptoPP::RSA::PublicKey& key, unsigned char hash)
{
    switch (hash)
    {
        case 8: return std::make_unique<CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA256>::Verifier>(key);
        case 9: return std::make_unique<CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA384>::Verifier>(key);
        case 10: return std::make_unique<CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA512>::Verifier>(key);
        default: return {};
    }
}
// -----------------------------------------------------------------------------

bool verifySignaturePacket(const CryptoPP::RSA::PublicKey& verifyingKey, const std::vector<unsigned char>& documentData, const std::vector<unsigned char>& signaturePacketBytes, bool* isValid)
{
    try
    {
        std::size_t pos = 0;
        unsigned char tag = 0;
        std::size_t bodyLength = 0;
        if (!readPacketHeader(signaturePacketBytes, pos, tag, bodyLength) || tag != PGP_TAG_SIGNATURE)
        {
            return false;
        }
        if (pos + bodyLength > signaturePacketBytes.size())
        {
            return false;
        }

        const std::vector<unsigned char> body(signaturePacketBytes.begin() + pos, signaturePacketBytes.begin() + pos + bodyLength);
        if (!body.empty() && body[0] == 3)
        {
            if (body.size() < 21 || body[1] != 5 || body[2] != 0 || body[15] != PGP_ALGO_RSA || body[16] != 8)
            {
                return false;
            }
            std::size_t mpiPos = 19;
            CryptoPP::Integer signature;
            if (!readMpi(body, mpiPos, signature) || mpiPos != body.size() || signature >= verifyingKey.GetModulus())
            {
                return false;
            }
            auto hashed = documentData;
            hashed.insert(hashed.end(), body.begin() + 2, body.begin() + 7);
            unsigned char digest[CryptoPP::SHA256::DIGESTSIZE];
            CryptoPP::SHA256().CalculateDigest(digest, hashed.data(), hashed.size());
            if (digest[0] != body[17] || digest[1] != body[18])
            {
                *isValid = false;
                return true;
            }
            std::vector<unsigned char> fixedSignature(rsaModulusByteLength(verifyingKey.GetModulus()));
            signature.Encode(fixedSignature.data(), fixedSignature.size());
            CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA256>::Verifier verifier(verifyingKey);
            *isValid = verifier.VerifyMessage(hashed.data(), hashed.size(), fixedSignature.data(), fixedSignature.size());
            return true;
        }
        const ParsedSignature parsed = parseSignaturePacketBody(body);
        if (!parsed.valid || parsed.pkAlgorithm != PGP_ALGO_RSA)
        {
            return false;
        }

        std::vector<unsigned char> toBeHashed;
        appendAll(toBeHashed, documentData);
        toBeHashed.push_back(4);
        toBeHashed.push_back(parsed.signatureType);
        toBeHashed.push_back(1);
        toBeHashed.push_back(parsed.hashAlgorithm);
        appendBigEndian16(toBeHashed, static_cast<std::uint16_t>(parsed.hashedSubpackets.size()));
        appendAll(toBeHashed, parsed.hashedSubpackets);

        const std::size_t hashedPortionLength = 6 + parsed.hashedSubpackets.size();
        toBeHashed.push_back(4);
        toBeHashed.push_back(0xFF);
        appendBigEndian32(toBeHashed, static_cast<std::uint32_t>(hashedPortionLength));

        const std::size_t fixedLength = rsaModulusByteLength(verifyingKey.GetModulus());
        std::vector<unsigned char> fixedSignature(fixedLength, 0);
        const CryptoPP::Integer sigInt(parsed.signatureMpiValue.data(), parsed.signatureMpiValue.size());
        const auto verifier = makeRsaVerifier(verifyingKey, parsed.hashAlgorithm);
        if (!verifier || sigInt >= verifyingKey.GetModulus())
        {
            return false;
        }
        sigInt.Encode(fixedSignature.data(), fixedLength);

        *isValid = verifier->VerifyMessage(toBeHashed.data(), toBeHashed.size(), fixedSignature.data(), fixedSignature.size());
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// ================================================================================================
// Ed25519 (EdDSA Legacy, algorithm 22) signature packets -- same v4 signature framing as
// buildSignaturePacket/verifySignaturePacket above, but SHA-512 (hash octet 10, per crypto-refresh's
// mandatory EdDSA/SHA-512 pairing and confirmed against a real GnuPG-produced Ed25519 self-
// signature) instead of SHA-256, and two MPIs (r, s -- CryptoPP's ed25519 64-byte raw r||s
// signature output, split in half, each half copied verbatim into a big-endian MPI with no
// endianness conversion, same native-bytes-as-MPI convention as the public key point) instead of
// RSA's single signature-integer MPI.
// ================================================================================================

std::vector<unsigned char> buildEd25519SignaturePacket(const unsigned char privateKey[32], const unsigned char signatureType, const std::vector<unsigned char>& documentData, const std::vector<unsigned char>& extraHashedSubpacket, const unsigned char issuerKeyId[8])
{
    try
    {
        const std::uint32_t now = static_cast<std::uint32_t>(std::time(nullptr));

        std::vector<unsigned char> hashedSubpackets;
        {
            std::vector<unsigned char> timeBody;
            appendBigEndian32(timeBody, now);
            appendSubpacket(hashedSubpackets, 2, timeBody);
        }
        appendAll(hashedSubpackets, extraHashedSubpacket);

        std::vector<unsigned char> unhashedSubpackets;
        {
            std::vector<unsigned char> issuerBody(issuerKeyId, issuerKeyId + 8);
            appendSubpacket(unhashedSubpackets, 16, issuerBody);
        }

        std::vector<unsigned char> toBeHashed;
        appendAll(toBeHashed, documentData);
        toBeHashed.push_back(4);
        toBeHashed.push_back(signatureType);
        toBeHashed.push_back(PGP_ALGO_EDDSA);
        toBeHashed.push_back(10);
        appendBigEndian16(toBeHashed, static_cast<std::uint16_t>(hashedSubpackets.size()));
        appendAll(toBeHashed, hashedSubpackets);

        const std::size_t hashedPortionLength = 6 + hashedSubpackets.size();
        toBeHashed.push_back(4);
        toBeHashed.push_back(0xFF);
        appendBigEndian32(toBeHashed, static_cast<std::uint32_t>(hashedPortionLength));

        // OpenPGP's v4 EdDSA convention (confirmed empirically against a real GnuPG-produced
        // self-signature -- see this file's own commit history/notes) is NOT RFC 8032 PureEdDSA
        // over the raw trailer bytes: it hashes the trailer with the declared hash algorithm
        // (SHA-512 here) FIRST, then runs the Ed25519 core signing primitive over that 64-byte
        // digest as if it were an ordinary fixed-size message -- i.e. the same "hash algorithm
        // octet selects what actually gets hashed, then the PK primitive signs the digest"
        // pattern RSA/DSA/ECDSA use, just reusing Ed25519's own signing procedure as the raw PK
        // primitive rather than a padding scheme. A naive RFC 8032 PureEdDSA call directly over
        // toBeHashed (letting Ed25519 do its own internal hashing) produces a signature real
        // GnuPG rejects as "bad signature" even though it verifies fine against this engine's own
        // (self-consistently wrong) verifier -- this was caught only by real-GnuPG interop
        // testing, not by this engine's own round-trip tests.
        unsigned char leftHash[64];
        CryptoPP::SHA512().CalculateDigest(leftHash, toBeHashed.data(), toBeHashed.size());

        CryptoPP::ed25519Signer signer(privateKey);
        unsigned char rawSignature[64];
        signer.SignMessage(CryptoPP::NullRNG(), leftHash, 64, rawSignature);

        const CryptoPP::Integer rInt(rawSignature, 32);
        const CryptoPP::Integer sInt(rawSignature + 32, 32);

        std::vector<unsigned char> body;
        body.push_back(4);
        body.push_back(signatureType);
        body.push_back(PGP_ALGO_EDDSA);
        body.push_back(10);
        appendBigEndian16(body, static_cast<std::uint16_t>(hashedSubpackets.size()));
        appendAll(body, hashedSubpackets);
        appendBigEndian16(body, static_cast<std::uint16_t>(unhashedSubpackets.size()));
        appendAll(body, unhashedSubpackets);
        body.push_back(leftHash[0]);
        body.push_back(leftHash[1]);
        appendAll(body, encodeMpi(rInt));
        appendAll(body, encodeMpi(sInt));

        return writePacket(PGP_TAG_SIGNATURE, body);
    }
    catch (...)
    {
        return std::vector<unsigned char>();
    }
}
// -----------------------------------------------------------------------------

// ================================================================================================
// Multi-UID/multi-subkey document/signature helpers (gpg --edit-key adduid/deluid/addkey/expire/
// primary parity). Generalize the inline logic GenerateKeyPair above duplicates once per algorithm
// branch (self-cert document, subkey-binding document, RSA-vs-Ed25519 signing dispatch) so
// AddUserId/RevokeUserId/AddSubkey/RevokeSubkey/SetKeyExpiration/SetPrimaryUserId below share one
// implementation instead of re-duplicating it a third+ time.
// ================================================================================================

// Document shape for a 0x13 self-certification signature (RFC 4880 5.2.4) -- also reused verbatim
// for a 0x30 certification-revocation signature, which signs the identical bytes.
std::vector<unsigned char> buildUserIdCertificationDocument(const std::vector<unsigned char>& masterPubBody, const std::vector<unsigned char>& uidBody, unsigned char subjectPrefix = 0xB4)
{
    std::vector<unsigned char> document = buildKeyHashPrefix(masterPubBody);
    document.push_back(subjectPrefix);
    appendBigEndian32(document, static_cast<std::uint32_t>(uidBody.size()));
    appendAll(document, uidBody);
    return document;
}
// -----------------------------------------------------------------------------

// Document shape for a 0x18 subkey-binding signature -- also reused verbatim for a 0x28 subkey-
// revocation signature, which signs the identical bytes.
std::vector<unsigned char> buildSubkeyBindingDocument(const std::vector<unsigned char>& masterPubBody, const std::vector<unsigned char>& subkeyPubBody)
{
    std::vector<unsigned char> document = buildKeyHashPrefix(masterPubBody);
    appendAll(document, buildKeyHashPrefix(subkeyPubBody));
    return document;
}
// -----------------------------------------------------------------------------

// RFC 4880 section 5.2.3.19 (subpacket type 25): single boolean octet marking a self-certification
// as designating the primary User ID. Only ever emitted by SetPrimaryUserId's freshly-issued cert
// -- AddUserId's initial cert never sets it (a lone UID is implicitly primary, matching real gpg
// never emitting subpacket 25 on a single-UID key).
std::vector<unsigned char> buildPrimaryUserIdSubpacket(const bool isPrimary)
{
    std::vector<unsigned char> sub;
    std::vector<unsigned char> body(1, isPrimary ? 1 : 0);
    appendSubpacket(sub, 25, body);
    return sub;
}
// -----------------------------------------------------------------------------

// signWithOwnMasterKey/buildOwnMasterPubBody/buildOwnSubkeyPubBody/renderOwnKeyBlocks (all of which
// need access to this instance's private Impl) are declared as CPgpEngine PRIVATE MEMBER functions
// instead of free functions here -- Impl is a private nested type (PgpEngine.h), inaccessible to
// free functions even within this same .cpp file's anonymous namespace. See their definitions
// further down this file, alongside the other CPgpEngine:: method bodies.

// Same NO_ERROR/*isValid convention as verifySignaturePacket above.
bool verifyEd25519SignaturePacket(const unsigned char publicKey[32], const std::vector<unsigned char>& documentData, const std::vector<unsigned char>& signaturePacketBytes, bool* isValid)
{
    try
    {
        std::size_t pos = 0;
        unsigned char tag = 0;
        std::size_t bodyLength = 0;
        if (!readPacketHeader(signaturePacketBytes, pos, tag, bodyLength) || tag != PGP_TAG_SIGNATURE)
        {
            return false;
        }
        if (pos + bodyLength > signaturePacketBytes.size())
        {
            return false;
        }

        const std::vector<unsigned char> body(signaturePacketBytes.begin() + pos, signaturePacketBytes.begin() + pos + bodyLength);
        const ParsedSignature parsed = parseSignaturePacketBody(body);
        if (!parsed.valid || parsed.pkAlgorithm != PGP_ALGO_EDDSA || parsed.hashAlgorithm != 10)
        {
            return false;
        }

        std::vector<unsigned char> toBeHashed;
        appendAll(toBeHashed, documentData);
        toBeHashed.push_back(4);
        toBeHashed.push_back(parsed.signatureType);
        toBeHashed.push_back(PGP_ALGO_EDDSA);
        toBeHashed.push_back(10);
        appendBigEndian16(toBeHashed, static_cast<std::uint16_t>(parsed.hashedSubpackets.size()));
        appendAll(toBeHashed, parsed.hashedSubpackets);

        const std::size_t hashedPortionLength = 6 + parsed.hashedSubpackets.size();
        toBeHashed.push_back(4);
        toBeHashed.push_back(0xFF);
        appendBigEndian32(toBeHashed, static_cast<std::uint32_t>(hashedPortionLength));

        unsigned char rawSignature[64];
        std::memset(rawSignature, 0, 64);
        const CryptoPP::Integer rInt(parsed.signatureMpiValue.data(), parsed.signatureMpiValue.size());
        const CryptoPP::Integer sInt(parsed.signatureMpiValue2.data(), parsed.signatureMpiValue2.size());
        rInt.Encode(rawSignature, 32);
        sInt.Encode(rawSignature + 32, 32);

        // See buildEd25519SignaturePacket's own comment -- OpenPGP EdDSA verifies the SHA-512
        // digest of toBeHashed through Ed25519's core primitive, not toBeHashed itself.
        unsigned char digest[64];
        CryptoPP::SHA512().CalculateDigest(digest, toBeHashed.data(), toBeHashed.size());

        CryptoPP::ed25519Verifier verifier(publicKey);
        *isValid = verifier.VerifyMessage(digest, 64, rawSignature, 64);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// RFC 4880 5.4 One-Pass Signature Packet (tag 4) -- announces, BEFORE the Literal Data packet that
// follows it, that a Signature packet of this shape will come AFTER that data (so a streaming
// verifier can start hashing without buffering the whole message first). Body layout: version(1)=3,
// signatureType(1), hashAlgorithm(1), publicKeyAlgorithm(1), keyId(8), isLast(1) -- isLast=1 for the
// (only) signer in a single-signer message, matching real gpg's own "last=1" output for the same
// case (confirmed via `gpg --list-packets` against a real combined sign+encrypt message while
// building this). hashAlgorithm/publicKeyAlgorithm here MUST match what buildSignaturePacket/
// buildEd25519SignaturePacket actually used for the Signature packet that follows (8/SHA-256 for
// RSA, 10/SHA-512 for EdDSA, per those functions) -- a mismatch would make real gpg reject the
// message even though our own parser doesn't care.
std::vector<unsigned char> buildOnePassSignaturePacket( const unsigned char signatureType, const unsigned char hashAlgorithm,
                                                       const unsigned char publicKeyAlgorithm, const unsigned char keyId[8], const bool isLast)
{
    try
    {
        std::vector<unsigned char> body;
        body.push_back(3);
        body.push_back(signatureType);
        body.push_back(hashAlgorithm);
        body.push_back(publicKeyAlgorithm);
        body.insert(body.end(), keyId, keyId + 8);
        body.push_back(isLast ? 1 : 0);
        return writePacket(PGP_TAG_ONE_PASS_SIG, body);
    }
    catch (...)
    {
        return std::vector<unsigned char>();
    }
}
// -----------------------------------------------------------------------------

// ================================================================================================
// RFC 4880 section 7 clear-sign canonicalization: trailing whitespace (space/tab) and any line-
// ending CR are stripped before hashing/dash-escaping; every line (including the last) is hashed
// and displayed with a trailing CRLF -- a deliberate v1 simplification of the original-trailing-
// newline edge case, self-consistent since this engine also verifies what it produces.
// ================================================================================================

std::vector<std::string> splitAndCanonicalizeLines(const std::string& text)
{
    std::vector<std::string> lines;
    std::string current;
    for (std::size_t i = 0; i < text.size(); ++i)
    {
        const char c = text[i];
        if (c == '\n')
        {
            if (!current.empty() && current[current.size() - 1] == '\r')
            {
                current.erase(current.size() - 1);
            }
            while (!current.empty() && (current[current.size() - 1] == ' ' || current[current.size() - 1] == '\t'))
            {
                current.erase(current.size() - 1);
            }
            lines.push_back(current);
            current.clear();
        }
        else
        {
            current += c;
        }
    }
    if (!current.empty() || !lines.empty())
    {
        if (!current.empty() && current[current.size() - 1] == '\r')
        {
            current.erase(current.size() - 1);
        }
        while (!current.empty() && (current[current.size() - 1] == ' ' || current[current.size() - 1] == '\t'))
        {
            current.erase(current.size() - 1);
        }
        lines.push_back(current);
    }
    return lines;
}
// -----------------------------------------------------------------------------

// ================================================================================================
// RFC 4880 message body packets (sections 5.6/5.9/5.13/5.14) -- Compressed Data (ZIP), Literal
// Data, Sym. Encrypted Integrity Protected Data (AES-256-CFB, zero IV, SHA-1 MDC).
// ================================================================================================

std::size_t pgpSymmetricSessionKeyLength(const unsigned char cipherAlgorithmOctet)
{
    switch (cipherAlgorithmOctet)
    {
        case PGP_SYMMETRIC_IDEA:
        case PGP_SYMMETRIC_CAST5:
        case PGP_SYMMETRIC_BLOWFISH:
        case PGP_SYMMETRIC_AES128:
        case PGP_SYMMETRIC_CAMELLIA128:
            return 16;
        case PGP_SYMMETRIC_TRIPLEDES:
        case PGP_SYMMETRIC_AES192:
        case PGP_SYMMETRIC_CAMELLIA192:
            return 24;
        case PGP_SYMMETRIC_AES256:
        case PGP_SYMMETRIC_TWOFISH:
        case PGP_SYMMETRIC_CAMELLIA256:
            return 32;
        default:
            return 0;
    }
}
// -----------------------------------------------------------------------------

std::size_t pgpMessageBlockSize(unsigned char algorithm)
{
    return algorithm <= PGP_SYMMETRIC_BLOWFISH ? 8 : 16;
}
// -----------------------------------------------------------------------------

template<bool Encrypt, typename Cipher>
std::unique_ptr<CryptoPP::StreamTransformation> makePgpCfb(const unsigned char* key, std::size_t keySize)
{
    using Mode = CryptoPP::CFB_Mode<Cipher>;
    using Direction = std::conditional_t<Encrypt, typename Mode::Encryption, typename Mode::Decryption>;
    auto cfb = std::make_unique<Direction>();
    const unsigned char iv[Cipher::BLOCKSIZE]{};
    cfb->SetKeyWithIV(key, keySize, iv, sizeof(iv));
    return cfb;
}
// -----------------------------------------------------------------------------

template<bool Encrypt>
std::unique_ptr<CryptoPP::StreamTransformation> makePgpMessageCfb(unsigned char algorithm, const unsigned char* key, std::size_t keySize)
{
    switch (algorithm)
    {
        case PGP_SYMMETRIC_IDEA: return makePgpCfb<Encrypt, CryptoPP::IDEA>(key, keySize);
        case PGP_SYMMETRIC_TRIPLEDES: return makePgpCfb<Encrypt, CryptoPP::DES_EDE3>(key, keySize);
        case PGP_SYMMETRIC_CAST5: return makePgpCfb<Encrypt, CryptoPP::CAST128>(key, keySize);
        case PGP_SYMMETRIC_BLOWFISH: return makePgpCfb<Encrypt, CryptoPP::Blowfish>(key, keySize);
        case PGP_SYMMETRIC_AES128:
        case PGP_SYMMETRIC_AES192:
        case PGP_SYMMETRIC_AES256:
            return makePgpCfb<Encrypt, CryptoPP::AES>(key, keySize);
        case PGP_SYMMETRIC_TWOFISH: return makePgpCfb<Encrypt, CryptoPP::Twofish>(key, keySize);
        case PGP_SYMMETRIC_CAMELLIA128:
        case PGP_SYMMETRIC_CAMELLIA192:
        case PGP_SYMMETRIC_CAMELLIA256:
            return makePgpCfb<Encrypt, CryptoPP::Camellia>(key, keySize);
        default:
            return nullptr;
    }
}
// -----------------------------------------------------------------------------

// Builds a single PKESK packet (header+body) for one recipient, RSA-PKCS#1v1.5 or ECDH per
// recipient.algorithm -- shared by buildEncryptedMessageMultiRecipient below and
// encryptFileStreaming further down. cipherAlgorithmOctet is the RFC 4880 section 9.3 symmetric
// algorithm this session key is actually for (see SetSymmetricCipherPreference) -- embedded
// plaintext-side-by-side with the key itself inside the PKESK's own encrypted blob (RFC 4880
// section 5.1), so the recipient's decrypt path can select the matching cipher/key length.
std::vector<unsigned char> derivePrimeEcdhKek(const PgpPrimeEcdhPublicKey& peer, const CryptoPP::SecByteBlock& sharedSecret, const unsigned char fingerprint[20])
{
    auto param = peer.oid;
    param.insert(param.end(), {PGP_ALGO_ECDH, 3, 1, peer.hash, peer.wrap});
    constexpr char label[] = "Anonymous Sender    ";
    param.insert(param.end(), label, label + sizeof(label) - 1);
    param.insert(param.end(), fingerprint, fingerprint + 20);
    const unsigned char counter[] = {0, 0, 0, 1};
    std::unique_ptr<CryptoPP::HashTransformation> hash;
    switch (peer.hash)
    {
        case 8: hash = std::make_unique<CryptoPP::SHA256>(); break;
        case 9: hash = std::make_unique<CryptoPP::SHA384>(); break;
        case 10: hash = std::make_unique<CryptoPP::SHA512>(); break;
        default: return {};
    }
    hash->Update(counter, sizeof(counter));
    hash->Update(sharedSecret.data(), sharedSecret.size());
    hash->Update(param.data(), param.size());
    std::vector<unsigned char> kek(pgpSymmetricSessionKeyLength(peer.wrap));
    hash->TruncatedFinal(kek.data(), kek.size());
    return kek;
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> buildPkeskPacketForRecipient(const PgpEncryptionRecipient& recipient, const unsigned char* sessionKey, const std::size_t sessionKeyLength, const unsigned char cipherAlgorithmOctet, PgpDataFormat format)
{
    try
    {
        CryptoPP::AutoSeededRandomPool rng;

        std::vector<unsigned char> sessionKeyPlain;
        const bool v6 = format == PgpDataFormat::SeipdV2;
        if (!v6)
        {
            sessionKeyPlain.push_back(cipherAlgorithmOctet);
        }
        auto packetPrefix = [&](bool rsa)
        {
            if (v6)
            {
                const auto* fingerprint = rsa ? recipient.rsaFingerprint : recipient.x25519Fingerprint;
                std::vector<unsigned char> body{6, 21, 4};
                body.insert(body.end(), fingerprint, fingerprint + 20);
                return body;
            }
            const auto* keyId = rsa ? recipient.rsaKeyId : recipient.x25519KeyId;
            std::vector<unsigned char> body{3};
            body.insert(body.end(), keyId, keyId + 8);
            return body;
        };
        sessionKeyPlain.insert(sessionKeyPlain.end(), sessionKey, sessionKey + sessionKeyLength);
        {
            unsigned int checksum = 0;
            for (std::size_t i = 0; i < sessionKeyLength; ++i)
            {
                checksum += sessionKey[i];
            }
            sessionKeyPlain.push_back(static_cast<unsigned char>((checksum >> 8) & 0xFF));
            sessionKeyPlain.push_back(static_cast<unsigned char>(checksum & 0xFF));
        }

        if (recipient.algorithm == PGP_KEY_ALGORITHM_RSA)
        {
            CryptoPP::RSAES<CryptoPP::PKCS1v15>::Encryptor encryptor(recipient.rsaPublicKey);
            std::vector<unsigned char> pkcsCipher(encryptor.FixedCiphertextLength());
            encryptor.Encrypt(rng, sessionKeyPlain.data(), sessionKeyPlain.size(), pkcsCipher.data());
            const CryptoPP::Integer cipherInt(pkcsCipher.data(), pkcsCipher.size());
            const std::vector<unsigned char> cipherMpi = encodeMpi(cipherInt);

            auto pkeskBody = packetPrefix(true);
            pkeskBody.push_back(PGP_ALGO_RSA);
            appendAll(pkeskBody, cipherMpi);
            return writePacket(PGP_TAG_PKESK, pkeskBody);
        }
        else
        {
            std::vector<unsigned char> ephemeralMpi;
            std::vector<unsigned char> kek;
            if (recipient.ecdhKey)
            {
                const auto& peer = *recipient.ecdhKey;
                const auto& parameters = peer.key->GetGroupParameters();
                CryptoPP::ECDH<CryptoPP::ECP>::Domain dh(parameters);
                CryptoPP::SecByteBlock privateKey(dh.PrivateKeyLength());
                std::vector<unsigned char> ephemeral(dh.PublicKeyLength());
                std::vector<unsigned char> publicKey(dh.PublicKeyLength());
                parameters.GetCurve().EncodePoint(publicKey.data(), peer.key->GetPublicElement(), false);
                dh.GenerateKeyPair(rng, privateKey.data(), ephemeral.data());
                CryptoPP::SecByteBlock shared(dh.AgreedValueLength());
                if (!dh.Agree(shared.data(), privateKey.data(), publicKey.data()))
                {
                    return {};
                }
                kek = derivePrimeEcdhKek(peer, shared, recipient.x25519Fingerprint);
                ephemeralMpi = encodeMpi(CryptoPP::Integer(ephemeral.data(), ephemeral.size()));
            }
            else
            {
                CryptoPP::x25519 dh;
                unsigned char ephemeralPrivateKey[32];
                unsigned char ephemeralPublicKey[32];
                dh.GenerateKeyPair(rng, ephemeralPrivateKey, ephemeralPublicKey);
                unsigned char sharedSecret[32];
                if (!dh.Agree(sharedSecret, ephemeralPrivateKey, recipient.x25519PublicKey))
                {
                    return {};
                }
                const auto param = buildEcdhKdfParam(recipient.x25519Fingerprint);
                kek = computeEcdhKek(sharedSecret, param, 16);
                ephemeralMpi = encodeNativePointMpi(ephemeralPublicKey);
            }
            if (kek.empty())
            {
                return {};
            }

            // RFC 6637 section 8: PKCS#5-pad sessionKeyPlain to a multiple of 8 octets before
            // AES key-wrapping it (a value already a multiple of 8 still gets one full extra
            // block of padding -- the value at every padding byte position IS the padding length).
            std::vector<unsigned char> padded = sessionKeyPlain;
            const std::size_t padLength = 8 - (padded.size() % 8);
            for (std::size_t i = 0; i < padLength; ++i)
            {
                padded.push_back(static_cast<unsigned char>(padLength));
            }
            const std::vector<unsigned char> wrapped = aesKeyWrap(kek.data(), kek.size(), padded);
            if (wrapped.empty())
            {
                return std::vector<unsigned char>();
            }

            auto pkeskBody = packetPrefix(false);
            pkeskBody.push_back(PGP_ALGO_ECDH);
            appendAll(pkeskBody, ephemeralMpi);
            pkeskBody.push_back(static_cast<unsigned char>(wrapped.size()));
            appendAll(pkeskBody, wrapped);
            return writePacket(PGP_TAG_PKESK, pkeskBody);
        }
    }
    catch (...)
    {
        return std::vector<unsigned char>();
    }
}
// -----------------------------------------------------------------------------

const EVP_CIPHER* ocbCipher(unsigned char cipherId)
{
    switch (cipherId)
    {
        case PGP_SYMMETRIC_AES128: return EVP_aes_128_ocb();
        case PGP_SYMMETRIC_AES192: return EVP_aes_192_ocb();
        case PGP_SYMMETRIC_AES256: return EVP_aes_256_ocb();
        default: return nullptr;
    }
}
// -----------------------------------------------------------------------------

constexpr std::size_t PGP_OCB_HEADER_SIZE = 19;
constexpr std::size_t PGP_OCB_TAG_SIZE = 16;

constexpr std::size_t PGP_SEIPD_V2_HEADER_SIZE = 36;

std::size_t ocbHeaderSize(unsigned char version)
{
    return version == 2 ? PGP_SEIPD_V2_HEADER_SIZE : PGP_OCB_HEADER_SIZE;
}

struct OcbPacketKey
{
    CryptoPP::SecByteBlock material;
    std::size_t keyLength;

    OcbPacketKey(const unsigned char* header, const unsigned char* sessionKey)
        : keyLength(pgpSymmetricSessionKeyLength(header[1]))
    {
        if (header[0] == 0)
        {
            return;
        }
        const bool seipdV2 = header[0] == 2;
        material.resize(keyLength + (seipdV2 ? 7 : 15));
        if (seipdV2)
        {
            const unsigned char info[] = {0xD2, header[0], header[1], header[2], header[3]};
            CryptoPP::HKDF<CryptoPP::SHA256>().DeriveKey(material.data(), material.size(),
                sessionKey, keyLength, header + 4, 32, info, sizeof(info));
        }
        else
        {
            std::copy_n(sessionKey, keyLength, material.data());
            std::copy_n(header + 4, 15, material.data() + keyLength);
        }
    }
};
// -----------------------------------------------------------------------------

bool processOcbChunk(EVP_CIPHER_CTX* context, const EVP_CIPHER* cipher, bool encrypt,
                     const unsigned char* header, const OcbPacketKey& key,
                     std::uint64_t index, std::uint64_t totalSize, bool finalTag,
                     const unsigned char* input, std::size_t length, unsigned char* output)
{
    std::array<unsigned char, 15> nonce{};
    const bool seipdV2 = header[0] == 2;
    std::copy_n(key.material.data() + key.keyLength, seipdV2 ? 7 : 15, nonce.begin());
    std::array<unsigned char, 21> aad{
        static_cast<unsigned char>(seipdV2 ? 0xD2 : 0xD4), header[0], header[1], header[2], header[3]};
    const std::size_t aadSize = seipdV2 ? 5 : 13;
    for (std::size_t i = 0; i < 8; ++i)
    {
        const auto indexByte = static_cast<unsigned char>(index >> (8 * i));
        nonce[14 - i] ^= indexByte;
        if (!seipdV2)
        {
            aad[12 - i] = indexByte;
        }
        aad[aadSize + 7 - i] = static_cast<unsigned char>(totalSize >> (8 * i));
    }

    int ignored = 0;
    int written = 0;
    int tail = 0;
    if (EVP_CipherInit_ex(context, cipher, nullptr, nullptr, nullptr, encrypt) != 1 ||
        EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_CipherInit_ex(context, nullptr, nullptr, key.material.data(), nonce.data(), encrypt) != 1 ||
        EVP_CipherUpdate(context, nullptr, &ignored, aad.data(), static_cast<int>(aadSize + (finalTag ? 8 : 0))) != 1 ||
        (length != 0 && EVP_CipherUpdate(context, output, &written, input, static_cast<int>(length)) != 1) ||
        (!encrypt && EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_TAG, PGP_OCB_TAG_SIZE,
                                       const_cast<unsigned char*>(input + length)) != 1) ||
        EVP_CipherFinal_ex(context, output + written, &tail) != 1 ||
        static_cast<std::size_t>(written + tail) != length)
    {
        return false;
    }

    return !encrypt || EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG, PGP_OCB_TAG_SIZE,
                                          output + length) == 1;
}
// -----------------------------------------------------------------------------

bool decryptOcbPacket(const unsigned char* body, std::size_t size, unsigned char cipherId,
                      const std::vector<unsigned char>& key, std::vector<unsigned char>& output)
{
    if (size == 0)
    {
        return false;
    }
    const auto headerSize = ocbHeaderSize(body[0]);
    const EVP_CIPHER* cipher = ocbCipher(cipherId);
    if (!cipher || size < headerSize + 2 * PGP_OCB_TAG_SIZE ||
        (body[0] != 1 && body[0] != 2) || body[1] != cipherId || body[2] != 2 || body[3] > 16)
    {
        return false;
    }

    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context)
    {
        return false;
    }

    const std::size_t chunkSize = std::size_t{1} << (body[3] + 6);
    const std::size_t finalTagOffset = size - PGP_OCB_TAG_SIZE;
    std::vector<unsigned char> plaintext;
    std::uint64_t index = 0;
    std::size_t offset = headerSize;
    const OcbPacketKey packetKey(body, key.data());
    while (offset != finalTagOffset)
    {
        if (finalTagOffset - offset <= PGP_OCB_TAG_SIZE)
        {
            return false;
        }
        const std::size_t length = std::min(chunkSize, finalTagOffset - offset - PGP_OCB_TAG_SIZE);
        const std::size_t previousSize = plaintext.size();
        plaintext.resize(previousSize + length + PGP_OCB_TAG_SIZE);
        if (!processOcbChunk(context.get(), cipher, false, body, packetKey, index, 0, false,
                             body + offset, length, plaintext.data() + previousSize))
        {
            return false;
        }
        plaintext.resize(previousSize + length);
        offset += length + PGP_OCB_TAG_SIZE;
        ++index;
    }

    std::array<unsigned char, PGP_OCB_TAG_SIZE> finalScratch{};
    if (!processOcbChunk(context.get(), cipher, false, body, packetKey, index, plaintext.size(),
                         true, body + offset, 0, finalScratch.data()))
    {
        return false;
    }

    output = std::move(plaintext);
    return true;
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> encryptOcbPacket(const std::vector<unsigned char>& plaintext,
                                            unsigned char cipherId, const unsigned char* key,
                                            CryptoPP::AutoSeededRandomPool& rng, PgpDataFormat format)
{
    const EVP_CIPHER* cipher = ocbCipher(cipherId);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!cipher || !context || plaintext.empty())
    {
        return {};
    }

    const unsigned char chunkExponent = 10;
    const std::size_t chunkSize = std::size_t{1} << (chunkExponent + 6);
    const bool seipdV2 = format == PgpDataFormat::SeipdV2;
    std::vector<unsigned char> body{static_cast<unsigned char>(seipdV2 ? 2 : 1), cipherId, 2, chunkExponent};
    body.resize(ocbHeaderSize(body[0]));
    rng.GenerateBlock(body.data() + 4, body.size() - 4);
    const OcbPacketKey packetKey(body.data(), key);

    std::uint64_t index = 0;
    for (std::size_t offset = 0; offset < plaintext.size(); ++index)
    {
        const std::size_t length = std::min(chunkSize, plaintext.size() - offset);
        const std::size_t start = body.size();
        body.resize(start + length + PGP_OCB_TAG_SIZE);
        if (!processOcbChunk(context.get(), cipher, true, body.data(), packetKey, index, 0, false,
                             plaintext.data() + offset, length, body.data() + start))
        {
            return {};
        }
        offset += length;
    }

    const std::size_t start = body.size();
    body.resize(start + PGP_OCB_TAG_SIZE);
    if (!processOcbChunk(context.get(), cipher, true, body.data(), packetKey, index, plaintext.size(),
                         true, nullptr, 0, body.data() + start))
    {
        return {};
    }
    return writePacket(seipdV2 ? PGP_TAG_SEIP : PGP_TAG_AEAD, body);
}
// -----------------------------------------------------------------------------

std::vector<unsigned char> buildEncryptedDataPacket(const std::vector<unsigned char>& innerPacket,
                                                    unsigned char cipherAlgorithmOctet,
                                                    const unsigned char* sessionKey, std::size_t sessionKeyLength,
                                                    CryptoPP::AutoSeededRandomPool& rng, PgpDataFormat format)
{
    if (format != PgpDataFormat::SeipdV1)
    {
        return encryptOcbPacket(innerPacket, cipherAlgorithmOctet, sessionKey, rng, format);
    }
    const auto blockSize = pgpMessageBlockSize(cipherAlgorithmOctet);
    const auto prefixSize = blockSize + 2;

    unsigned char prefix[18];
    rng.GenerateBlock(prefix, blockSize);
    prefix[blockSize] = prefix[blockSize - 2];
    prefix[blockSize + 1] = prefix[blockSize - 1];

    std::vector<unsigned char> plainForCfb;
    plainForCfb.insert(plainForCfb.end(), prefix, prefix + prefixSize);
    appendAll(plainForCfb, innerPacket);

    unsigned char mdcHash[20];
    {
        std::vector<unsigned char> mdcPreimage = plainForCfb;
        mdcPreimage.push_back(0xD3);
        mdcPreimage.push_back(0x14);
        CryptoPP::SHA1().CalculateDigest(mdcHash, mdcPreimage.data(), mdcPreimage.size());
    }
    plainForCfb.push_back(0xD3);
    plainForCfb.push_back(0x14);
    plainForCfb.insert(plainForCfb.end(), mdcHash, mdcHash + 20);

    std::vector<unsigned char> cfbCiphertext(plainForCfb.size());
    {
        const auto enc = makePgpMessageCfb<true>(cipherAlgorithmOctet, sessionKey, sessionKeyLength);
        enc->ProcessData(cfbCiphertext.data(), plainForCfb.data(), plainForCfb.size());
    }

    std::vector<unsigned char> seipBody;
    seipBody.push_back(1);
    appendAll(seipBody, cfbCiphertext);
    return writePacket(PGP_TAG_SEIP, seipBody);
}
// -----------------------------------------------------------------------------

// One PKESK packet per entry in `recipients` (all wrapping the SAME randomly generated session
// key), followed by one shared SEIP packet -- the multi-recipient extension of what used to be
// buildEncryptedMessage(single RSA recipient); recipients.size()==1 with a single RSA entry
// produces the same packet layout. The cipher controls the session-key and CFB prefix sizes.
bool buildEncryptedMessageMultiRecipient(const std::vector<PgpEncryptionRecipient>& recipients, const unsigned char cipherAlgorithmOctet, const unsigned char* plaintext, const std::size_t plaintextSize, std::vector<unsigned char>& out, PgpDataFormat format)
{
    try
    {
        if (recipients.empty())
        {
            return false;
        }
        CryptoPP::AutoSeededRandomPool rng;
        const std::size_t sessionKeyLength = pgpSymmetricSessionKeyLength(cipherAlgorithmOctet);

        std::vector<unsigned char> literalBody;
        literalBody.push_back('b');
        literalBody.push_back(0);
        appendBigEndian32(literalBody, 0);
        if (plaintextSize > 0)
        {
            literalBody.insert(literalBody.end(), plaintext, plaintext + plaintextSize);
        }
        const std::vector<unsigned char> literalPacket = writePacket(PGP_TAG_LITERAL_DATA, literalBody);

        std::string deflated;
        {
            CryptoPP::Deflator deflator(new CryptoPP::StringSink(deflated));
            deflator.Put(literalPacket.data(), literalPacket.size());
            deflator.MessageEnd();
        }
        std::vector<unsigned char> compressedBody;
        compressedBody.push_back(1);
        compressedBody.insert(compressedBody.end(), deflated.begin(), deflated.end());
        const std::vector<unsigned char> compressedPacket = writePacket(PGP_TAG_COMPRESSED_DATA, compressedBody);

        unsigned char sessionKey[32];
        rng.GenerateBlock(sessionKey, sessionKeyLength);

        const auto seipPacket = buildEncryptedDataPacket(compressedPacket, cipherAlgorithmOctet,
                                                        sessionKey, sessionKeyLength, rng, format);
        if (seipPacket.empty())
        {
            return false;
        }

        out.clear();
        for (std::size_t i = 0; i < recipients.size(); ++i)
        {
            const std::vector<unsigned char> pkeskPacket = buildPkeskPacketForRecipient(recipients[i], sessionKey, sessionKeyLength, cipherAlgorithmOctet, format);
            if (pkeskPacket.empty())
            {
                return false;
            }
            appendAll(out, pkeskPacket);
        }
        appendAll(out, seipPacket);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Picks which of this identity's own keys should actually produce a NEW signature: the most-
// recently-added, non-revoked, sign-capable (keyFlags & 0x02) entry in ownSubkeys if one exists
// (gpg --edit-key addkey sign-subkey parity -- SignBuffer/ClearSignString/EncryptAndSignBuffer/
// EncryptAndSignStringArmored all route through this so a subkey added via AddSubkey(sign) is
// actually used for new signatures, not just exportable/revocable), else the master key itself
// (this instance's pre-existing, single-key behavior, unchanged). A free function rather than a
// CPgpEngine member (see PgpEngine.h's own comment on why shared impl_-touching logic usually
// lives in member functions instead) because every field it needs is passed in explicitly by its
// (member-function) callers, sidestepping the need for impl_ access here.
void selectActiveSigningKeyMaterial(const std::vector<PgpOwnSubkey>& ownSubkeys,
                                     const CryptoPP::RSA::PrivateKey& masterRsaKey, const unsigned char masterEd25519Key[32], const unsigned char masterKeyId[8],
                                     CryptoPP::RSA::PrivateKey& outRsaKey, unsigned char outEd25519Key[32], unsigned char outKeyId[8])
{
    for (std::size_t i = ownSubkeys.size(); i > 0; --i)
    {
        const PgpOwnSubkey& subkey = ownSubkeys[i - 1];
        if (subkey.isRevoked || (subkey.keyFlags & 0x02) == 0)
        {
            continue;
        }
        outRsaKey = subkey.rsaPrivateKey;
        std::memcpy(outEd25519Key, subkey.ed25519PrivateKey, 32);
        std::memcpy(outKeyId, subkey.keyId, 8);
        return;
    }
    outRsaKey = masterRsaKey;
    std::memcpy(outEd25519Key, masterEd25519Key, 32);
    std::memcpy(outKeyId, masterKeyId, 8);
}
// -----------------------------------------------------------------------------

// Sibling of buildEncryptedMessageMultiRecipient above, producing real gpg's own default combined
// "--sign --encrypt" wire format: instead of compressing just the Literal Data packet, this
// compresses a One-Pass-Signature packet, then the Literal Data packet, then a Signature packet
// (in that order) -- the signature ends up INSIDE the same compressed+encrypted container as the
// data, exactly matching a real `gpg --list-packets` capture of a real gpg sign+encrypt message
// (PKESK -> [SEIP] -> Compressed -> One-Pass-Sig -> Literal Data -> Signature). Does NOT replace
// buildEncryptedMessageMultiRecipient -- that function and everything built on it (EncryptBuffer/
// EncryptStringArmored) is unchanged; this is purely an additional code path.
//
// signingKeyAlgorithm selects which of rsaSigningKey/ed25519SigningKey is actually used (the other
// is ignored) -- same dual-parameter convention buildSignaturePacket/buildEd25519SignaturePacket's
// callers already use elsewhere in this file (e.g. GenerateKeyPair's own RSA-vs-EdDSA branch).
// cipherAlgorithmOctet -- see buildEncryptedMessageMultiRecipient's own comment above.
const PgpOwnPrimeKey* selectPrimeSigningKey(const std::vector<PgpOwnSubkey>& subkeys, const PgpOwnPrimeKey* master, unsigned char keyId[8])
{
    if (!master)
    {
        return nullptr;
    }
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    for (auto it = subkeys.rbegin(); it != subkeys.rend(); ++it)
    {
        if (it->primeKey && !it->primeKey->ecdh && !it->isRevoked && (it->keyFlags & 0x02) != 0 &&
            (it->expirationSeconds == 0 || static_cast<std::uint64_t>(it->creationTime) + it->expirationSeconds > now))
        {
            std::memcpy(keyId, it->keyId, 8);
            return it->primeKey.get();
        }
    }
    return master;
}
// -----------------------------------------------------------------------------

bool appendPrimeCrossCertification(const PgpOwnSubkey& subkey, const std::vector<unsigned char>& document, std::vector<unsigned char>& hashed)
{
    if (!subkey.primeKey || subkey.primeKey->ecdh || (subkey.keyFlags & 0x02) == 0)
    {
        return true;
    }
    const auto signature = buildPrimeSignature(*subkey.primeKey, 0x19, document, {}, subkey.keyId);
    std::size_t pos = 0;
    std::size_t length = 0;
    unsigned char tag = 0;
    if (!readPacketHeader(signature, pos, tag, length) || tag != PGP_TAG_SIGNATURE || length != signature.size() - pos)
    {
        return false;
    }
    appendSubpacket(hashed, 32, {signature.begin() + pos, signature.end()});
    return true;
}
// -----------------------------------------------------------------------------

bool buildEncryptedSignedMessageMultiRecipient( const std::vector<PgpEncryptionRecipient>& recipients,
                                                const PgpKeyAlgorithm signingKeyAlgorithm,
                                                const CryptoPP::RSA::PrivateKey& rsaSigningKey,
                                                const unsigned char ed25519SigningKey[32],
                                                const unsigned char signingKeyId[8],
                                                const unsigned char cipherAlgorithmOctet,
                                                const unsigned char* plaintext, const std::size_t plaintextSize,
                                                std::vector<unsigned char>& out, const PgpOwnPrimeKey* primeSigner, PgpDataFormat format)
{
    try
    {
        if (recipients.empty())
        {
            return false;
        }
        CryptoPP::AutoSeededRandomPool rng;
        const std::size_t sessionKeyLength = pgpSymmetricSessionKeyLength(cipherAlgorithmOctet);

        const std::vector<unsigned char> documentData(plaintext, plaintext + plaintextSize);

        const unsigned char sigHashAlgorithm = primeSigner ? primeSigner->hash : (signingKeyAlgorithm == PGP_KEY_ALGORITHM_RSA) ? 8 : 10;
        const unsigned char sigPubkeyAlgorithm = primeSigner ? PGP_ALGO_ECDSA : (signingKeyAlgorithm == PGP_KEY_ALGORITHM_RSA) ? 1 : PGP_ALGO_EDDSA;
        const std::vector<unsigned char> onePassSigPacket =
            buildOnePassSignaturePacket(0x00, sigHashAlgorithm, sigPubkeyAlgorithm, signingKeyId, true);
        if (onePassSigPacket.empty())
        {
            return false;
        }

        std::vector<unsigned char> literalBody;
        literalBody.push_back('b');
        literalBody.push_back(0);
        appendBigEndian32(literalBody, 0);
        if (plaintextSize > 0)
        {
            literalBody.insert(literalBody.end(), plaintext, plaintext + plaintextSize);
        }
        const std::vector<unsigned char> literalPacket = writePacket(PGP_TAG_LITERAL_DATA, literalBody);

        const std::vector<unsigned char> sigPacket = primeSigner ? buildPrimeSignature(*primeSigner, 0x00, documentData, {}, signingKeyId) : (signingKeyAlgorithm == PGP_KEY_ALGORITHM_RSA) ?
            buildSignaturePacket(rsaSigningKey, 0x00, documentData, std::vector<unsigned char>(), signingKeyId) :
            buildEd25519SignaturePacket(ed25519SigningKey, 0x00, documentData, std::vector<unsigned char>(), signingKeyId);
        if (sigPacket.empty())
        {
            return false;
        }

        std::vector<unsigned char> innerContent;
        appendAll(innerContent, onePassSigPacket);
        appendAll(innerContent, literalPacket);
        appendAll(innerContent, sigPacket);

        std::string deflated;
        {
            CryptoPP::Deflator deflator(new CryptoPP::StringSink(deflated));
            deflator.Put(innerContent.data(), innerContent.size());
            deflator.MessageEnd();
        }
        std::vector<unsigned char> compressedBody;
        compressedBody.push_back(1);
        compressedBody.insert(compressedBody.end(), deflated.begin(), deflated.end());
        const std::vector<unsigned char> compressedPacket = writePacket(PGP_TAG_COMPRESSED_DATA, compressedBody);

        unsigned char sessionKey[32];
        rng.GenerateBlock(sessionKey, sessionKeyLength);

        const auto seipPacket = buildEncryptedDataPacket(compressedPacket, cipherAlgorithmOctet,
                                                        sessionKey, sessionKeyLength, rng, format);
        if (seipPacket.empty())
        {
            return false;
        }

        out.clear();
        for (std::size_t i = 0; i < recipients.size(); ++i)
        {
            const std::vector<unsigned char> pkeskPacket = buildPkeskPacketForRecipient(recipients[i], sessionKey, sessionKeyLength, cipherAlgorithmOctet, format);
            if (pkeskPacket.empty())
            {
                return false;
            }
            appendAll(out, pkeskPacket);
        }
        appendAll(out, seipPacket);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Forward declaration -- defined much further below (alongside the rest of the hand-written BZip2
// decoder); parseAndDecryptMessage's buffer-path Compressed Data dispatch needs it here.
bool bzip2DecompressBuffer(const std::vector<unsigned char>& input, std::vector<unsigned char>& output);

// Scans one or more leading PKESK (tag 1) packets in `message`, looking for the one addressed to
// THIS recipient's own Key ID (ownAlgorithm/ownRsaSubkey/ownX25519PrivateKey/ownSubkeyKeyId --
// only the fields matching ownAlgorithm are used), decrypts that one PKESK's session key, and
// keeps scanning to the start of the following SEIP packet regardless of which one matched -- a
// real multi-recipient message may carry PKESKs for OTHER recipients before or after ours, all of
// which must be skipped, not just the first.
// outSignaturePacket == nullptr (every pre-existing caller): a leading One-Pass-Signature packet
// (real gpg's own default combined "--sign --encrypt" shape, or our own
// buildEncryptedSignedMessageMultiRecipient output) is silently skipped, and any Signature packet
// after the Literal Data is simply ignored -- DecryptBuffer/DecryptStringArmored keep working on
// combined messages exactly as they always did on plain ones, purely additive compatibility.
// outSignaturePacket != nullptr (DecryptAndVerifyBuffer/DecryptAndVerifyStringArmored only):
// additionally REQUIRES a Signature packet to immediately follow the Literal Data and captures its
// full bytes (header+body, ready for verifySignaturePacket/verifyEd25519SignaturePacket) -- returns
// false if none is present, since a plain encrypted-only message is a structural mismatch for
// those two methods.
bool unwrapPrimeEcdhSession(const PgpOwnPrimeKey& key, const unsigned char fingerprint[20], const std::vector<unsigned char>& message,
                            std::size_t pos, std::size_t end, std::vector<unsigned char>& session)
{
    if (!key.ecdh || end - pos < 3)
    {
        return false;
    }
    const auto& parameters = key.secret.GetGroupParameters();
    CryptoPP::ECDH<CryptoPP::ECP>::Domain dh(parameters);
    const auto bits = readBigEndian16(message, pos);
    pos += 2;
    const std::size_t pointSize = (bits + 7) / 8;
    if (pointSize != dh.PublicKeyLength() || pointSize >= end - pos || message[pos] != 4 ||
        bits != (pointSize - 1) * 8 + 3)
    {
        return false;
    }
    const auto* point = message.data() + pos;
    pos += pointSize;
    const auto wrappedSize = message[pos++];
    if (wrappedSize != end - pos)
    {
        return false;
    }

    CryptoPP::SecByteBlock scalar(dh.PrivateKeyLength());
    key.secret.GetPrivateExponent().Encode(scalar.data(), scalar.size());
    CryptoPP::SecByteBlock shared(dh.AgreedValueLength());
    if (!dh.Agree(shared.data(), scalar.data(), point))
    {
        return false;
    }
    const auto kek = derivePrimeEcdhKek(*key.ecdh, shared, fingerprint);
    const std::vector<unsigned char> wrapped(message.begin() + pos, message.begin() + end);
    std::vector<unsigned char> plain;
    if (kek.empty() || !aesKeyUnwrap(kek.data(), kek.size(), wrapped, plain) || plain.empty())
    {
        return false;
    }
    const auto padding = plain.back();
    if (padding == 0 || padding > plain.size() ||
        !std::all_of(plain.end() - padding, plain.end(), [&](unsigned char byte) { return byte == padding; }))
    {
        return false;
    }
    plain.resize(plain.size() - padding);
    session = std::move(plain);
    return true;
}
// -----------------------------------------------------------------------------

bool parsePkeskRecipient(const std::vector<unsigned char>& message, std::size_t& pos, std::size_t end,
                         const unsigned char fingerprint[20], const unsigned char keyId[8],
                         unsigned char& version, bool& matches, unsigned char& algorithm)
{
    if (pos >= end)
    {
        return false;
    }
    version = message[pos++];
    if (version == 3 && end - pos >= 9)
    {
        matches = std::memcmp(message.data() + pos, keyId, 8) == 0;
        pos += 8;
    }
    else if (version == 6 && end - pos >= 2)
    {
        const auto length = message[pos++];
        if (length >= end - pos || (length != 0 &&
            !((length == 21 && message[pos] == 4) || (length == 33 && message[pos] == 6))))
        {
            return false;
        }
        matches = length == 0 || (length == 21 && std::memcmp(message.data() + pos + 1, fingerprint, 20) == 0);
        pos += length;
    }
    else
    {
        return false;
    }
    algorithm = message[pos++];
    return true;
}
// -----------------------------------------------------------------------------

bool parseAndDecryptMessage(const PgpKeyAlgorithm ownAlgorithm, const CryptoPP::RSA::PrivateKey& ownRsaSubkey, const unsigned char ownX25519PrivateKey[32], const unsigned char ownSubkeyFingerprint[20], const unsigned char ownSubkeyKeyId[8], const std::vector<unsigned char>& inputMessage, std::vector<unsigned char>& outPlaintext, std::vector<unsigned char>* outSignaturePacket = nullptr, const PgpOwnPrimeKey* primeKey = nullptr)
{
    try
    {
        // Real GnuPG wraps the SEIP packet in new-format partial-body-length framing (RFC 4880
        // section 4.2.2.4) as soon as the message is larger than its own output buffer -- verified
        // against GnuPG 2.5.21, which does it both for piped input and for an ordinary input file
        // of a few hundred KB. Splice any such packet back into one contiguous body up front so
        // every step below still sees the single-definite-length packet layout it was written for;
        // when there is nothing to splice (every message this engine itself produces, and every
        // small GnuPG message) this is a no-op and the original buffer is used unchanged.
        std::vector<unsigned char> reassembledMessage;
        const bool messageReassembled = reassemblePartialBodyLengths(inputMessage, reassembledMessage);
        const std::vector<unsigned char>& message = messageReassembled ? reassembledMessage : inputMessage;

        std::size_t pos = 0;
        std::vector<unsigned char> sessionPlain;
        bool found = false;
        unsigned char pkeskVersion = 0;

        while (true)
        {
            std::size_t peekPos = pos;
            unsigned char tag = 0;
            std::size_t bodyLength = 0;
            if (!readPacketHeader(message, peekPos, tag, bodyLength) || tag != PGP_TAG_PKESK)
            {
                break;
            }
            const std::size_t pkeskEnd = peekPos + bodyLength;
            if (pkeskEnd > message.size())
            {
                return false;
            }

            std::size_t p = peekPos;
            unsigned char version = 0;
            unsigned char pkAlgo = 0;
            bool keyIdMatches = false;
            if (!parsePkeskRecipient(message, p, pkeskEnd, ownSubkeyFingerprint, ownSubkeyKeyId,
                                     version, keyIdMatches, pkAlgo) ||
                (pkeskVersion != 0 && pkeskVersion != version))
            {
                return false;
            }
            pkeskVersion = version;
            const bool algoMatches = (ownAlgorithm == PGP_KEY_ALGORITHM_RSA) ? (pkAlgo == PGP_ALGO_RSA) : (pkAlgo == PGP_ALGO_ECDH);

            if (!found && keyIdMatches && algoMatches)
            {
                if (pkAlgo == PGP_ALGO_RSA)
                {
                    if (p + 2 > pkeskEnd)
                    {
                        return false;
                    }
                    const std::size_t bitLength = readBigEndian16(message, p);
                    p += 2;
                    const std::size_t byteLength = (bitLength + 7) / 8;
                    if (p + byteLength > pkeskEnd)
                    {
                        return false;
                    }
                    const CryptoPP::Integer cipherInt(&message[p], byteLength);

                    const std::size_t modulusLength = rsaModulusByteLength(ownRsaSubkey.GetModulus());
                    std::vector<unsigned char> fixedCipher(modulusLength, 0);
                    cipherInt.Encode(fixedCipher.data(), modulusLength);

                    CryptoPP::RSAES<CryptoPP::PKCS1v15>::Decryptor decryptor(ownRsaSubkey);
                    std::vector<unsigned char> plain(decryptor.FixedMaxPlaintextLength());
                    CryptoPP::AutoSeededRandomPool rng;
                    const CryptoPP::DecodingResult result = decryptor.Decrypt(rng, fixedCipher.data(), fixedCipher.size(), plain.data());
                    if (result.isValidCoding)
                    {
                        plain.resize(result.messageLength);
                        sessionPlain = plain;
                        found = true;
                    }
                }
                else if (primeKey)
                {
                    found = unwrapPrimeEcdhSession(*primeKey, ownSubkeyFingerprint, message, p, pkeskEnd, sessionPlain);
                }
                else
                {
                    unsigned char ephemeralPublicKey[32];
                    std::size_t mpiPos = p;
                    if (readNativePointMpi(message, mpiPos, ephemeralPublicKey) && mpiPos < pkeskEnd)
                    {
                        const unsigned char wrappedLength = message[mpiPos];
                        mpiPos += 1;
                        if (mpiPos + wrappedLength <= pkeskEnd)
                        {
                            const std::vector<unsigned char> wrapped(message.begin() + mpiPos, message.begin() + mpiPos + wrappedLength);

                            CryptoPP::x25519 dh;
                            unsigned char sharedSecret[32];
                            if (dh.Agree(sharedSecret, ownX25519PrivateKey, ephemeralPublicKey))
                            {
                                const std::vector<unsigned char> param = buildEcdhKdfParam(ownSubkeyFingerprint);
                                const std::vector<unsigned char> kek = computeEcdhKek(sharedSecret, param, 16);
                                std::vector<unsigned char> unwrapped;
                                if (kek.size() == 16 && aesKeyUnwrap(kek.data(), kek.size(), wrapped, unwrapped) && !unwrapped.empty())
                                {
                                    const unsigned char padLength = unwrapped.back();
                                    if (padLength >= 1 && padLength <= 8 && static_cast<std::size_t>(padLength) <= unwrapped.size())
                                    {
                                        unwrapped.resize(unwrapped.size() - padLength);
                                        sessionPlain = unwrapped;
                                        found = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            pos = pkeskEnd;
        }

        if (!found || sessionPlain.empty())
        {
            return false;
        }
        unsigned char seipTag = 0;
        std::size_t seipBodyLength = 0;
        if (!readPacketHeader(message, pos, seipTag, seipBodyLength) || seipBodyLength > message.size() - pos)
        {
            return false;
        }

        const bool seipdV2 = seipTag == PGP_TAG_SEIP && pos < message.size() && message[pos] == 2;
        if (seipdV2 != (pkeskVersion == 6))
        {
            return false;
        }
        if (seipdV2)
        {
            if (message.size() - pos < PGP_SEIPD_V2_HEADER_SIZE || seipBodyLength < PGP_SEIPD_V2_HEADER_SIZE)
            {
                return false;
            }
            sessionPlain.insert(sessionPlain.begin(), message[pos + 1]);
        }

        const auto cipherAlgorithm = sessionPlain[0];
        const auto sessionKeyLength = pgpSymmetricSessionKeyLength(cipherAlgorithm);
        if (sessionKeyLength == 0 || sessionPlain.size() != 1 + sessionKeyLength + 2)
        {
            return false;
        }
        const auto prefixSize = pgpMessageBlockSize(cipherAlgorithm) + 2;
        std::vector<unsigned char> sessionKey(sessionKeyLength);
        std::memcpy(sessionKey.data(), &sessionPlain[1], sessionKeyLength);
        unsigned int checksum = 0;
        for (std::size_t i = 0; i < sessionKeyLength; ++i)
        {
            checksum += sessionKey[i];
        }
        const unsigned int storedChecksum = (static_cast<unsigned int>(sessionPlain[1 + sessionKeyLength]) << 8) | sessionPlain[1 + sessionKeyLength + 1];
        if ((checksum & 0xFFFF) != storedChecksum)
        {
            return false;
        }

        std::vector<unsigned char> plainForCfb;
        std::size_t mdcTagOffset = 0;
        std::size_t innerStart = 0;
        if (seipdV2 || seipTag == PGP_TAG_AEAD)
        {
            if ((!seipdV2 && (seipBodyLength == 0 || message[pos] != 1)) ||
                !decryptOcbPacket(message.data() + pos, seipBodyLength, cipherAlgorithm, sessionKey, plainForCfb))
            {
                return false;
            }
            mdcTagOffset = plainForCfb.size();
        }
        else if (seipTag == PGP_TAG_SEIP)
        {
            innerStart = prefixSize;
            if (seipBodyLength < 1 || message[pos] != 1)
            {
                return false;
            }
            const unsigned char* encStart = &message[pos + 1];
            const std::size_t encLength = seipBodyLength - 1;

            plainForCfb.resize(encLength);
            {
                const auto dec = makePgpMessageCfb<false>(cipherAlgorithm, sessionKey.data(), sessionKey.size());
                dec->ProcessData(plainForCfb.data(), encStart, encLength);
            }

            if (plainForCfb.size() < prefixSize + 2 + 20)
            {
                return false;
            }
            const std::size_t mdcHashOffset = plainForCfb.size() - 20;
            mdcTagOffset = mdcHashOffset - 2;
            if (plainForCfb[mdcTagOffset] != 0xD3 || plainForCfb[mdcTagOffset + 1] != 0x14)
            {
                return false;
            }
            unsigned char computedMdc[20];
            CryptoPP::SHA1().CalculateDigest(computedMdc, plainForCfb.data(), mdcHashOffset);
            if (std::memcmp(computedMdc, &plainForCfb[mdcHashOffset], 20) != 0)
            {
                return false;
            }
        }
        else
        {
            return false;
        }

        // The packet nested inside the SEIP body (a Compressed Data or Literal Data packet) may use
        // partial-body-length framing of its own, independently of the SEIP's -- GnuPG does exactly
        // that for the Literal Data packet when its own input size is unknown (piped stdin). Splice
        // that one back together too, over the body region only (CFB prefix skipped, MDC
        // trailer excluded); when nothing needs splicing the decrypted buffer is parsed in place as
        // before.
        std::vector<unsigned char> reassembledInner;
        const bool innerReassembled = reassemblePartialBodyLengthRange(plainForCfb, innerStart, mdcTagOffset, reassembledInner);
        const std::vector<unsigned char>& innerData = innerReassembled ? reassembledInner : plainForCfb;

        std::size_t innerPos = innerReassembled ? 0 : innerStart;
        const std::size_t innerEnd = innerReassembled ? reassembledInner.size() : mdcTagOffset;
        unsigned char innerTag = 0;
        std::size_t innerLength = 0;
        if (!readPacketHeader(innerData, innerPos, innerTag, innerLength, innerEnd) || innerPos + innerLength > innerEnd)
        {
            return false;
        }

        const unsigned char* literalBody = nullptr;
        std::size_t literalBodyLength = 0;
        std::vector<unsigned char> decompressedPacket;

        if (innerTag == PGP_TAG_COMPRESSED_DATA)
        {
            if (innerLength < 1)
            {
                return false;
            }
            const unsigned char compAlgo = innerData[innerPos];
            const unsigned char* compData = &innerData[innerPos + 1];
            const std::size_t compDataLength = innerLength - 1;

            std::string decompressed;
            if (compAlgo == 0)
            {
                decompressed.assign(reinterpret_cast<const char*>(compData), compDataLength);
            }
            else if (compAlgo == 1)
            {
                CryptoPP::Inflator inflator(new CryptoPP::StringSink(decompressed));
                inflator.Put(compData, compDataLength);
                inflator.MessageEnd();
            }
            else if (compAlgo == 2)
            {
                CryptoPP::ZlibDecompressor inflator(new CryptoPP::StringSink(decompressed));
                inflator.Put(compData, compDataLength);
                inflator.MessageEnd();
            }
            else if (compAlgo == 3)
            {
                // Same hand-written decode-only BZip2 decoder the streaming DecryptFile path uses
                // (bzip2DecompressBuffer, defined further below) -- CryptoPP has no BZip2 support at
                // all, this is the only decoder in the codebase. Unlike the streaming path, the
                // whole compressed body is already in memory here, so no accumulator is needed.
                const std::vector<unsigned char> bzip2Input(compData, compData + compDataLength);
                std::vector<unsigned char> bzip2Output;
                if (!bzip2DecompressBuffer(bzip2Input, bzip2Output))
                {
                    return false;
                }
                decompressed.assign(reinterpret_cast<const char*>(bzip2Output.data()), bzip2Output.size());
            }
            else
            {
                return false;
            }
            decompressedPacket.assign(decompressed.begin(), decompressed.end());

            // The Literal Data packet that comes back out of the decompressor carries its own
            // framing, which GnuPG also splits into partial-body-length chunks when it streamed the
            // plaintext in from a source of unknown size -- splice it back together the same way.
            std::vector<unsigned char> reassembledLiteralPacket;
            if (reassemblePartialBodyLengths(decompressedPacket, reassembledLiteralPacket))
            {
                decompressedPacket.swap(reassembledLiteralPacket);
            }

            std::size_t lp = 0;
            unsigned char lt = 0;
            std::size_t ll = 0;
            if (!readPacketHeader(decompressedPacket, lp, lt, ll))
            {
                return false;
            }
            if (lt == PGP_TAG_ONE_PASS_SIG)
            {
                lp = lp + ll;
                if (!readPacketHeader(decompressedPacket, lp, lt, ll))
                {
                    return false;
                }
            }
            if (lt != PGP_TAG_LITERAL_DATA || lp + ll > decompressedPacket.size())
            {
                return false;
            }
            literalBody = &decompressedPacket[lp];
            literalBodyLength = ll;

            if (outSignaturePacket != nullptr)
            {
                const std::size_t sigPacketStart = lp + ll;
                std::size_t sigPos = sigPacketStart;
                unsigned char sigTag = 0;
                std::size_t sigLen = 0;
                if (!readPacketHeader(decompressedPacket, sigPos, sigTag, sigLen) || sigTag != PGP_TAG_SIGNATURE || sigPos + sigLen > decompressedPacket.size())
                {
                    return false;
                }
                outSignaturePacket->assign(decompressedPacket.begin() + sigPacketStart, decompressedPacket.begin() + sigPos + sigLen);
            }
        }
        else if (innerTag == PGP_TAG_LITERAL_DATA)
        {
            literalBody = &innerData[innerPos];
            literalBodyLength = innerLength;
        }
        else
        {
            return false;
        }

        if (literalBodyLength < 6)
        {
            return false;
        }
        const unsigned char filenameLength = literalBody[1];
        const std::size_t contentOffset = 1 + 1 + filenameLength + 4;
        if (contentOffset > literalBodyLength)
        {
            return false;
        }
        outPlaintext.assign(literalBody + contentOffset, literalBody + literalBodyLength);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// parseAndDecryptMessageWithAnyOwnSubkey (needs access to this instance's private Impl) is declared
// as a CPgpEngine PRIVATE MEMBER function instead of a free function here -- see its definition
// further down this file, alongside the other CPgpEngine:: method bodies.

// ================================================================================================
// Streaming (chunked, O(chunk size) memory) file-based variants of the buffer-based helpers
// above -- see PgpEngine.h's own comment on EncryptFile/DecryptFile/SignFile/VerifyFile for the
// design tradeoffs (no compression on the encrypt side so every packet length is exactly known
// upfront; DecryptFile writes to a temp file and only keeps it if the trailing MDC check passes).
// ================================================================================================

int encryptOcbFileBody(HANDLE input, unsigned long long inputSize, HANDLE output,
                       const std::vector<unsigned char>& prefix, unsigned char cipherId,
                       const unsigned char* key, CryptoPP::AutoSeededRandomPool& rng,
                       ProgressCallback onProgress, void* userData, PgpDataFormat format)
{
    constexpr unsigned char chunkExponent = 10;
    constexpr std::size_t chunkSize = std::size_t{1} << (chunkExponent + 6);
    const auto* cipher = ocbCipher(cipherId);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!cipher || !context)
    {
        return UNEXPECTED_ERROR;
    }
    if (inputSize > UINT32_MAX)
    {
        return INVALID_ARGUMENT;
    }
    const auto total = inputSize + prefix.size();
    const auto chunks = (total + chunkSize - 1) / chunkSize;
    const bool seipdV2 = format == PgpDataFormat::SeipdV2;
    const auto version = static_cast<unsigned char>(seipdV2 ? 2 : 1);
    const auto headerSize = ocbHeaderSize(version);
    const auto packetSize = headerSize + total + (chunks + 1) * PGP_OCB_TAG_SIZE;
    if (packetSize > UINT32_MAX)
    {
        return INVALID_ARGUMENT;
    }
    std::vector<unsigned char> packetHeader{static_cast<unsigned char>(seipdV2 ? 0xD2 : 0xD4)};
    appendNewFormatLength(packetHeader, static_cast<std::size_t>(packetSize));
    std::array<unsigned char, PGP_SEIPD_V2_HEADER_SIZE> header{version, cipherId, 2, chunkExponent};
    rng.GenerateBlock(header.data() + 4, headerSize - 4);
    const OcbPacketKey packetKey(header.data(), key);
    if (!writeFileExact(output, packetHeader.data(), static_cast<DWORD>(packetHeader.size())) ||
        !writeFileExact(output, header.data(), static_cast<DWORD>(headerSize)))
    {
        return FILE_IO_ERROR;
    }

    std::vector<unsigned char> plain(chunkSize);
    std::vector<unsigned char> encrypted(chunkSize + PGP_OCB_TAG_SIZE);
    std::copy(prefix.begin(), prefix.end(), plain.begin());
    std::size_t prefixRemaining = prefix.size();
    unsigned long long processed = 0;
    for (std::uint64_t index = 0; index < chunks; ++index)
    {
        const auto count = static_cast<DWORD>(std::min<unsigned long long>(inputSize - processed, chunkSize - prefixRemaining));
        if (count != 0 && !readFileExact(input, plain.data() + prefixRemaining, count))
        {
            return FILE_IO_ERROR;
        }
        const auto length = prefixRemaining + count;
        if (!processOcbChunk(context.get(), cipher, true, header.data(), packetKey, index, 0,
                             false, plain.data(), length, encrypted.data()))
        {
            return UNEXPECTED_ERROR;
        }
        if (!writeFileExact(output, encrypted.data(), static_cast<DWORD>(length + PGP_OCB_TAG_SIZE)))
        {
            return FILE_IO_ERROR;
        }
        prefixRemaining = 0;
        processed += count;
        if (onProgress && inputSize != 0 &&
            !onProgress(processed, inputSize, static_cast<double>(processed) * 100.0 / inputSize, userData))
        {
            return OPERATION_CANCELLED;
        }
    }
    if (!processOcbChunk(context.get(), cipher, true, header.data(), packetKey, chunks, total,
                         true, nullptr, 0, encrypted.data()))
    {
        return UNEXPECTED_ERROR;
    }
    return writeFileExact(output, encrypted.data(), PGP_OCB_TAG_SIZE) ? NO_ERROR : FILE_IO_ERROR;
}
// -----------------------------------------------------------------------------

int encryptFileStreaming(const std::vector<PgpEncryptionRecipient>& recipients, const unsigned char cipherAlgorithmOctet, HANDLE inputFileHandle, const unsigned long long fileSize, HANDLE outputFileHandle, ProgressCallback onProgress, void* progressUserData, PgpDataFormat format)
{
    try
    {
        if (recipients.empty())
        {
            return INVALID_ARGUMENT;
        }
        CryptoPP::AutoSeededRandomPool rng;
        const std::size_t sessionKeyLength = pgpSymmetricSessionKeyLength(cipherAlgorithmOctet);
        const auto blockSize = pgpMessageBlockSize(cipherAlgorithmOctet);
        const auto prefixSize = blockSize + 2;

        unsigned char sessionKey[32];
        rng.GenerateBlock(sessionKey, sessionKeyLength);
        for (std::size_t r = 0; r < recipients.size(); ++r)
        {
            const std::vector<unsigned char> pkeskPacket = buildPkeskPacketForRecipient(recipients[r], sessionKey, sessionKeyLength, cipherAlgorithmOctet, format);
            if (pkeskPacket.empty())
            {
                return UNEXPECTED_ERROR;
            }
            if (!writeFileExact(outputFileHandle, pkeskPacket.data(), static_cast<DWORD>(pkeskPacket.size())))
            {
                return FILE_IO_ERROR;
            }
        }

        // Literal Data (tag 11) header: no compression on this path, so this length is exactly
        // computable from fileSize before any content byte is written or read.
        const std::size_t literalBodyLength = 6 + static_cast<std::size_t>(fileSize);
        std::vector<unsigned char> literalHeader;
        literalHeader.push_back(static_cast<unsigned char>(0xC0 | PGP_TAG_LITERAL_DATA));
        appendNewFormatLength(literalHeader, literalBodyLength);

        std::vector<unsigned char> literalPrefix;
        literalPrefix.push_back('b');
        literalPrefix.push_back(0);
        appendBigEndian32(literalPrefix, 0);

        if (format != PgpDataFormat::SeipdV1)
        {
            appendAll(literalHeader, literalPrefix);
            return encryptOcbFileBody(inputFileHandle, fileSize, outputFileHandle, literalHeader,
                                      cipherAlgorithmOctet, sessionKey, rng, onProgress, progressUserData, format);
        }

        const std::size_t innerContentLength = literalHeader.size() + literalBodyLength;
        const std::size_t plainForCfbLength = prefixSize + innerContentLength + 2 + 20;
        const std::size_t seipBodyLength = 1 + plainForCfbLength;

        std::vector<unsigned char> seipHeader;
        seipHeader.push_back(static_cast<unsigned char>(0xC0 | PGP_TAG_SEIP));
        appendNewFormatLength(seipHeader, seipBodyLength);
        if (!writeFileExact(outputFileHandle, seipHeader.data(), static_cast<DWORD>(seipHeader.size())))
        {
            return FILE_IO_ERROR;
        }
        const unsigned char seipVersion = 1;
        if (!writeFileExact(outputFileHandle, &seipVersion, 1))
        {
            return FILE_IO_ERROR;
        }

        const auto cfb = makePgpMessageCfb<true>(cipherAlgorithmOctet, sessionKey, sessionKeyLength);
        CryptoPP::SHA1 mdc;

        unsigned char prefix[18];
        rng.GenerateBlock(prefix, blockSize);
        prefix[blockSize] = prefix[blockSize - 2];
        prefix[blockSize + 1] = prefix[blockSize - 1];

        unsigned char prefixCipher[18];
        mdc.Update(prefix, prefixSize);
        cfb->ProcessData(prefixCipher, prefix, prefixSize);
        if (!writeFileExact(outputFileHandle, prefixCipher, static_cast<DWORD>(prefixSize)))
        {
            return FILE_IO_ERROR;
        }

        std::vector<unsigned char> literalHeaderCipher(literalHeader.size());
        mdc.Update(literalHeader.data(), literalHeader.size());
        cfb->ProcessData(literalHeaderCipher.data(), literalHeader.data(), literalHeader.size());
        if (!writeFileExact(outputFileHandle, literalHeaderCipher.data(), static_cast<DWORD>(literalHeaderCipher.size())))
        {
            return FILE_IO_ERROR;
        }

        std::vector<unsigned char> literalPrefixCipher(literalPrefix.size());
        mdc.Update(literalPrefix.data(), literalPrefix.size());
        cfb->ProcessData(literalPrefixCipher.data(), literalPrefix.data(), literalPrefix.size());
        if (!writeFileExact(outputFileHandle, literalPrefixCipher.data(), static_cast<DWORD>(literalPrefixCipher.size())))
        {
            return FILE_IO_ERROR;
        }

        std::vector<unsigned char> plainChunk(PGP_FILE_CHUNK_SIZE);
        std::vector<unsigned char> cipherChunk(PGP_FILE_CHUNK_SIZE);
        unsigned long long processedBytes = 0;
        for (;;)
        {
            DWORD bytesRead = 0;
            if (!ReadFile(inputFileHandle, plainChunk.data(), static_cast<DWORD>(plainChunk.size()), &bytesRead, nullptr))
            {
                return FILE_IO_ERROR;
            }
            if (bytesRead == 0)
            {
                break;
            }

            mdc.Update(plainChunk.data(), bytesRead);
            cfb->ProcessData(cipherChunk.data(), plainChunk.data(), bytesRead);
            if (!writeFileExact(outputFileHandle, cipherChunk.data(), bytesRead))
            {
                return FILE_IO_ERROR;
            }

            processedBytes += bytesRead;
            if (onProgress)
            {
                const double percentage = fileSize > 0 ? (static_cast<double>(processedBytes) / static_cast<double>(fileSize)) * 100.0 : 0.0;
                if (!onProgress(processedBytes, fileSize, percentage, progressUserData))
                {
                    return OPERATION_CANCELLED;
                }
            }
        }

        unsigned char trailerPlain[22];
        trailerPlain[0] = 0xD3;
        trailerPlain[1] = 0x14;
        mdc.Update(trailerPlain, 2);
        unsigned char mdcDigest[20];
        mdc.Final(mdcDigest);
        std::memcpy(trailerPlain + 2, mdcDigest, 20);

        unsigned char trailerCipher[22];
        cfb->ProcessData(trailerCipher, trailerPlain, 22);
        if (!writeFileExact(outputFileHandle, trailerCipher, 22))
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

// Streams inputFileHandle's plaintext, wrapped as a Literal Data packet (tag 11, header+prefix
// built upfront exactly like encryptFileStreaming's own literalHeader/literalPrefix -- fileSize is
// known, so this part's length is still exactly known even though the compressed size that follows
// is not), into compressionAlgorithmOctet's Deflator (ZIP, octet 1) or ZlibCompressor (ZLIB, octet
// 2), draining compressed bytes out to tempFilePath as they are produced so peak memory never
// holds more than one chunk plus Crypto++'s own small internal deflate buffer. Once fully drained,
// reopens the temp file just to read back its exact size (outCompressedSize) -- the whole reason
// this two-pass split exists, see EncryptFileCompressed's own .h comment. Always creates
// tempFilePath (even on failure) so the caller can unconditionally attempt cleanup.
int compressLiteralToTempFile(HANDLE inputFileHandle, const unsigned long long fileSize, const unsigned char compressionAlgorithmOctet, const std::wstring& tempFilePath, ProgressCallback onProgress, void* progressUserData, unsigned long long& outCompressedSize)
{
    try
    {
        const HANDLE rawTempHandle = CreateFileW(tempFilePath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rawTempHandle == INVALID_HANDLE_VALUE)
        {
            return FILE_IO_ERROR;
        }
        std::unique_ptr<void, decltype(&CloseHandle)> tempHandle(rawTempHandle, &CloseHandle);

        std::vector<unsigned char> literalHeader;
        literalHeader.push_back(static_cast<unsigned char>(0xC0 | PGP_TAG_LITERAL_DATA));
        appendNewFormatLength(literalHeader, 6 + static_cast<std::size_t>(fileSize));

        std::vector<unsigned char> literalPrefix;
        literalPrefix.push_back('b');
        literalPrefix.push_back(0);
        appendBigEndian32(literalPrefix, 0);

        CryptoPP::ByteQueue* compressedQueue = new CryptoPP::ByteQueue();
        std::unique_ptr<CryptoPP::BufferedTransformation> compressor;
        if (compressionAlgorithmOctet == 2)
        {
            compressor.reset(new CryptoPP::ZlibCompressor(compressedQueue));
        }
        else
        {
            compressor.reset(new CryptoPP::Deflator(compressedQueue));
        }

        auto drainToTemp = [&]() -> bool
        {
            const std::size_t available = static_cast<std::size_t>(compressedQueue->MaxRetrievable());
            if (available == 0)
            {
                return true;
            }
            std::vector<unsigned char> drainBuf(available);
            compressedQueue->Get(drainBuf.data(), available);
            return writeFileExact(rawTempHandle, drainBuf.data(), static_cast<DWORD>(drainBuf.size()));
        };

        try
        {
            compressor->Put(literalHeader.data(), literalHeader.size());
            compressor->Put(literalPrefix.data(), literalPrefix.size());
        }
        catch (const CryptoPP::Exception&)
        {
            return UNEXPECTED_ERROR;
        }
        if (!drainToTemp())
        {
            return FILE_IO_ERROR;
        }

        std::vector<unsigned char> chunk(PGP_FILE_CHUNK_SIZE);
        unsigned long long processedBytes = 0;
        for (;;)
        {
            DWORD bytesRead = 0;
            if (!ReadFile(inputFileHandle, chunk.data(), static_cast<DWORD>(chunk.size()), &bytesRead, nullptr))
            {
                return FILE_IO_ERROR;
            }
            if (bytesRead == 0)
            {
                break;
            }
            try
            {
                compressor->Put(chunk.data(), bytesRead);
            }
            catch (const CryptoPP::Exception&)
            {
                return UNEXPECTED_ERROR;
            }
            if (!drainToTemp())
            {
                return FILE_IO_ERROR;
            }

            processedBytes += bytesRead;
            if (onProgress)
            {
                const double percentage = fileSize > 0 ? (static_cast<double>(processedBytes) / static_cast<double>(fileSize)) * 100.0 : 0.0;
                if (!onProgress(processedBytes, fileSize, percentage, progressUserData))
                {
                    return OPERATION_CANCELLED;
                }
            }
        }

        try
        {
            compressor->MessageEnd();
        }
        catch (const CryptoPP::Exception&)
        {
            return UNEXPECTED_ERROR;
        }
        if (!drainToTemp())
        {
            return FILE_IO_ERROR;
        }

        tempHandle.reset(); // close so every buffered byte is flushed before the size query below.

        const HANDLE rawSizeHandle = CreateFileW(tempFilePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rawSizeHandle == INVALID_HANDLE_VALUE)
        {
            return FILE_IO_ERROR;
        }
        LARGE_INTEGER tempSize;
        tempSize.QuadPart = 0;
        const bool sizeOk = GetFileSizeEx(rawSizeHandle, &tempSize) != 0 && tempSize.QuadPart >= 0;
        CloseHandle(rawSizeHandle);
        if (!sizeOk)
        {
            return FILE_IO_ERROR;
        }
        outCompressedSize = static_cast<unsigned long long>(tempSize.QuadPart);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

// The compressed counterpart of encryptFileStreaming above: identical PKESK-per-recipient and
// SEIP/MDC/CFB framing, except the SEIP body wraps a Compressed Data packet (tag 8, holding
// compressionAlgorithmOctet + the already-compressed bytes sitting in tempFilePath, compressedSize
// long -- produced by compressLiteralToTempFile above) instead of wrapping the Literal Data packet
// directly. compressedSize is exact by the time this runs, so -- exactly like encryptFileStreaming
// -- every packet length here is still fully known before a single output byte is written.
int encryptFileStreamingCompressed(const std::vector<PgpEncryptionRecipient>& recipients, const unsigned char cipherAlgorithmOctet, const std::wstring& tempFilePath, const unsigned long long compressedSize, const unsigned char compressionAlgorithmOctet, HANDLE outputFileHandle, ProgressCallback onProgress, void* progressUserData, PgpDataFormat format)
{
    try
    {
        if (recipients.empty())
        {
            return INVALID_ARGUMENT;
        }
        CryptoPP::AutoSeededRandomPool rng;
        const std::size_t sessionKeyLength = pgpSymmetricSessionKeyLength(cipherAlgorithmOctet);
        const auto blockSize = pgpMessageBlockSize(cipherAlgorithmOctet);
        const auto prefixSize = blockSize + 2;

        unsigned char sessionKey[32];
        rng.GenerateBlock(sessionKey, sessionKeyLength);
        for (std::size_t r = 0; r < recipients.size(); ++r)
        {
            const std::vector<unsigned char> pkeskPacket = buildPkeskPacketForRecipient(recipients[r], sessionKey, sessionKeyLength, cipherAlgorithmOctet, format);
            if (pkeskPacket.empty())
            {
                return UNEXPECTED_ERROR;
            }
            if (!writeFileExact(outputFileHandle, pkeskPacket.data(), static_cast<DWORD>(pkeskPacket.size())))
            {
                return FILE_IO_ERROR;
            }
        }

        const std::size_t compressedBodyLength = 1 + static_cast<std::size_t>(compressedSize);
        std::vector<unsigned char> compressedHeader;
        compressedHeader.push_back(static_cast<unsigned char>(0xC0 | PGP_TAG_COMPRESSED_DATA));
        appendNewFormatLength(compressedHeader, compressedBodyLength);

        if (format != PgpDataFormat::SeipdV1)
        {
            const HANDLE input = CreateFileW(tempFilePath.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                             nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (input == INVALID_HANDLE_VALUE)
            {
                return FILE_IO_ERROR;
            }
            std::unique_ptr<void, decltype(&CloseHandle)> inputHandle(input, &CloseHandle);
            compressedHeader.push_back(compressionAlgorithmOctet);
            return encryptOcbFileBody(input, compressedSize, outputFileHandle, compressedHeader,
                                      cipherAlgorithmOctet, sessionKey, rng, onProgress, progressUserData, format);
        }

        const std::size_t innerContentLength = compressedHeader.size() + compressedBodyLength;
        const std::size_t plainForCfbLength = prefixSize + innerContentLength + 2 + 20;
        const std::size_t seipBodyLength = 1 + plainForCfbLength;

        std::vector<unsigned char> seipHeader;
        seipHeader.push_back(static_cast<unsigned char>(0xC0 | PGP_TAG_SEIP));
        appendNewFormatLength(seipHeader, seipBodyLength);
        if (!writeFileExact(outputFileHandle, seipHeader.data(), static_cast<DWORD>(seipHeader.size())))
        {
            return FILE_IO_ERROR;
        }
        const unsigned char seipVersion = 1;
        if (!writeFileExact(outputFileHandle, &seipVersion, 1))
        {
            return FILE_IO_ERROR;
        }

        const auto cfb = makePgpMessageCfb<true>(cipherAlgorithmOctet, sessionKey, sessionKeyLength);
        CryptoPP::SHA1 mdc;

        unsigned char prefix[18];
        rng.GenerateBlock(prefix, blockSize);
        prefix[blockSize] = prefix[blockSize - 2];
        prefix[blockSize + 1] = prefix[blockSize - 1];

        unsigned char prefixCipher[18];
        mdc.Update(prefix, prefixSize);
        cfb->ProcessData(prefixCipher, prefix, prefixSize);
        if (!writeFileExact(outputFileHandle, prefixCipher, static_cast<DWORD>(prefixSize)))
        {
            return FILE_IO_ERROR;
        }

        std::vector<unsigned char> compressedHeaderCipher(compressedHeader.size());
        mdc.Update(compressedHeader.data(), compressedHeader.size());
        cfb->ProcessData(compressedHeaderCipher.data(), compressedHeader.data(), compressedHeader.size());
        if (!writeFileExact(outputFileHandle, compressedHeaderCipher.data(), static_cast<DWORD>(compressedHeaderCipher.size())))
        {
            return FILE_IO_ERROR;
        }

        unsigned char algorithmOctetCipher = 0;
        mdc.Update(&compressionAlgorithmOctet, 1);
        cfb->ProcessData(&algorithmOctetCipher, &compressionAlgorithmOctet, 1);
        if (!writeFileExact(outputFileHandle, &algorithmOctetCipher, 1))
        {
            return FILE_IO_ERROR;
        }

        const HANDLE rawTempReadHandle = CreateFileW(tempFilePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rawTempReadHandle == INVALID_HANDLE_VALUE)
        {
            return FILE_IO_ERROR;
        }
        std::unique_ptr<void, decltype(&CloseHandle)> tempReadHandle(rawTempReadHandle, &CloseHandle);

        std::vector<unsigned char> plainChunk(PGP_FILE_CHUNK_SIZE);
        std::vector<unsigned char> cipherChunk(PGP_FILE_CHUNK_SIZE);
        unsigned long long processedBytes = 0;
        for (;;)
        {
            DWORD bytesRead = 0;
            if (!ReadFile(rawTempReadHandle, plainChunk.data(), static_cast<DWORD>(plainChunk.size()), &bytesRead, nullptr))
            {
                return FILE_IO_ERROR;
            }
            if (bytesRead == 0)
            {
                break;
            }

            mdc.Update(plainChunk.data(), bytesRead);
            cfb->ProcessData(cipherChunk.data(), plainChunk.data(), bytesRead);
            if (!writeFileExact(outputFileHandle, cipherChunk.data(), bytesRead))
            {
                return FILE_IO_ERROR;
            }

            processedBytes += bytesRead;
            if (onProgress)
            {
                const double percentage = compressedSize > 0 ? (static_cast<double>(processedBytes) / static_cast<double>(compressedSize)) * 100.0 : 0.0;
                if (!onProgress(processedBytes, compressedSize, percentage, progressUserData))
                {
                    return OPERATION_CANCELLED;
                }
            }
        }

        unsigned char trailerPlain[22];
        trailerPlain[0] = 0xD3;
        trailerPlain[1] = 0x14;
        mdc.Update(trailerPlain, 2);
        unsigned char mdcDigest[20];
        mdc.Final(mdcDigest);
        std::memcpy(trailerPlain + 2, mdcDigest, 20);

        unsigned char trailerCipher[22];
        cfb->ProcessData(trailerCipher, trailerPlain, 22);
        if (!writeFileExact(outputFileHandle, trailerCipher, 22))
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

int signFileStreaming(const CryptoPP::RSA::PrivateKey& signingKey, HANDLE inputFileHandle, const unsigned long long fileSize, const unsigned char issuerKeyId[8], ProgressCallback onProgress, void* progressUserData, std::vector<unsigned char>& outSignaturePacket)
{
    try
    {
        const std::uint32_t now = static_cast<std::uint32_t>(std::time(nullptr));
        const unsigned char signatureType = 0x00;

        std::vector<unsigned char> hashedSubpackets;
        {
            std::vector<unsigned char> timeBody;
            appendBigEndian32(timeBody, now);
            appendSubpacket(hashedSubpackets, 2, timeBody);
        }
        std::vector<unsigned char> unhashedSubpackets;
        {
            std::vector<unsigned char> issuerBody(issuerKeyId, issuerKeyId + 8);
            appendSubpacket(unhashedSubpackets, 16, issuerBody);
        }

        // version,sigType,pkAlgo,hashAlgo,hashedSubpacketsLen,hashedSubpackets,trailer(6) -- the
        // part of "toBeHashed" that comes AFTER the (streamed, never fully buffered) document
        // data; see buildSignaturePacket's own comment for the buffer-based equivalent.
        std::vector<unsigned char> trailerSuffix;
        trailerSuffix.push_back(4);
        trailerSuffix.push_back(signatureType);
        trailerSuffix.push_back(1);
        trailerSuffix.push_back(8);
        appendBigEndian16(trailerSuffix, static_cast<std::uint16_t>(hashedSubpackets.size()));
        appendAll(trailerSuffix, hashedSubpackets);
        const std::size_t hashedPortionLength = 6 + hashedSubpackets.size();
        trailerSuffix.push_back(4);
        trailerSuffix.push_back(0xFF);
        appendBigEndian32(trailerSuffix, static_cast<std::uint32_t>(hashedPortionLength));

        CryptoPP::AutoSeededRandomPool rng;
        CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA256>::Signer signer(signingKey);
        std::unique_ptr<CryptoPP::PK_MessageAccumulator> accumulator(signer.NewSignatureAccumulator(rng));
        // A second, independent SHA-256 run purely to recover the signature packet's own "left
        // 16 bits of hash" quick-check field -- the RSA signer's accumulator above does not
        // expose its internal digest, only the final signature, so this is computed in parallel
        // over the exact same streamed bytes rather than re-reading the file a second time.
        CryptoPP::SHA256 leftHashDigest;

        std::vector<unsigned char> chunk(PGP_FILE_CHUNK_SIZE);
        unsigned long long processedBytes = 0;
        for (;;)
        {
            DWORD bytesRead = 0;
            if (!ReadFile(inputFileHandle, chunk.data(), static_cast<DWORD>(chunk.size()), &bytesRead, nullptr))
            {
                return FILE_IO_ERROR;
            }
            if (bytesRead == 0)
            {
                break;
            }

            accumulator->Update(chunk.data(), bytesRead);
            leftHashDigest.Update(chunk.data(), bytesRead);

            processedBytes += bytesRead;
            if (onProgress)
            {
                const double percentage = fileSize > 0 ? (static_cast<double>(processedBytes) / static_cast<double>(fileSize)) * 100.0 : 0.0;
                if (!onProgress(processedBytes, fileSize, percentage, progressUserData))
                {
                    return OPERATION_CANCELLED;
                }
            }
        }
        accumulator->Update(trailerSuffix.data(), trailerSuffix.size());
        leftHashDigest.Update(trailerSuffix.data(), trailerSuffix.size());

        unsigned char leftHash[32];
        leftHashDigest.Final(leftHash);

        std::vector<unsigned char> rawSignature(signer.SignatureLength());
        signer.Sign(rng, accumulator.release(), rawSignature.data());
        const CryptoPP::Integer sigInt(rawSignature.data(), rawSignature.size());
        const std::vector<unsigned char> sigMpi = encodeMpi(sigInt);

        std::vector<unsigned char> body;
        body.push_back(4);
        body.push_back(signatureType);
        body.push_back(1);
        body.push_back(8);
        appendBigEndian16(body, static_cast<std::uint16_t>(hashedSubpackets.size()));
        appendAll(body, hashedSubpackets);
        appendBigEndian16(body, static_cast<std::uint16_t>(unhashedSubpackets.size()));
        appendAll(body, unhashedSubpackets);
        body.push_back(leftHash[0]);
        body.push_back(leftHash[1]);
        appendAll(body, sigMpi);

        outSignaturePacket = writePacket(PGP_TAG_SIGNATURE, body);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int signEd25519FileStreaming(const unsigned char privateKey[32], HANDLE inputFileHandle, const unsigned long long fileSize, const unsigned char issuerKeyId[8], ProgressCallback onProgress, void* progressUserData, std::vector<unsigned char>& outSignaturePacket)
{
    try
    {
        std::vector<unsigned char> hashedSubpackets;
        std::vector<unsigned char> timeBody;
        appendBigEndian32(timeBody, static_cast<std::uint32_t>(std::time(nullptr)));
        appendSubpacket(hashedSubpackets, 2, timeBody);
        std::vector<unsigned char> unhashedSubpackets;
        appendSubpacket(unhashedSubpackets, 16, std::vector<unsigned char>(issuerKeyId, issuerKeyId + 8));

        CryptoPP::SHA512 digest;
        std::vector<unsigned char> chunk(PGP_FILE_CHUNK_SIZE);
        unsigned long long processedBytes = 0;
        for (;;)
        {
            DWORD bytesRead = 0;
            if (!ReadFile(inputFileHandle, chunk.data(), static_cast<DWORD>(chunk.size()), &bytesRead, nullptr))
            {
                return FILE_IO_ERROR;
            }
            if (bytesRead == 0)
            {
                break;
            }
            digest.Update(chunk.data(), bytesRead);
            processedBytes += bytesRead;
            if (onProgress)
            {
                const double percentage = fileSize > 0 ? (static_cast<double>(processedBytes) / static_cast<double>(fileSize)) * 100.0 : 0.0;
                if (!onProgress(processedBytes, fileSize, percentage, progressUserData))
                {
                    return OPERATION_CANCELLED;
                }
            }
        }

        std::vector<unsigned char> suffix = { 4, 0, PGP_ALGO_EDDSA, 10 };
        appendBigEndian16(suffix, static_cast<std::uint16_t>(hashedSubpackets.size()));
        appendAll(suffix, hashedSubpackets);
        suffix.push_back(4);
        suffix.push_back(0xFF);
        appendBigEndian32(suffix, static_cast<std::uint32_t>(6 + hashedSubpackets.size()));
        digest.Update(suffix.data(), suffix.size());
        unsigned char hash[64];
        digest.Final(hash);

        CryptoPP::ed25519Signer signer(privateKey);
        unsigned char signature[64];
        signer.SignMessage(CryptoPP::NullRNG(), hash, 64, signature);
        std::vector<unsigned char> body = { 4, 0, PGP_ALGO_EDDSA, 10 };
        appendBigEndian16(body, static_cast<std::uint16_t>(hashedSubpackets.size()));
        appendAll(body, hashedSubpackets);
        appendBigEndian16(body, static_cast<std::uint16_t>(unhashedSubpackets.size()));
        appendAll(body, unhashedSubpackets);
        body.push_back(hash[0]);
        body.push_back(hash[1]);
        appendAll(body, encodeMpi(CryptoPP::Integer(signature, 32)));
        appendAll(body, encodeMpi(CryptoPP::Integer(signature + 32, 32)));
        outSignaturePacket = writePacket(PGP_TAG_SIGNATURE, body);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int verifyEd25519FileStreaming(const unsigned char publicKey[32], HANDLE inputFileHandle, const unsigned long long fileSize, const std::vector<unsigned char>& signaturePacketBytes, bool* isValid, ProgressCallback onProgress, void* progressUserData)
{
    try
    {
        std::size_t pos = 0;
        unsigned char tag = 0;
        std::size_t bodyLength = 0;
        if (!readPacketHeader(signaturePacketBytes, pos, tag, bodyLength) || tag != PGP_TAG_SIGNATURE || pos + bodyLength != signaturePacketBytes.size())
        {
            return INVALID_DATA;
        }
        const ParsedSignature parsed = parseSignaturePacketBody(std::vector<unsigned char>(signaturePacketBytes.begin() + pos, signaturePacketBytes.end()));
        if (!parsed.valid || parsed.pkAlgorithm != PGP_ALGO_EDDSA || parsed.hashAlgorithm != 10 || parsed.signatureType != 0)
        {
            return INVALID_DATA;
        }

        CryptoPP::SHA512 digest;
        std::vector<unsigned char> chunk(PGP_FILE_CHUNK_SIZE);
        unsigned long long processedBytes = 0;
        for (;;)
        {
            DWORD bytesRead = 0;
            if (!ReadFile(inputFileHandle, chunk.data(), static_cast<DWORD>(chunk.size()), &bytesRead, nullptr))
            {
                return FILE_IO_ERROR;
            }
            if (bytesRead == 0)
            {
                break;
            }
            digest.Update(chunk.data(), bytesRead);
            processedBytes += bytesRead;
            if (onProgress)
            {
                const double percentage = fileSize > 0 ? (static_cast<double>(processedBytes) / static_cast<double>(fileSize)) * 100.0 : 0.0;
                if (!onProgress(processedBytes, fileSize, percentage, progressUserData))
                {
                    return OPERATION_CANCELLED;
                }
            }
        }

        std::vector<unsigned char> suffix = { 4, parsed.signatureType, PGP_ALGO_EDDSA, 10 };
        appendBigEndian16(suffix, static_cast<std::uint16_t>(parsed.hashedSubpackets.size()));
        appendAll(suffix, parsed.hashedSubpackets);
        suffix.push_back(4);
        suffix.push_back(0xFF);
        appendBigEndian32(suffix, static_cast<std::uint32_t>(6 + parsed.hashedSubpackets.size()));
        digest.Update(suffix.data(), suffix.size());
        unsigned char hash[64];
        digest.Final(hash);
        unsigned char rawSignature[64];
        CryptoPP::Integer(parsed.signatureMpiValue.data(), parsed.signatureMpiValue.size()).Encode(rawSignature, 32);
        CryptoPP::Integer(parsed.signatureMpiValue2.data(), parsed.signatureMpiValue2.size()).Encode(rawSignature + 32, 32);
        CryptoPP::ed25519Verifier verifier(publicKey);
        *isValid = verifier.VerifyMessage(hash, 64, rawSignature, 64);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int verifyFileStreaming(const CryptoPP::RSA::PublicKey& verifyingKey, HANDLE inputFileHandle, const unsigned long long fileSize, const std::vector<unsigned char>& signaturePacketBytes, bool* isValid, ProgressCallback onProgress, void* progressUserData)
{
    try
    {
        std::size_t pos = 0;
        unsigned char tag = 0;
        std::size_t bodyLength = 0;
        if (!readPacketHeader(signaturePacketBytes, pos, tag, bodyLength) || tag != PGP_TAG_SIGNATURE || pos + bodyLength > signaturePacketBytes.size())
        {
            return INVALID_DATA;
        }
        const std::vector<unsigned char> body(signaturePacketBytes.begin() + pos, signaturePacketBytes.begin() + pos + bodyLength);
        const ParsedSignature parsed = parseSignaturePacketBody(body);
        if (!parsed.valid || parsed.pkAlgorithm != PGP_ALGO_RSA)
        {
            return INVALID_DATA;
        }

        std::vector<unsigned char> trailerSuffix;
        trailerSuffix.push_back(4);
        trailerSuffix.push_back(parsed.signatureType);
        trailerSuffix.push_back(1);
        trailerSuffix.push_back(parsed.hashAlgorithm);
        appendBigEndian16(trailerSuffix, static_cast<std::uint16_t>(parsed.hashedSubpackets.size()));
        appendAll(trailerSuffix, parsed.hashedSubpackets);
        const std::size_t hashedPortionLength = 6 + parsed.hashedSubpackets.size();
        trailerSuffix.push_back(4);
        trailerSuffix.push_back(0xFF);
        appendBigEndian32(trailerSuffix, static_cast<std::uint32_t>(hashedPortionLength));

        const std::size_t fixedLength = rsaModulusByteLength(verifyingKey.GetModulus());
        std::vector<unsigned char> fixedSignature(fixedLength, 0);
        const CryptoPP::Integer sigInt(parsed.signatureMpiValue.data(), parsed.signatureMpiValue.size());
        const auto verifier = makeRsaVerifier(verifyingKey, parsed.hashAlgorithm);
        if (!verifier || sigInt >= verifyingKey.GetModulus())
        {
            return INVALID_DATA;
        }
        sigInt.Encode(fixedSignature.data(), fixedLength);
        std::unique_ptr<CryptoPP::PK_MessageAccumulator> accumulator(verifier->NewVerificationAccumulator());
        verifier->InputSignature(*accumulator, fixedSignature.data(), fixedSignature.size());

        std::vector<unsigned char> chunk(PGP_FILE_CHUNK_SIZE);
        unsigned long long processedBytes = 0;
        for (;;)
        {
            DWORD bytesRead = 0;
            if (!ReadFile(inputFileHandle, chunk.data(), static_cast<DWORD>(chunk.size()), &bytesRead, nullptr))
            {
                return FILE_IO_ERROR;
            }
            if (bytesRead == 0)
            {
                break;
            }

            accumulator->Update(chunk.data(), bytesRead);

            processedBytes += bytesRead;
            if (onProgress)
            {
                const double percentage = fileSize > 0 ? (static_cast<double>(processedBytes) / static_cast<double>(fileSize)) * 100.0 : 0.0;
                if (!onProgress(processedBytes, fileSize, percentage, progressUserData))
                {
                    return OPERATION_CANCELLED;
                }
            }
        }
        accumulator->Update(trailerSuffix.data(), trailerSuffix.size());

        *isValid = verifier->Verify(accumulator.release());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

struct DecryptFileHeader
{
    bool ok;
    std::array<unsigned char, PGP_SEIPD_V2_HEADER_SIZE> ocbHeader{};
    unsigned char cipherAlgorithm = 0;
    std::vector<unsigned char> sessionKey;
    std::size_t encLength;
    std::vector<unsigned char> leftoverCipher;

    // Set when the SEIP packet uses new-format partial-body-length framing (RFC 4880 section
    // 4.2.2.4) instead of one definite length -- what real GnuPG emits for anything bigger than
    // its own output buffer. encLength above is then the TOTAL ciphertext length summed over every
    // chunk (the chunk length octets themselves excluded, and the SEIP version octet already
    // subtracted), leftoverCipher is empty and the file pointer sits on the first ciphertext byte,
    // and seipChunkRemaining/seipFinalChunk describe the chunk the file pointer is currently
    // inside so the streaming reader can keep stepping over the remaining chunk headers.
    bool seipPartial;
    std::size_t seipChunkRemaining;
    bool seipFinalChunk;

    DecryptFileHeader() : ok(false), encLength(0), seipPartial(false), seipChunkRemaining(0), seipFinalChunk(false) {}
};
// -----------------------------------------------------------------------------

// Walks the chunk sequence of a new-format partial-body-length packet (RFC 4880 section 4.2.2.4)
// whose body starts at bodyStartOffset with a first chunk of firstChunkLength octets, and sums up
// how many body octets it holds in total. Only the (1, 2 or 5 octet) chunk headers are actually
// read -- each chunk's payload is skipped with a seek -- so this costs one small read per chunk and
// no payload I/O at all. The streaming SEIP reader needs this because a partial-length packet does
// not announce its total size anywhere, yet the MDC trailer can only be split off the plaintext
// once the end of the body is known. Leaves the file pointer wherever the walk ended; the caller
// repositions it.
bool scanPartialBodyTotalLength(HANDLE inputFileHandle, const unsigned long long bodyStartOffset, const std::size_t firstChunkLength, unsigned long long& totalPayload)
{
    try
    {
        LARGE_INTEGER fileSize;
        fileSize.QuadPart = 0;
        if (!GetFileSizeEx(inputFileHandle, &fileSize) || fileSize.QuadPart < 0)
        {
            return false;
        }
        const unsigned long long endOffset = static_cast<unsigned long long>(fileSize.QuadPart);

        unsigned long long total = static_cast<unsigned long long>(firstChunkLength);
        unsigned long long offset = bodyStartOffset + firstChunkLength;
        bool moreChunks = true;
        while (moreChunks)
        {
            if (offset >= endOffset)
            {
                return false;
            }
            LARGE_INTEGER moveTo;
            moveTo.QuadPart = static_cast<LONGLONG>(offset);
            if (!SetFilePointerEx(inputFileHandle, moveTo, nullptr, FILE_BEGIN))
            {
                return false;
            }

            unsigned char header[5] = { 0, 0, 0, 0, 0 };
            DWORD bytesRead = 0;
            if (!ReadFile(inputFileHandle, header, 5, &bytesRead, nullptr) || bytesRead == 0)
            {
                return false;
            }

            std::size_t headerSize = 0;
            std::size_t chunkLength = 0;
            bool isPartial = false;
            if (!decodeNewFormatBodyLength(header, static_cast<std::size_t>(bytesRead), headerSize, chunkLength, isPartial))
            {
                return false;
            }
            total += static_cast<unsigned long long>(chunkLength);
            offset += static_cast<unsigned long long>(headerSize) + static_cast<unsigned long long>(chunkLength);
            moreChunks = isPartial;
        }

        if (offset > endOffset)
        {
            return false;
        }
        totalPayload = total;
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Reads just enough of the file (a small, bounded prefix -- PKESKs plus the SEIP header are at
// most a few KB even for several RSA-4096 recipients) to recover the session key and the SEIP
// body's exact length. Scans every leading PKESK packet for the one addressed to
// ownSubkeyKeyId (multi-recipient support -- a real multi-recipient file may carry PKESKs for
// OTHER recipients before or after ours). Any ciphertext bytes read past the SEIP header in that
// same prefix are returned in leftoverCipher so decryptSeipBodyStreaming can consume them before
// reading more from the file.
DecryptFileHeader parseEncryptedFileHeader(HANDLE inputFileHandle, const PgpKeyAlgorithm ownAlgorithm, const CryptoPP::RSA::PrivateKey& recipientPrivateKey, const unsigned char ownX25519PrivateKey[32], const unsigned char ownSubkeyFingerprint[20], const unsigned char ownSubkeyKeyId[8], const PgpOwnPrimeKey* primeKey = nullptr)
{
    DecryptFileHeader result;
    try
    {
        std::vector<unsigned char> buf(65536);
        DWORD bytesRead = 0;
        if (!ReadFile(inputFileHandle, buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, nullptr))
        {
            return result;
        }
        buf.resize(bytesRead);

        std::size_t pos = 0;
        std::vector<unsigned char> sessionPlain;
        bool found = false;
        unsigned char pkeskVersion = 0;
        while (true)
        {
            std::size_t peekPos = pos;
            unsigned char tag = 0;
            std::size_t bodyLength = 0;
            if (!readPacketHeader(buf, peekPos, tag, bodyLength) || tag != PGP_TAG_PKESK || peekPos + bodyLength > buf.size())
            {
                break;
            }
            const std::size_t pkeskEnd = peekPos + bodyLength;

            std::size_t p = peekPos;
            unsigned char version = 0;
            unsigned char pkAlgo = 0;
            bool keyIdMatches = false;
            if (!parsePkeskRecipient(buf, p, pkeskEnd, ownSubkeyFingerprint, ownSubkeyKeyId,
                                     version, keyIdMatches, pkAlgo) ||
                (pkeskVersion != 0 && pkeskVersion != version))
            {
                return result;
            }
            pkeskVersion = version;
            const bool algorithmMatches = ownAlgorithm == PGP_KEY_ALGORITHM_RSA ? pkAlgo == PGP_ALGO_RSA : pkAlgo == PGP_ALGO_ECDH;
            if (found || !algorithmMatches || !keyIdMatches)
            {
                pos = pkeskEnd;
                continue;
            }
            if (pkAlgo == PGP_ALGO_ECDH && primeKey)
            {
                found = unwrapPrimeEcdhSession(*primeKey, ownSubkeyFingerprint, buf, p, pkeskEnd, sessionPlain);
            }
            else if (pkAlgo == PGP_ALGO_ECDH)
            {
                unsigned char ephemeralPublicKey[32];
                if (readNativePointMpi(buf, p, ephemeralPublicKey) && p < pkeskEnd)
                {
                    const std::size_t wrappedLength = buf[p++];
                    if (p + wrappedLength <= pkeskEnd)
                    {
                        const std::vector<unsigned char> wrapped(buf.begin() + p, buf.begin() + p + wrappedLength);
                        CryptoPP::x25519 dh;
                        unsigned char sharedSecret[32];
                        if (dh.Agree(sharedSecret, ownX25519PrivateKey, ephemeralPublicKey))
                        {
                            const std::vector<unsigned char> param = buildEcdhKdfParam(ownSubkeyFingerprint);
                            const std::vector<unsigned char> kek = computeEcdhKek(sharedSecret, param, 16);
                            std::vector<unsigned char> unwrapped;
                            if (kek.size() == 16 && aesKeyUnwrap(kek.data(), kek.size(), wrapped, unwrapped) && !unwrapped.empty())
                            {
                                const unsigned char padLength = unwrapped.back();
                                if (padLength >= 1 && padLength <= 8 && static_cast<std::size_t>(padLength) <= unwrapped.size())
                                {
                                    unwrapped.resize(unwrapped.size() - padLength);
                                    sessionPlain = unwrapped;
                                    found = true;
                                }
                            }
                        }
                    }
                }
            }
            else
            {
                if (p + 2 > pkeskEnd)
                {
                    return result;
                }
                const std::size_t bitLength = readBigEndian16(buf, p);
                p += 2;
                const std::size_t byteLength = (bitLength + 7) / 8;
                if (p + byteLength > pkeskEnd)
                {
                    return result;
                }
                if (!found)
                {
                    const CryptoPP::Integer cipherInt(&buf[p], byteLength);
                    const std::size_t modulusLength = rsaModulusByteLength(recipientPrivateKey.GetModulus());
                    std::vector<unsigned char> fixedCipher(modulusLength, 0);
                    cipherInt.Encode(fixedCipher.data(), modulusLength);
                    CryptoPP::RSAES<CryptoPP::PKCS1v15>::Decryptor decryptor(recipientPrivateKey);
                    std::vector<unsigned char> plain(decryptor.FixedMaxPlaintextLength());
                    CryptoPP::AutoSeededRandomPool rng;
                    const CryptoPP::DecodingResult decResult = decryptor.Decrypt(rng, fixedCipher.data(), fixedCipher.size(), plain.data());
                    if (decResult.isValidCoding)
                    {
                        plain.resize(decResult.messageLength);
                        sessionPlain = plain;
                        found = true;
                    }
                }
            }

            pos = pkeskEnd;
        }

        if (!found || sessionPlain.empty())
        {
            return result;
        }

        unsigned char seipTag = 0;
        std::size_t seipBodyLength = 0;
        bool seipPartial = false;
        if (!readPacketHeader(buf, pos, seipTag, seipBodyLength, static_cast<std::size_t>(-1), &seipPartial))
        {
            return result;
        }
        const bool seipdV2 = seipTag == PGP_TAG_SEIP && pos < buf.size() && buf[pos] == 2;
        if (seipdV2 != (pkeskVersion == 6))
        {
            return result;
        }
        if (seipdV2)
        {
            if (buf.size() - pos < PGP_SEIPD_V2_HEADER_SIZE || seipBodyLength < PGP_SEIPD_V2_HEADER_SIZE)
            {
                return result;
            }
            sessionPlain.insert(sessionPlain.begin(), buf[pos + 1]);
        }

        const auto cipherAlgorithm = sessionPlain[0];
        const auto sessionKeyLength = pgpSymmetricSessionKeyLength(cipherAlgorithm);
        if (sessionKeyLength == 0 || sessionPlain.size() != 1 + sessionKeyLength + 2)
        {
            return result;
        }
        result.cipherAlgorithm = cipherAlgorithm;
        std::vector<unsigned char> sessionKey(sessionKeyLength);
        std::memcpy(sessionKey.data(), &sessionPlain[1], sessionKeyLength);
        unsigned int checksum = 0;
        for (std::size_t i = 0; i < sessionKeyLength; ++i)
        {
            checksum += sessionKey[i];
        }
        const unsigned int storedChecksum = (static_cast<unsigned int>(sessionPlain[1 + sessionKeyLength]) << 8) | sessionPlain[1 + sessionKeyLength + 1];
        if ((checksum & 0xFFFF) != storedChecksum)
        {
            return result;
        }

        if (seipdV2 || seipTag == PGP_TAG_AEAD)
        {
            const auto version = seipdV2 ? 2 : 1;
            const auto headerSize = ocbHeaderSize(static_cast<unsigned char>(version));
            if (!ocbCipher(cipherAlgorithm) || seipBodyLength < headerSize ||
                buf.size() - pos < headerSize || buf[pos] != version ||
                buf[pos + 1] != cipherAlgorithm || buf[pos + 2] != 2 || buf[pos + 3] > 16)
            {
                return result;
            }
            unsigned long long length = seipBodyLength;
            if ((seipPartial && !scanPartialBodyTotalLength(inputFileHandle, pos, seipBodyLength, length)) ||
                length <= headerSize + 2 * PGP_OCB_TAG_SIZE || length > SIZE_MAX)
            {
                return result;
            }
            LARGE_INTEGER beginning{};
            beginning.QuadPart = pos + headerSize;
            if (!SetFilePointerEx(inputFileHandle, beginning, nullptr, FILE_BEGIN))
            {
                return result;
            }
            std::copy_n(buf.data() + pos, headerSize, result.ocbHeader.begin());
            result.encLength = static_cast<std::size_t>(length) - headerSize;
            result.seipPartial = seipPartial;
            result.seipChunkRemaining = seipBodyLength - headerSize;
            result.seipFinalChunk = !seipPartial;
            result.sessionKey = std::move(sessionKey);
            result.ok = true;
            return result;
        }
        if (seipTag != PGP_TAG_SEIP)
        {
            return result;
        }
        if (pos >= buf.size() || buf[pos] != 1)
        {
            return result;
        }
        pos += 1;

        if (seipPartial)
        {
            // Partial-body-length SEIP (what GnuPG produces for anything past its output buffer):
            // seipBodyLength above is only the FIRST chunk. The total is not written anywhere, so
            // walk the chunk headers once to add it up, then rewind to the first ciphertext octet
            // and hand the streaming reader the chunk state instead of a leftover prefix -- the
            // prefix read above would otherwise have to be de-chunked here as well, for no gain.
            const unsigned long long bodyStartOffset = static_cast<unsigned long long>(pos - 1);
            unsigned long long totalPayload = 0;
            if (seipBodyLength < 1 || !scanPartialBodyTotalLength(inputFileHandle, bodyStartOffset, seipBodyLength, totalPayload) || totalPayload < 1)
            {
                return result;
            }

            LARGE_INTEGER moveTo;
            moveTo.QuadPart = static_cast<LONGLONG>(pos);
            if (!SetFilePointerEx(inputFileHandle, moveTo, nullptr, FILE_BEGIN))
            {
                return result;
            }

            result.sessionKey = sessionKey;
            result.encLength = static_cast<std::size_t>(totalPayload - 1);
            result.leftoverCipher.clear();
            result.seipPartial = true;
            result.seipChunkRemaining = seipBodyLength - 1; // the SEIP version octet came out of this same first chunk.
            result.seipFinalChunk = false;
            result.ok = true;
            return result;
        }

        result.sessionKey = sessionKey;
        result.encLength = seipBodyLength - 1;
        result.leftoverCipher.assign(buf.begin() + pos, buf.end());
        if (result.leftoverCipher.size() > result.encLength)
        {
            result.leftoverCipher.resize(result.encLength);
        }
        result.ok = true;
        return result;
    }
    catch (...)
    {
        result.ok = false;
        return result;
    }
}
// -----------------------------------------------------------------------------

// ================================================================================================
// Minimal from-scratch BZip2 stream decoder -- RFC 4880's Compressed Data packet algorithm octet 3
// (section 9.3). Crypto++ 8.9.0 (vendored under 3rdParty/cryptopp890) never shipped BZip2 support
// (it was dropped from Crypto++ long before 8.x), and no other 3rdParty dependency in this repo
// vendors it either: Botan's own bzip2 wrapper (3rdParty/botan3130/src/lib/compression/bzip2) only
// links against an external system libbz2 ("<libs> all -> bz2" in its info.txt), which this repo
// does not carry. So this is a small self-contained decoder implementing exactly the bzip2 format
// (https://sourceware.org/bzip2/): Huffman-coded MTF/RLE2 symbol stream -> inverse Burrows-Wheeler
// transform (via the classic cumulative-count/"next" array technique) -> inverse initial RLE1.
// Decode-only (EncryptFileCompressed never produces BZip2, only ZIP/ZLIB -- see its own comment)
// and does not verify bzip2's own per-block/whole-stream CRC32 (the outer OpenPGP SEIP's SHA-1 MDC
// already covers end-to-end integrity for this engine's purposes) -- any malformed/corrupt bzip2
// stream still fails closed via a decode error, it just is not specifically diagnosed as a "bzip2
// CRC mismatch". Randomized blocks (a deprecated feature no encoder since bzip2 1.0.3, 2005, has
// produced) are rejected rather than derandomized.
// ================================================================================================

class Bzip2BitReader
{
public:
    Bzip2BitReader(const unsigned char* data, const std::size_t size) : data_(data), size_(size), bytePos_(0), bitBuffer_(0), bitCount_(0) {}

    bool ReadBit(unsigned int& outBit)
    {
        if (bitCount_ == 0)
        {
            if (bytePos_ >= size_)
            {
                return false;
            }
            bitBuffer_ = data_[bytePos_++];
            bitCount_ = 8;
        }
        --bitCount_;
        outBit = (bitBuffer_ >> bitCount_) & 1U;
        return true;
    }

    bool ReadBits(const unsigned int count, unsigned int& outValue)
    {
        outValue = 0;
        for (unsigned int i = 0; i < count; ++i)
        {
            unsigned int bit = 0;
            if (!ReadBit(bit))
            {
                return false;
            }
            outValue = (outValue << 1) | bit;
        }
        return true;
    }

    bool ReadBits64(const unsigned int count, unsigned long long& outValue)
    {
        outValue = 0;
        for (unsigned int i = 0; i < count; ++i)
        {
            unsigned int bit = 0;
            if (!ReadBit(bit))
            {
                return false;
            }
            outValue = (outValue << 1) | static_cast<unsigned long long>(bit);
        }
        return true;
    }

private:
    const unsigned char* data_;
    std::size_t size_;
    std::size_t bytePos_;
    unsigned int bitBuffer_;
    unsigned int bitCount_;
};
// -----------------------------------------------------------------------------

// Canonical Huffman decode table (limit/base/perm arrays) -- the classic bzip2/bzlib algorithm:
// perm[] lists symbols sorted by (codeLength, symbolValue); base[len]/limit[len] let getSymbol
// below decode bit-by-bit without a full tree. Lengths are 1..20 per the bzip2 format, so 24
// entries in base/limit comfortably covers every valid length plus its "len+1" lookups.
struct Bzip2HuffmanTable
{
    int minLen;
    int maxLen;
    int limit[24];
    int base[24];
    std::vector<int> perm;
};
// -----------------------------------------------------------------------------

bool bzip2BuildHuffmanTable(const std::vector<unsigned char>& lengths, const int alphaSize, Bzip2HuffmanTable& table)
{
    try
    {
        int minLen = 32;
        int maxLen = 0;
        for (int i = 0; i < alphaSize; ++i)
        {
            if (lengths[i] < minLen) { minLen = lengths[i]; }
            if (lengths[i] > maxLen) { maxLen = lengths[i]; }
        }
        if (minLen < 1 || maxLen > 20)
        {
            return false;
        }
        table.minLen = minLen;
        table.maxLen = maxLen;

        table.perm.assign(static_cast<std::size_t>(alphaSize), 0);
        int pp = 0;
        for (int len = minLen; len <= maxLen; ++len)
        {
            for (int i = 0; i < alphaSize; ++i)
            {
                if (lengths[i] == len)
                {
                    table.perm[pp++] = i;
                }
            }
        }

        for (int i = 0; i < 24; ++i)
        {
            table.base[i] = 0;
            table.limit[i] = 0;
        }
        for (int i = 0; i < alphaSize; ++i)
        {
            table.base[lengths[i] + 1]++;
        }
        for (int i = 1; i < 24; ++i)
        {
            table.base[i] += table.base[i - 1];
        }

        int vec = 0;
        for (int len = minLen; len <= maxLen; ++len)
        {
            vec += (table.base[len + 1] - table.base[len]);
            table.limit[len] = vec - 1;
            vec <<= 1;
        }
        for (int len = minLen + 1; len <= maxLen; ++len)
        {
            table.base[len] = ((table.limit[len - 1] + 1) << 1) - table.base[len];
        }
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

bool bzip2GetSymbol(Bzip2BitReader& reader, const Bzip2HuffmanTable& table, int& outSymbol)
{
    unsigned int code = 0;
    if (!reader.ReadBits(static_cast<unsigned int>(table.minLen), code))
    {
        return false;
    }
    int len = table.minLen;
    while (true)
    {
        if (len > table.maxLen)
        {
            return false;
        }
        if (static_cast<int>(code) <= table.limit[len])
        {
            break;
        }
        unsigned int bit = 0;
        if (!reader.ReadBit(bit))
        {
            return false;
        }
        code = (code << 1) | bit;
        ++len;
    }
    const int index = static_cast<int>(code) - table.base[len];
    if (index < 0 || index >= static_cast<int>(table.perm.size()))
    {
        return false;
    }
    outSymbol = table.perm[index];
    return true;
}
// -----------------------------------------------------------------------------

// Decodes exactly one bzip2 block (everything after its 48-bit start-of-block magic, up to and
// including this block's own trailing structure -- there is none; the caller detects the next
// block/end-of-stream magic afterward) into blockOut, fully undoing MTF/RLE2, the BWT (via
// origPtr), and the initial RLE1 pass -- so blockOut ends up holding this block's share of the
// final decompressed bytes, in order.
bool bzip2DecodeBlock(Bzip2BitReader& reader, const unsigned int blockSize100k, std::vector<unsigned char>& blockOut)
{
    try
    {
        unsigned int blockCrc = 0;
        if (!reader.ReadBits(32, blockCrc))
        {
            return false;
        }

        unsigned int randomized = 0;
        if (!reader.ReadBits(1, randomized) || randomized != 0)
        {
            return false;
        }

        unsigned int origPtr = 0;
        if (!reader.ReadBits(24, origPtr))
        {
            return false;
        }

        // Mapping table (section-less, but see bzip2's own format notes): a 16-bit bitmap of
        // which 16-value groups are used, then a 16-bit per-value bitmap for each used group --
        // together giving the ascending list of distinct byte values actually present.
        unsigned int usedGroupsBits = 0;
        if (!reader.ReadBits(16, usedGroupsBits))
        {
            return false;
        }
        std::vector<unsigned char> symbolMap;
        for (int g = 0; g < 16; ++g)
        {
            if (((usedGroupsBits >> (15 - g)) & 1U) == 0)
            {
                continue;
            }
            unsigned int usedBitsInGroup = 0;
            if (!reader.ReadBits(16, usedBitsInGroup))
            {
                return false;
            }
            for (int k = 0; k < 16; ++k)
            {
                if (((usedBitsInGroup >> (15 - k)) & 1U) != 0)
                {
                    symbolMap.push_back(static_cast<unsigned char>(g * 16 + k));
                }
            }
        }
        const int nInUse = static_cast<int>(symbolMap.size());
        if (nInUse < 1)
        {
            return false;
        }
        const int alphaSize = nInUse + 2; // + RUNA/RUNB (0/1) folded in below, + trailing EOB.

        unsigned int numGroups = 0;
        if (!reader.ReadBits(3, numGroups) || numGroups < 2 || numGroups > 6)
        {
            return false;
        }
        unsigned int numSelectors = 0;
        if (!reader.ReadBits(15, numSelectors) || numSelectors == 0)
        {
            return false;
        }

        // Selectors: MTF-encoded (unary) indices into the numGroups Huffman tables, one per
        // 50-symbol group of the main symbol stream decoded further below.
        std::vector<unsigned char> mtfGroupPos(numGroups);
        for (unsigned int i = 0; i < numGroups; ++i)
        {
            mtfGroupPos[i] = static_cast<unsigned char>(i);
        }
        std::vector<unsigned char> selectors(numSelectors);
        for (unsigned int i = 0; i < numSelectors; ++i)
        {
            unsigned int j = 0;
            unsigned int bit = 0;
            while (true)
            {
                if (!reader.ReadBit(bit))
                {
                    return false;
                }
                if (bit == 0)
                {
                    break;
                }
                ++j;
                if (j >= numGroups)
                {
                    return false;
                }
            }
            const unsigned char value = mtfGroupPos[j];
            for (unsigned int k = j; k > 0; --k)
            {
                mtfGroupPos[k] = mtfGroupPos[k - 1];
            }
            mtfGroupPos[0] = value;
            selectors[i] = value;
        }

        // Per-group Huffman code lengths: a 5-bit starting length, then a delta-coded adjustment
        // (unary "keep going" bit + direction bit) per symbol in the alphabet.
        std::vector<Bzip2HuffmanTable> tables(numGroups);
        for (unsigned int g = 0; g < numGroups; ++g)
        {
            unsigned int curLen = 0;
            if (!reader.ReadBits(5, curLen))
            {
                return false;
            }
            std::vector<unsigned char> lengths(static_cast<std::size_t>(alphaSize));
            for (int sym = 0; sym < alphaSize; ++sym)
            {
                while (true)
                {
                    unsigned int bit = 0;
                    if (!reader.ReadBit(bit))
                    {
                        return false;
                    }
                    if (bit == 0)
                    {
                        break;
                    }
                    unsigned int adjust = 0;
                    if (!reader.ReadBit(adjust))
                    {
                        return false;
                    }
                    if (adjust == 0)
                    {
                        ++curLen;
                    }
                    else
                    {
                        if (curLen == 0)
                        {
                            return false;
                        }
                        --curLen;
                    }
                }
                if (curLen < 1 || curLen > 20)
                {
                    return false;
                }
                lengths[static_cast<std::size_t>(sym)] = static_cast<unsigned char>(curLen);
            }
            if (!bzip2BuildHuffmanTable(lengths, alphaSize, tables[g]))
            {
                return false;
            }
        }

        // Main symbol stream: MTF ranks with RUNA/RUNB bijective-base-2 run-length coding of
        // repeated MTF-front bytes, terminated by the EOB symbol (alphaSize - 1).
        std::vector<unsigned char> mtf(symbolMap);
        const unsigned long long maxBlockBytes = static_cast<unsigned long long>(blockSize100k) * 100000ULL + 4096ULL;
        blockOut.clear();
        unsigned int selectorIndex = 0;
        unsigned int groupSymbolsLeft = 0;
        const Bzip2HuffmanTable* currentTable = nullptr;
        unsigned long long runLength = 0;
        unsigned int runBit = 0;
        const int eobSymbol = alphaSize - 1;

        while (true)
        {
            if (groupSymbolsLeft == 0)
            {
                if (selectorIndex >= selectors.size())
                {
                    return false;
                }
                currentTable = &tables[selectors[selectorIndex++]];
                groupSymbolsLeft = 50;
            }
            --groupSymbolsLeft;

            int symbol = 0;
            if (!bzip2GetSymbol(reader, *currentTable, symbol))
            {
                return false;
            }

            if (symbol == 0 || symbol == 1) // RUNA / RUNB
            {
                runLength += (static_cast<unsigned long long>(symbol) + 1ULL) << runBit;
                ++runBit;
                if (runLength > maxBlockBytes)
                {
                    return false;
                }
                continue;
            }

            if (runLength > 0)
            {
                const unsigned char runByte = mtf[0];
                for (unsigned long long r = 0; r < runLength; ++r)
                {
                    blockOut.push_back(runByte);
                }
                runLength = 0;
                runBit = 0;
                if (blockOut.size() > maxBlockBytes)
                {
                    return false;
                }
            }

            if (symbol == eobSymbol)
            {
                break;
            }

            const int mtfIndex = symbol - 1;
            if (mtfIndex < 0 || mtfIndex >= nInUse)
            {
                return false;
            }
            const unsigned char value = mtf[static_cast<std::size_t>(mtfIndex)];
            for (int k = mtfIndex; k > 0; --k)
            {
                mtf[static_cast<std::size_t>(k)] = mtf[static_cast<std::size_t>(k - 1)];
            }
            mtf[0] = value;
            blockOut.push_back(value);
            if (blockOut.size() > maxBlockBytes)
            {
                return false;
            }
        }

        if (origPtr >= blockOut.size())
        {
            return false;
        }

        // Inverse Burrows-Wheeler transform: the classic cumulative-count "next" array technique
        // (equivalent to bzlib's own packed "tt" array, kept unpacked here for clarity).
        const std::size_t n = blockOut.size();
        std::vector<unsigned int> cumulative(257, 0);
        for (std::size_t i = 0; i < n; ++i)
        {
            cumulative[static_cast<std::size_t>(blockOut[i]) + 1]++;
        }
        for (int i = 1; i <= 256; ++i)
        {
            cumulative[static_cast<std::size_t>(i)] += cumulative[static_cast<std::size_t>(i - 1)];
        }
        std::vector<unsigned int> nextIndex(n);
        std::vector<unsigned int> cursor(cumulative.begin(), cumulative.begin() + 256);
        for (std::size_t i = 0; i < n; ++i)
        {
            const unsigned char ch = blockOut[i];
            nextIndex[cursor[ch]] = static_cast<unsigned int>(i);
            cursor[ch]++;
        }

        std::vector<unsigned char> bwtOutput(n);
        unsigned int tPos = nextIndex[origPtr];
        for (std::size_t k = 0; k < n; ++k)
        {
            bwtOutput[k] = blockOut[tPos];
            tPos = nextIndex[tPos];
        }

        // Undo the initial RLE1 pass: any run of 4 identical bytes is followed by a count byte
        // (0-255) of how many MORE repeats follow.
        std::vector<unsigned char> rle1Output;
        rle1Output.reserve(n);
        std::size_t i = 0;
        while (i < bwtOutput.size())
        {
            const unsigned char b = bwtOutput[i];
            std::size_t runCount = 1;
            while (runCount < 4 && i + runCount < bwtOutput.size() && bwtOutput[i + runCount] == b)
            {
                ++runCount;
            }
            for (std::size_t k = 0; k < runCount; ++k)
            {
                rle1Output.push_back(b);
            }
            i += runCount;
            if (runCount == 4)
            {
                if (i >= bwtOutput.size())
                {
                    return false;
                }
                const unsigned char extra = bwtOutput[i++];
                for (unsigned int k = 0; k < extra; ++k)
                {
                    rle1Output.push_back(b);
                }
            }
        }

        blockOut.swap(rle1Output);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Decodes a complete bzip2 stream (the "BZh" + level header, one or more compressed blocks, and
// the final end-of-stream marker + combined CRC) into output. See the banner comment above this
// section for why this exists instead of a Crypto++/Botan class, and for the CRC caveat.
bool bzip2DecompressBuffer(const std::vector<unsigned char>& input, std::vector<unsigned char>& output)
{
    try
    {
        if (input.size() < 4 || input[0] != 'B' || input[1] != 'Z' || input[2] != 'h' || input[3] < '1' || input[3] > '9')
        {
            return false;
        }
        const unsigned int blockSize100k = static_cast<unsigned int>(input[3] - '0');

        Bzip2BitReader reader(input.data() + 4, input.size() - 4);
        output.clear();

        const unsigned long long blockMagic = 0x314159265359ULL;
        const unsigned long long eosMagic = 0x177245385090ULL;

        while (true)
        {
            unsigned long long magic = 0;
            if (!reader.ReadBits64(48, magic))
            {
                return false;
            }
            if (magic == eosMagic)
            {
                unsigned int combinedCrc = 0;
                reader.ReadBits(32, combinedCrc); // best-effort only -- see banner comment above.
                break;
            }
            if (magic != blockMagic)
            {
                return false;
            }
            std::vector<unsigned char> blockOut;
            if (!bzip2DecodeBlock(reader, blockSize100k, blockOut))
            {
                return false;
            }
            output.insert(output.end(), blockOut.begin(), blockOut.end());
        }
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Streams the SEIP body (CFB-decrypt + running MDC) into outputFileHandle. The inner packet may
// be a Literal Data packet (tag 11) or a Compressed Data packet (tag 8) containing one literal
// packet; ZIP and ZLIB are inflated incrementally so file size does not bound memory usage. BZip2
// (algorithm 3) is the one exception: bzip2DecompressBuffer's inverse-BWT step fundamentally needs
// the whole block decoded before it can emit a single output byte (see its own comment), and this
// engine's from-scratch decoder (see the banner comment above it) does not attempt incremental
// per-block bit-stream resumption -- so the entire Compressed Data packet body (the bzip2-
// compressed bytes, which is typically much smaller than the plaintext it expands to) is buffered
// before decoding, and the decompressed result is then handed to the same
// drainDecoded()/writeFileExact() output path in bounded chunks. This only affects algorithm 3;
// EncryptFileCompressed below never produces it, so this engine's own round-trip stays fully
// O(chunk) end to end -- the tradeoff is confined to reading BZip2 files from other producers.
//
// seipPartial/seipChunkRemaining/seipFinalChunk come straight from parseEncryptedFileHeader (see
// DecryptFileHeader) and describe partial-body-length framing (RFC 4880 section 4.2.2.4) on the
// SEIP packet itself: the chunk length octets sitting between runs of ciphertext are stepped over
// as the read position reaches each of them, so everything downstream -- including all four
// compression cases below -- still sees one flat stream of encLength ciphertext octets. Partial-
// body-length framing on the INNER packet (which GnuPG applies to the Literal Data packet when its
// own input size is unknown) is handled separately, further down, since those chunk headers are
// inside the encrypted -- and possibly compressed -- data rather than in the file's clear framing.
int decryptSeipBodyStreaming(HANDLE inputFileHandle, const std::vector<unsigned char>& leftoverCipher, const std::size_t encLength, const bool seipPartial, const std::size_t seipChunkRemaining, const bool seipFinalChunk, unsigned char cipherAlgorithm, const unsigned char* sessionKey, const std::size_t sessionKeyLength, HANDLE outputFileHandle, ProgressCallback onProgress, void* progressUserData,
                             const std::array<unsigned char, PGP_SEIPD_V2_HEADER_SIZE>& ocbHeader)
{
    try
    {
        const bool useOcb = ocbHeader[0] != 0;
        const OcbPacketKey packetKey(ocbHeader.data(), sessionKey);
        const auto prefixSize = useOcb ? 0 : pgpMessageBlockSize(cipherAlgorithm) + 2;
        const std::size_t trailer = useOcb ? 0 : 22;
        if (encLength < prefixSize + 6 + (useOcb ? 2 * PGP_OCB_TAG_SIZE : trailer) || leftoverCipher.size() > encLength)
        {
            return INVALID_DATA;
        }

        std::size_t cipherChunkRemaining = seipChunkRemaining;
        bool cipherFinalChunk = seipFinalChunk;

        const auto cfb = useOcb ? nullptr : makePgpMessageCfb<false>(cipherAlgorithm, sessionKey, sessionKeyLength);
        const auto* cipher = useOcb ? ocbCipher(cipherAlgorithm) : nullptr;
        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ocb(
            useOcb ? EVP_CIPHER_CTX_new() : nullptr, EVP_CIPHER_CTX_free);
        if (useOcb && !ocb)
        {
            return UNEXPECTED_ERROR;
        }
        const std::size_t chunkSize = useOcb ? std::size_t{1} << (ocbHeader[3] + 6) : 0;
        const std::size_t fullChunk = chunkSize + PGP_OCB_TAG_SIZE;
        const std::size_t taggedSize = useOcb ? encLength - PGP_OCB_TAG_SIZE : 0;
        const std::size_t lastChunk = taggedSize % fullChunk;
        if (lastChunk != 0 && lastChunk <= PGP_OCB_TAG_SIZE)
        {
            return INVALID_DATA;
        }
        const std::size_t innerLimit = useOcb ?
            taggedSize - (taggedSize / fullChunk + (lastChunk != 0)) * PGP_OCB_TAG_SIZE : encLength - trailer;
        std::uint64_t index = 0;
        CryptoPP::SHA1 mdc;

        const std::size_t mdcHashOffset = useOcb ? 0 : encLength - 20;
        std::size_t cipherRemaining = encLength - leftoverCipher.size();
        std::size_t streamPos = 0;

        std::vector<unsigned char> pending(leftoverCipher.size());
        if (!leftoverCipher.empty())
        {
            cfb->ProcessData(pending.data(), leftoverCipher.data(), leftoverCipher.size());
        }
        std::size_t pendingPos = 0;

        std::vector<unsigned char> cipherReadBuf(PGP_FILE_CHUNK_SIZE);

        auto readCipher = [&](unsigned char* destination, std::size_t capacity, DWORD& bytesRead)
        {
            if (cipherRemaining == 0)
            {
                return false;
            }
            std::size_t readCeiling = std::min(cipherRemaining, capacity);
            if (seipPartial)
            {
                // Step over every chunk length header the read position has reached before
                // taking any more ciphertext, and never read past the current chunk's end.
                while (cipherChunkRemaining == 0)
                {
                    if (cipherFinalChunk)
                    {
                        return false;
                    }
                    unsigned char chunkHeader[5] = { 0, 0, 0, 0, 0 };
                    if (!readFileExact(inputFileHandle, chunkHeader, 1))
                    {
                        return false;
                    }
                    const std::size_t chunkHeaderSize = newFormatBodyLengthHeaderSize(chunkHeader[0]);
                    if (chunkHeaderSize > 1 && !readFileExact(inputFileHandle, chunkHeader + 1, static_cast<DWORD>(chunkHeaderSize - 1)))
                    {
                        return false;
                    }
                    std::size_t decodedHeaderSize = 0;
                    std::size_t chunkLength = 0;
                    bool isPartial = false;
                    if (!decodeNewFormatBodyLength(chunkHeader, chunkHeaderSize, decodedHeaderSize, chunkLength, isPartial))
                    {
                        return false;
                    }
                    cipherChunkRemaining = chunkLength;
                    cipherFinalChunk = !isPartial;
                }
                if (readCeiling > cipherChunkRemaining)
                {
                    readCeiling = cipherChunkRemaining;
                }
            }
            const DWORD toRead = static_cast<DWORD>(readCeiling);
            if (!ReadFile(inputFileHandle, destination, toRead, &bytesRead, nullptr) || bytesRead == 0)
            {
                return false;
            }
            cipherRemaining -= bytesRead;
            if (seipPartial)
            {
                cipherChunkRemaining -= bytesRead;
            }
            return true;
        };
        auto readCipherExact = [&](unsigned char* destination, std::size_t count)
        {
            while (count > 0)
            {
                DWORD read = 0;
                if (!readCipher(destination, count, read))
                {
                    return false;
                }
                destination += read;
                count -= read;
            }
            return true;
        };

        auto ensurePending = [&](std::size_t minBytes) -> bool
        {
            while (pending.size() - pendingPos < minBytes)
            {
                if (useOcb)
                {
                    if (cipherRemaining <= 2 * PGP_OCB_TAG_SIZE)
                    {
                        return false;
                    }
                    const auto length = std::min(chunkSize, cipherRemaining - 2 * PGP_OCB_TAG_SIZE);
                    cipherReadBuf.resize(length + PGP_OCB_TAG_SIZE);
                    const auto oldSize = pending.size();
                    pending.resize(oldSize + length + PGP_OCB_TAG_SIZE);
                    if (!readCipherExact(cipherReadBuf.data(), cipherReadBuf.size()) ||
                        !processOcbChunk(ocb.get(), cipher, false, ocbHeader.data(), packetKey,
                                         index++, 0, false, cipherReadBuf.data(), length,
                                         pending.data() + oldSize))
                    {
                        return false;
                    }
                    pending.resize(oldSize + length);
                    continue;
                }
                DWORD bytesRead = 0;
                if (!readCipher(cipherReadBuf.data(), cipherReadBuf.size(), bytesRead))
                {
                    return false;
                }
                const std::size_t oldSize = pending.size();
                pending.resize(oldSize + bytesRead);
                cfb->ProcessData(&pending[oldSize], cipherReadBuf.data(), bytesRead);
            }
            return true;
        };

        // Feeds exactly `count` bytes starting at pending[pendingPos] into the running MDC
        // accumulator -- only the portion before mdcHashOffset actually counts (RFC 4880 5.13's
        // trailing 20-byte hash value is itself excluded from what it hashes) -- then advances
        // streamPos/pendingPos. Does not write anything anywhere; callers that also need these
        // bytes as content copy them out first.
        auto consumeForHash = [&](std::size_t count)
        {
            if (streamPos < mdcHashOffset)
            {
                const std::size_t hashEnd = (streamPos + count < mdcHashOffset) ? (streamPos + count) : mdcHashOffset;
                mdc.Update(&pending[pendingPos], hashEnd - streamPos);
            }
            streamPos += count;
            pendingPos += count;
        };

        if (!ensurePending(prefixSize))
        {
            return INVALID_DATA;
        }
        consumeForHash(prefixSize);

        std::size_t innerHeaderLength = 0;
        unsigned char innerTag = 0;
        std::size_t innerBodyLength = 0;
        bool innerHeaderParsed = false;
        bool innerPartial = false;
        for (std::size_t probeSize = 8; probeSize <= 512 && !innerHeaderParsed; probeSize += 8)
        {
            const auto probeLength = useOcb ? std::min(probeSize, innerLimit) : probeSize;
            if (!ensurePending(probeLength))
            {
                break;
            }
            const std::vector<unsigned char> probeBuf(pending.begin() + pendingPos, pending.begin() + pendingPos + probeLength);
            std::size_t probePos = 0;
            if (readPacketHeader(probeBuf, probePos, innerTag, innerBodyLength, static_cast<std::size_t>(-1), &innerPartial))
            {
                innerHeaderLength = probePos;
                innerHeaderParsed = true;
            }
        }
        if (!innerHeaderParsed)
        {
            return INVALID_DATA;
        }
        const unsigned char innerFirst = pending[pendingPos];
        const bool innerIndeterminate = (innerFirst & 0xC0) == 0x80 && (innerFirst & 0x03) == 3;
        const bool uncompressedSigned = innerTag == PGP_TAG_ONE_PASS_SIG;
        if (!uncompressedSigned)
        {
            consumeForHash(innerHeaderLength);
        }
        if (innerIndeterminate)
        {
            if (streamPos > innerLimit)
            {
                return INVALID_DATA;
            }
            innerBodyLength = innerLimit - streamPos;
        }

        // Partial-body-length framing on the inner packet: innerBodyLength above is only its FIRST
        // chunk, and the chunk length octets that separate the following chunks are part of the
        // decrypted stream (so they are MDC-hashed like every other body octet, but must not reach
        // the output file, the ZIP/ZLIB inflator, or the BZip2 accumulator). innerChunkRemaining/
        // innerFinalChunk track where the next such header sits; ensureInnerChunk steps over it the
        // moment the stream reaches it. Both stay inert for definite-length and old-format
        // indeterminate inner packets, which take exactly the same path through the loops below as
        // they always did.
        std::size_t innerChunkRemaining = innerPartial ? innerBodyLength : 0;
        bool innerFinalChunk = false;
        auto ensureInnerChunk = [&](void) -> bool
        {
            if (!innerPartial)
            {
                return true;
            }
            while (innerChunkRemaining == 0)
            {
                if (innerFinalChunk)
                {
                    return false;
                }
                if (!ensurePending(1))
                {
                    return false;
                }
                const std::size_t chunkHeaderSize = newFormatBodyLengthHeaderSize(pending[pendingPos]);
                if (!ensurePending(chunkHeaderSize))
                {
                    return false;
                }
                std::size_t decodedHeaderSize = 0;
                std::size_t chunkLength = 0;
                bool isPartial = false;
                if (!decodeNewFormatBodyLength(&pending[pendingPos], chunkHeaderSize, decodedHeaderSize, chunkLength, isPartial))
                {
                    return false;
                }
                consumeForHash(decodedHeaderSize);
                innerChunkRemaining = chunkLength;
                innerFinalChunk = !isPartial;
            }
            return true;
        };
        // The fixed-size prefix each inner packet type starts with (a Compressed Data packet's
        // algorithm octet, a Literal Data packet's format/filename/timestamp fields) is read out of
        // `pending` as one contiguous run below, so it must not straddle a chunk boundary. RFC 4880
        // section 4.2.2.4 requires the first partial chunk to be at least 512 octets, which is more
        // than any of those prefixes can ever need, so this only ever rejects malformed input.
        auto innerPrefixFitsInChunk = [&](const std::size_t prefixLength) -> bool
        {
            return !innerPartial || innerChunkRemaining >= prefixLength;
        };

        if (innerTag == PGP_TAG_COMPRESSED_DATA || uncompressedSigned)
        {
            unsigned char algorithm = 0;
            if (streamPos > innerLimit)
            {
                return INVALID_DATA;
            }
            std::size_t compressedRemaining = innerLimit - streamPos;
            if (uncompressedSigned)
            {
                // Feed the entire uncompressed packet sequence, including the first header.
                innerPartial = false;
            }
            else
            {
                if (innerBodyLength < 1 || (!innerPartial && innerBodyLength > compressedRemaining) ||
                    !ensurePending(1) || !innerPrefixFitsInChunk(1))
                {
                    return INVALID_DATA;
                }
                algorithm = pending[pendingPos];
                consumeForHash(1);
                compressedRemaining = innerBodyLength - 1;
                if (innerPartial)
                {
                    innerChunkRemaining -= 1;
                }
            }
            if (algorithm > 3)
            {
                return NOT_IMPLEMENTED;
            }
            CryptoPP::ByteQueue* decodedQueue = new CryptoPP::ByteQueue();
            std::unique_ptr<CryptoPP::BufferedTransformation> inflator;
            std::vector<unsigned char> bzip2CompressedAccumulator; // only filled when algorithm == 3.
            if (algorithm == 1)
            {
                inflator.reset(new CryptoPP::Inflator(decodedQueue));
            }
            else if (algorithm == 2)
            {
                inflator.reset(new CryptoPP::ZlibDecompressor(decodedQueue));
            }
            else
            {
                // algorithm == 0 (uncompressed): decodedQueue itself acts as the "inflator" (Put()
                // just enqueues verbatim). algorithm == 3 (BZip2) also reaches this branch purely so
                // decodedQueue's lifetime is owned by `inflator` for cleanup -- the loop below never
                // calls inflator->Put()/MessageEnd() for algorithm 3, it accumulates the compressed
                // bytes into bzip2CompressedAccumulator instead and decodes them in one pass
                // afterward (see bzip2DecompressBuffer's own comment for why).
                inflator.reset(decodedQueue);
            }

            std::vector<unsigned char> decodedPending;
            bool literalHeaderParsed = false;
            bool literalPrefixParsed = false;
            bool literalIndeterminate = false;
            std::size_t literalHeaderEnd = 0;
            std::size_t literalBodyLength = 0;
            std::size_t contentRemaining = 0;
            unsigned long long processedBytes = 0;
            std::size_t signaturesPending = 0;
            bool lastOnePassSignature = false;
            bool signatureHeaderParsed = false;
            std::size_t signatureRemaining = 0;
            // Partial-body-length framing on the Literal Data packet that comes back out of the
            // decompressor -- what GnuPG emits whenever it streamed the plaintext in from a source
            // of unknown size (piped stdin). This is framing INSIDE the decompressed stream, so it
            // is independent of which of the four compression algorithms produced that stream:
            // ZIP/ZLIB arrive here incrementally through decodedQueue, BZip2 arrives in one post-
            // loop burst, and either way literalRawPending holds the still-framed tail while the
            // chunk headers are stripped out of it into decodedPending, which therefore always
            // holds plain content octets exactly like in the non-partial case. A partial-length
            // literal also has no total length anywhere, so it is treated as indeterminate too.
            bool literalPartial = false;
            bool literalFinalChunk = false;
            std::size_t literalChunkRemaining = 0;
            std::vector<unsigned char> literalRawPending;
            auto drainDecoded = [&]() -> int
            {
                const std::size_t available = static_cast<std::size_t>(decodedQueue->MaxRetrievable());
                if (available > 0)
                {
                    std::vector<unsigned char>& decodedSink = literalPartial ? literalRawPending : decodedPending;
                    const std::size_t oldSize = decodedSink.size();
                    decodedSink.resize(oldSize + available);
                    decodedQueue->Get(decodedSink.data() + oldSize, available);
                }
                if (literalPartial && !dechunkPartialBody(literalRawPending, literalChunkRemaining, literalFinalChunk, decodedPending))
                {
                    return INVALID_DATA;
                }
                if (!literalHeaderParsed)
                {
                    if (decodedPending.empty())
                    {
                        return NO_ERROR;
                    }
                    std::size_t pos = 0;
                    unsigned char tag = 0;
                    bool isPartial = false;
                    if (!readPacketHeader(decodedPending, pos, tag, literalBodyLength, static_cast<std::size_t>(-1), &isPartial))
                    {
                        return decodedPending.size() > 512 ? INVALID_DATA : NO_ERROR;
                    }
                    while (tag == PGP_TAG_ONE_PASS_SIG && !lastOnePassSignature)
                    {
                        // Version-3 One-Pass Signature packets have a fixed 13-byte body.
                        if (isPartial || literalBodyLength != 13 ||
                            ((decodedPending[0] & 0xC0) == 0x80 && (decodedPending[0] & 0x03) == 3))
                        {
                            return INVALID_DATA;
                        }
                        if (decodedPending.size() < pos + literalBodyLength)
                        {
                            return NO_ERROR;
                        }
                        if (decodedPending[pos] != 3 || decodedPending[pos + 12] > 1)
                        {
                            return INVALID_DATA;
                        }
                        lastOnePassSignature = decodedPending[pos + 12] == 1;
                        ++signaturesPending;
                        decodedPending.erase(decodedPending.begin(), decodedPending.begin() + pos + literalBodyLength);
                        pos = 0;
                        if (!readPacketHeader(decodedPending, pos, tag, literalBodyLength, static_cast<std::size_t>(-1), &isPartial))
                        {
                            return decodedPending.size() > 512 ? INVALID_DATA : NO_ERROR;
                        }
                    }
                    if (tag != PGP_TAG_LITERAL_DATA || (signaturesPending > 0 && !lastOnePassSignature))
                    {
                        return INVALID_DATA;
                    }
                    const unsigned char first = decodedPending[0];
                    literalIndeterminate = (first & 0xC0) == 0x80 && (first & 0x03) == 3;
                    if (lastOnePassSignature && literalIndeterminate)
                    {
                        return NOT_IMPLEMENTED;
                    }
                    if (isPartial)
                    {
                        literalPartial = true;
                        literalIndeterminate = true;
                        literalChunkRemaining = literalBodyLength; // the header carried the FIRST chunk's length only.
                        literalFinalChunk = false;
                        literalRawPending.assign(decodedPending.begin() + pos, decodedPending.end());
                        decodedPending.resize(pos);
                        if (!dechunkPartialBody(literalRawPending, literalChunkRemaining, literalFinalChunk, decodedPending))
                        {
                            return INVALID_DATA;
                        }
                    }
                    literalHeaderParsed = true;
                    literalHeaderEnd = pos;
                }
                if (!literalPrefixParsed)
                {
                    if (decodedPending.size() < literalHeaderEnd + 2)
                    {
                        return NO_ERROR;
                    }
                    const std::size_t prefixLength = 2 + static_cast<std::size_t>(decodedPending[literalHeaderEnd + 1]) + 4;
                    if (!literalIndeterminate && literalBodyLength < prefixLength)
                    {
                        return INVALID_DATA;
                    }
                    if (decodedPending.size() < literalHeaderEnd + prefixLength)
                    {
                        return NO_ERROR;
                    }
                    contentRemaining = literalIndeterminate ? 0 : literalBodyLength - prefixLength;
                    decodedPending.erase(decodedPending.begin(), decodedPending.begin() + literalHeaderEnd + prefixLength);
                    literalPrefixParsed = true;
                }
                if (!lastOnePassSignature && !literalIndeterminate && decodedPending.size() > contentRemaining)
                {
                    return INVALID_DATA;
                }
                const std::size_t contentSize = literalIndeterminate ? decodedPending.size() : std::min(decodedPending.size(), contentRemaining);
                if (contentSize > 0)
                {
                    if (!writeFileExact(outputFileHandle, decodedPending.data(), static_cast<DWORD>(contentSize)))
                    {
                        return FILE_IO_ERROR;
                    }
                    processedBytes += contentSize;
                    if (!literalIndeterminate)
                    {
                        contentRemaining -= contentSize;
                    }
                    decodedPending.erase(decodedPending.begin(), decodedPending.begin() + contentSize);
                    if (onProgress)
                    {
                        const unsigned long long total = literalIndeterminate ? 0 : processedBytes + contentRemaining;
                        const double percentage = total > 0 ? (static_cast<double>(processedBytes) / static_cast<double>(total)) * 100.0 : 0.0;
                        if (!onProgress(processedBytes, total, percentage, progressUserData))
                        {
                            return OPERATION_CANCELLED;
                        }
                    }
                }
                // Dechunking leaves bytes after the final literal chunk in literalRawPending.
                // Move them only after writing the literal bytes, so signature bytes never
                // reach the plaintext output even when both packets arrive in one drain.
                const bool literalComplete = literalPartial
                    ? literalFinalChunk && literalChunkRemaining == 0
                    : contentRemaining == 0;
                if (lastOnePassSignature && literalComplete && !literalRawPending.empty())
                {
                    decodedPending.insert(decodedPending.end(), literalRawPending.begin(), literalRawPending.end());
                    literalRawPending.clear();
                }
                while (lastOnePassSignature && literalComplete && !decodedPending.empty())
                {
                    if (signaturesPending == 0)
                    {
                        return INVALID_DATA;
                    }
                    if (!signatureHeaderParsed)
                    {
                        std::size_t pos = 0;
                        unsigned char tag = 0;
                        bool isPartial = false;
                        if (!readPacketHeader(decodedPending, pos, tag, signatureRemaining, static_cast<std::size_t>(-1), &isPartial))
                        {
                            return decodedPending.size() > 512 ? INVALID_DATA : NO_ERROR;
                        }
                        if (tag != PGP_TAG_SIGNATURE || isPartial || signatureRemaining == 0 ||
                            ((decodedPending[0] & 0xC0) == 0x80 && (decodedPending[0] & 0x03) == 3))
                        {
                            return INVALID_DATA;
                        }
                        decodedPending.erase(decodedPending.begin(), decodedPending.begin() + pos);
                        signatureHeaderParsed = true;
                    }
                    const std::size_t take = std::min(decodedPending.size(), signatureRemaining);
                    signatureRemaining -= take;
                    decodedPending.erase(decodedPending.begin(), decodedPending.begin() + take);
                    if (signatureRemaining == 0)
                    {
                        signatureHeaderParsed = false;
                        --signaturesPending;
                    }
                }
                return NO_ERROR;
            };

            // Feeds the Compressed Data packet's body to whichever decoder `algorithm` selected.
            // The partial-body-length variants differ only in where the body ENDS and in having to
            // step over a chunk length header now and then -- what is done with each run of body
            // octets (ZIP/ZLIB straight into the inflator, BZip2 into the accumulator, algorithm 0
            // verbatim into decodedQueue) is unchanged and applies identically either way, because
            // ensureInnerChunk/innerChunkRemaining guarantee takeNow never spans a chunk header.
            while (innerPartial ? !(innerFinalChunk && innerChunkRemaining == 0) : (compressedRemaining > 0))
            {
                if (!ensureInnerChunk())
                {
                    return INVALID_DATA;
                }
                if (!ensurePending(1))
                {
                    return INVALID_DATA;
                }
                const std::size_t available = pending.size() - pendingPos;
                const std::size_t bodyRemaining = innerPartial ? innerChunkRemaining : compressedRemaining;
                const std::size_t takeNow = std::min<std::size_t>(std::min<std::size_t>(available, bodyRemaining), 4096);
                if (algorithm == 3)
                {
                    bzip2CompressedAccumulator.insert(bzip2CompressedAccumulator.end(), pending.begin() + pendingPos, pending.begin() + pendingPos + takeNow);
                }
                else
                {
                    try
                    {
                        inflator->Put(&pending[pendingPos], takeNow);
                    }
                    catch (const CryptoPP::Exception&)
                    {
                        return INVALID_DATA;
                    }
                }
                consumeForHash(takeNow);
                if (innerPartial)
                {
                    innerChunkRemaining -= takeNow;
                }
                else
                {
                    compressedRemaining -= takeNow;
                }
                if (algorithm != 3)
                {
                    const int status = drainDecoded();
                    if (status != NO_ERROR)
                    {
                        return status;
                    }
                }
                if (pendingPos > PGP_FILE_CHUNK_SIZE)
                {
                    pending.erase(pending.begin(), pending.begin() + pendingPos);
                    pendingPos = 0;
                }
            }
            if (algorithm == 3)
            {
                std::vector<unsigned char> bzip2Decompressed;
                if (!bzip2DecompressBuffer(bzip2CompressedAccumulator, bzip2Decompressed))
                {
                    return INVALID_DATA;
                }
                bzip2CompressedAccumulator.clear();
                bzip2CompressedAccumulator.shrink_to_fit();
                std::size_t bzOffset = 0;
                const std::size_t bzChunkSize = 65536;
                do
                {
                    const std::size_t take = std::min<std::size_t>(bzChunkSize, bzip2Decompressed.size() - bzOffset);
                    if (take > 0)
                    {
                        decodedQueue->Put(&bzip2Decompressed[bzOffset], take);
                        bzOffset += take;
                    }
                    const int status = drainDecoded();
                    if (status != NO_ERROR)
                    {
                        return status;
                    }
                } while (bzOffset < bzip2Decompressed.size());
                if (!literalPrefixParsed || (!literalIndeterminate && contentRemaining != 0))
                {
                    return INVALID_DATA;
                }
            }
            else
            {
                try
                {
                    inflator->MessageEnd();
                }
                catch (const CryptoPP::Exception&)
                {
                    return INVALID_DATA;
                }
                const int status = drainDecoded();
                if (status != NO_ERROR || !literalPrefixParsed || (!literalIndeterminate && contentRemaining != 0))
                {
                    return status != NO_ERROR ? status : INVALID_DATA;
                }
            }
            if (signaturesPending != 0)
            {
                return INVALID_DATA;
            }
            // A partial-body-length literal packet must have ended on its terminating chunk with
            // every framed octet accounted for -- otherwise the message was truncated. Checked once
            // here rather than inside each branch above, since it holds for all four compression
            // algorithms alike (the framing being checked lives in the decompressed stream, not in
            // whatever encoding delivered it).
            if (literalPartial && (!literalFinalChunk || literalChunkRemaining != 0 || !literalRawPending.empty()))
            {
                return INVALID_DATA;
            }
        }
        else if (innerTag == PGP_TAG_LITERAL_DATA)
        {
            if (!ensurePending(2))
            {
                return INVALID_DATA;
            }
            const unsigned char filenameLength = pending[pendingPos + 1];
            const std::size_t literalHeaderTotal = 2 + static_cast<std::size_t>(filenameLength) + 4;
            if (!innerPrefixFitsInChunk(literalHeaderTotal))
            {
                return INVALID_DATA;
            }
            consumeForHash(2);
            if (filenameLength > 0)
            {
                if (!ensurePending(filenameLength))
                {
                    return INVALID_DATA;
                }
                consumeForHash(filenameLength);
            }
            if (!ensurePending(4))
            {
                return INVALID_DATA;
            }
            consumeForHash(4);
            if (innerBodyLength < literalHeaderTotal)
            {
                return INVALID_DATA;
            }
            // A partial-body-length literal announces no total size, so there is nothing to count
            // down and nothing to report a percentage against (same as the old-format
            // indeterminate case the compressed branch above already handles): the content simply
            // runs until the terminating chunk is exhausted.
            std::size_t contentRemaining = innerPartial ? 0 : (innerBodyLength - literalHeaderTotal);
            if (innerPartial)
            {
                innerChunkRemaining -= literalHeaderTotal;
            }
            const unsigned long long totalContentBytes = innerPartial ? 0 : static_cast<unsigned long long>(contentRemaining);
            unsigned long long processedBytes = 0;
            while (innerPartial ? !(innerFinalChunk && innerChunkRemaining == 0) : (contentRemaining > 0))
            {
                if (!ensureInnerChunk())
                {
                    return INVALID_DATA;
                }
                if (!ensurePending(1))
                {
                    return INVALID_DATA;
                }
                const std::size_t available = pending.size() - pendingPos;
                const std::size_t bodyRemaining = innerPartial ? innerChunkRemaining : contentRemaining;
                const std::size_t wantBytes = (bodyRemaining < PGP_FILE_CHUNK_SIZE) ? bodyRemaining : PGP_FILE_CHUNK_SIZE;
                const std::size_t takeNow = (available < wantBytes) ? available : wantBytes;
                if (!writeFileExact(outputFileHandle, &pending[pendingPos], static_cast<DWORD>(takeNow)))
                {
                    return FILE_IO_ERROR;
                }
                consumeForHash(takeNow);
                if (innerPartial)
                {
                    innerChunkRemaining -= takeNow;
                }
                else
                {
                    contentRemaining -= takeNow;
                }
                processedBytes += takeNow;
                if (onProgress)
                {
                    const double percentage = totalContentBytes > 0 ? (static_cast<double>(processedBytes) / static_cast<double>(totalContentBytes)) * 100.0 : 0.0;
                    if (!onProgress(processedBytes, totalContentBytes, percentage, progressUserData))
                    {
                        return OPERATION_CANCELLED;
                    }
                }
                if (pendingPos > PGP_FILE_CHUNK_SIZE)
                {
                    pending.erase(pending.begin(), pending.begin() + pendingPos);
                    pendingPos = 0;
                }
            }
        }
        else
        {
            return NOT_IMPLEMENTED;
        }

        if (useOcb)
        {
            while (ocbHeader[0] == 2 && streamPos < innerLimit)
            {
                const auto probe = std::min<std::size_t>(6, innerLimit - streamPos);
                if (!ensurePending(probe))
                {
                    return INVALID_DATA;
                }
                const std::vector<unsigned char> header(pending.begin() + pendingPos,
                                                        pending.begin() + pendingPos + probe);
                unsigned char tag = 0;
                std::size_t headerLength = 0;
                std::size_t paddingLength = 0;
                if (!readPacketHeader(header, headerLength, tag, paddingLength, innerLimit - streamPos) ||
                    tag != PGP_TAG_PADDING || paddingLength > innerLimit - streamPos - headerLength)
                {
                    return INVALID_DATA;
                }
                consumeForHash(headerLength);
                while (paddingLength > 0)
                {
                    const auto count = std::min<std::size_t>(paddingLength, PGP_FILE_CHUNK_SIZE);
                    if (!ensurePending(count))
                    {
                        return INVALID_DATA;
                    }
                    consumeForHash(count);
                    paddingLength -= count;
                    if (pendingPos > PGP_FILE_CHUNK_SIZE)
                    {
                        pending.erase(pending.begin(), pending.begin() + pendingPos);
                        pendingPos = 0;
                    }
                }
            }
            std::array<unsigned char, PGP_OCB_TAG_SIZE> finalTag{};
            std::array<unsigned char, PGP_OCB_TAG_SIZE> scratch{};
            if (streamPos != innerLimit || cipherRemaining != finalTag.size() ||
                !readCipherExact(finalTag.data(), finalTag.size()) ||
                !processOcbChunk(ocb.get(), cipher, false, ocbHeader.data(), packetKey, index,
                                 innerLimit, true, finalTag.data(), 0, scratch.data()))
            {
                return INVALID_DATA;
            }
            return NO_ERROR;
        }

        if (!ensurePending(22))
        {
            return INVALID_DATA;
        }
        const unsigned char marker0 = pending[pendingPos];
        const unsigned char marker1 = pending[pendingPos + 1];
        unsigned char storedMdc[20];
        std::memcpy(storedMdc, &pending[pendingPos + 2], 20);
        consumeForHash(22);

        if (marker0 != 0xD3 || marker1 != 0x14)
        {
            return INVALID_DATA;
        }
        unsigned char computedMdc[20];
        mdc.Final(computedMdc);
        if (std::memcmp(computedMdc, storedMdc, 20) != 0)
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

// ================================================================================================
// Peer/recipient public key block parsing -- shared by ImportPeerPublicKey (wants both the master
// verify key and the encryption subkey) and ImportAdditionalRecipientPublicKey (wants only the
// encryption subkey). Each key packet's own algorithm octet is detected independently (RSA, or
// EdDSA/ECDH), so a single armored/binary block's master and subkey may even use different
// algorithm families in principle, though this engine and GnuPG's own "ed25519" identities always
// keep both in the same family.
// ================================================================================================

// PgpPeerUserId/PgpPeerSubkey (multi-UID/multi-subkey peer support) are declared up near
// CPgpEngine::Impl, not here -- Impl itself holds std::vector<PgpPeerUserId>/std::vector<PgpPeerSubkey>
// members, which requires their complete type before Impl's own definition.

struct ParsedPeerPublicKeyBlock
{
    std::shared_ptr<const PgpEcdsaPublicKey> masterEcdsa;
    std::vector<unsigned char> masterBody;
    std::vector<PgpEncryptionRecipient> adsks;
    bool haveMaster;
    PgpKeyAlgorithm masterAlgorithm;
    CryptoPP::RSA::PublicKey masterRsaKey;
    unsigned char masterEd25519Key[32];
    unsigned char masterKeyId[8];
    unsigned char masterFingerprint[20];

    std::shared_ptr<const PgpPrimeEcdhPublicKey> ecdhKey;
    bool haveSubkey;
    PgpKeyAlgorithm subkeyAlgorithm;
    CryptoPP::RSA::PublicKey subkeyRsaKey;
    unsigned char subkeyX25519Key[32];
    unsigned char subkeyKeyId[8];
    unsigned char subkeyFingerprint[20];

    // Every UID/subkey packet seen (multi-UID/multi-subkey support) -- the single-valued fields
    // above are populated FROM these, by "first UID" and the "which subkey do we pick" rule
    // respectively, once the whole block has been walked (see parsePeerPublicKeyBlock below).
    std::vector<PgpPeerUserId> userIds;
    std::vector<PgpPeerSubkey> subkeys;

    ParsedPeerPublicKeyBlock() : haveMaster(false), masterAlgorithm(PGP_KEY_ALGORITHM_RSA), haveSubkey(false), subkeyAlgorithm(PGP_KEY_ALGORITHM_RSA)
    {
        std::memset(masterEd25519Key, 0, 32);
        std::memset(masterKeyId, 0, 8);
        std::memset(masterFingerprint, 0, 20);
        std::memset(subkeyX25519Key, 0, 32);
        std::memset(subkeyKeyId, 0, 8);
        std::memset(subkeyFingerprint, 0, 20);
    }
};
// -----------------------------------------------------------------------------

bool decodeKeyBlockToBinary(const unsigned char* keyBlockBuffer, const int keyBlockBufferSize, std::vector<unsigned char>& binary)
{
    try
    {
        if (keyBlockBufferSize >= 5 && std::memcmp(keyBlockBuffer, "-----", 5) == 0)
        {
            const std::string armored(reinterpret_cast<const char*>(keyBlockBuffer), static_cast<std::size_t>(keyBlockBufferSize));
            std::string blockType;
            return armorDecode(armored, blockType, binary);
        }
        binary.assign(keyBlockBuffer, keyBlockBuffer + keyBlockBufferSize);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Minimal self-contained scan of a v4 signature packet body's HASHED subpacket area, extracting
// just the signatureType octet plus (when present) the type-27 key-flags and type-9 key-expiration
// subpackets -- everything parsePeerPublicKeyBlock below needs to track UID/subkey revocation and
// per-subkey usage/expiration for a peer. Deliberately NOT reusing the fuller
// inspectSignaturePacketBody/PgpInspectedSignature machinery further down this file (it is defined
// textually AFTER parsePeerPublicKeyBlock, which would need a forward declaration) -- RFC 4880
// 5.2.3.1's subpacket length encoding is small enough to inline directly here.
bool scanSignatureHashedSubpackets(const std::vector<unsigned char>& body, unsigned char& signatureTypeOut, bool& haveKeyFlagsOut, unsigned char& keyFlagsOut, bool& haveExpirationOut, std::uint32_t& expirationSecondsOut, bool* additionalDecryptionOut = nullptr)
{
    try
    {
        signatureTypeOut = 0;
        haveKeyFlagsOut = false;
        keyFlagsOut = 0;
        haveExpirationOut = false;
        expirationSecondsOut = 0;

        if (body.size() < 6 || body[0] != 4)
        {
            return false;
        }
        signatureTypeOut = body[1];
        const std::size_t hashedLength = readBigEndian16(body, 4);
        std::size_t pos = 6;
        const std::size_t end = pos + hashedLength;
        if (end > body.size())
        {
            return false;
        }

        while (pos < end)
        {
            std::size_t subpacketLength = 0;
            const unsigned char first = body[pos];
            if (first < 192)
            {
                subpacketLength = first;
                pos += 1;
            }
            else if (first < 255)
            {
                if (pos + 1 >= end)
                {
                    break;
                }
                subpacketLength = ((static_cast<std::size_t>(first) - 192) << 8) + static_cast<std::size_t>(body[pos + 1]) + 192;
                pos += 2;
            }
            else
            {
                if (pos + 4 >= end)
                {
                    break;
                }
                subpacketLength = (static_cast<std::size_t>(body[pos + 1]) << 24) | (static_cast<std::size_t>(body[pos + 2]) << 16) |
                                   (static_cast<std::size_t>(body[pos + 3]) << 8) | static_cast<std::size_t>(body[pos + 4]);
                pos += 5;
            }
            if (subpacketLength == 0 || pos + subpacketLength > end)
            {
                break;
            }
            const unsigned char subpacketType = body[pos] & 0x7F; // strip the "critical" high bit
            const std::size_t subBodyBegin = pos + 1;
            const std::size_t subBodyLength = subpacketLength - 1;

            if (subpacketType == 27 && subBodyLength >= 1)
            {
                haveKeyFlagsOut = true;
                keyFlagsOut = body[subBodyBegin];
                if (additionalDecryptionOut != nullptr && signatureTypeOut == 0x18 &&
                    subBodyLength >= 2 && (body[subBodyBegin + 1] & 0x04) != 0)
                {
                    *additionalDecryptionOut = true;
                }
            }
            else if (subpacketType == 9 && subBodyLength >= 4)
            {
                haveExpirationOut = true;
                expirationSecondsOut = (static_cast<std::uint32_t>(body[subBodyBegin]) << 24) |
                                        (static_cast<std::uint32_t>(body[subBodyBegin + 1]) << 16) |
                                        (static_cast<std::uint32_t>(body[subBodyBegin + 2]) << 8) |
                                        static_cast<std::uint32_t>(body[subBodyBegin + 3]);
            }
            pos += subpacketLength;
        }
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Which of a peer's parsed subkeys to use for encryption (RFC 4880 doesn't mandate a single rule;
// this matches real gpg's own preference in spirit): the newest-creationTime entry that is not
// revoked, not expired, and whose key flags (when known) include Encrypt (0x0C) -- or, if no
// candidate carries key-flags information at all, the newest non-revoked non-expired entry
// regardless of flags (tolerates producers that omit the subpacket). Returns nullptr if none qualify.
const PgpPeerSubkey* chooseBestPeerEncryptionSubkey(const std::vector<PgpPeerSubkey>& subkeys)
{
    const std::uint32_t now = static_cast<std::uint32_t>(std::time(nullptr));
    const PgpPeerSubkey* bestWithFlags = nullptr;
    const PgpPeerSubkey* bestAny = nullptr;

    for (std::size_t i = 0; i < subkeys.size(); ++i)
    {
        const PgpPeerSubkey& candidate = subkeys[i];
        if (candidate.isRevoked || candidate.isAdsk || candidate.ecdsaKey)
        {
            continue;
        }
        const bool expired = candidate.haveExpiration && candidate.expirationSeconds > 0 &&
                              (candidate.creationTime + candidate.expirationSeconds) <= now;
        if (expired)
        {
            continue;
        }
        if (bestAny == nullptr || candidate.creationTime > bestAny->creationTime)
        {
            bestAny = &candidate;
        }
        if (candidate.haveKeyFlags && (candidate.keyFlags & 0x0C) != 0)
        {
            if (bestWithFlags == nullptr || candidate.creationTime > bestWithFlags->creationTime)
            {
                bestWithFlags = &candidate;
            }
        }
    }
    return (bestWithFlags != nullptr) ? bestWithFlags : bestAny;
}
// -----------------------------------------------------------------------------

bool verifyPeerKeySignature(const ParsedPeerPublicKeyBlock& owner, const std::vector<unsigned char>& document, const std::vector<unsigned char>& signature)
{
    bool valid = false;
    if (owner.masterEcdsa)
    {
        return verifyEcdsaDocument(*owner.masterEcdsa, document, signature, &valid) && valid;
    }
    const bool checked = owner.masterAlgorithm == PGP_KEY_ALGORITHM_RSA
        ? verifySignaturePacket(owner.masterRsaKey, document, signature, &valid)
        : verifyEd25519SignaturePacket(owner.masterEd25519Key, document, signature, &valid);
    return checked && valid;
}
// -----------------------------------------------------------------------------

bool verifyPeerSubkeySignature(const ParsedPeerPublicKeyBlock& owner, const PgpPeerSubkey& subkey, const std::vector<unsigned char>& signature)
{
    return verifyPeerKeySignature(owner, buildSubkeyBindingDocument(owner.masterBody, subkey.publicBody), signature);
}
// -----------------------------------------------------------------------------

PgpEncryptionRecipient makeSubkeyRecipient(const PgpPeerSubkey& subkey)
{
    PgpEncryptionRecipient recipient;
    recipient.algorithm = subkey.algorithm;
    recipient.ecdhKey = subkey.ecdhKey;
    if (subkey.algorithm == PGP_KEY_ALGORITHM_RSA)
    {
        recipient.rsaPublicKey = subkey.rsaKey;
        std::memcpy(recipient.rsaKeyId, subkey.keyId, 8);
        std::memcpy(recipient.rsaFingerprint, subkey.fingerprint, 20);
    }
    else
    {
        std::memcpy(recipient.x25519PublicKey, subkey.x25519Key, 32);
        std::memcpy(recipient.x25519KeyId, subkey.keyId, 8);
        std::memcpy(recipient.x25519Fingerprint, subkey.fingerprint, 20);
    }
    return recipient;
}
// -----------------------------------------------------------------------------

bool readSignatureSubpacketLength(const std::vector<unsigned char>& data, std::size_t& pos, std::size_t end, std::size_t& lengthOut);

bool verifyPrimeCrossCertification(const ParsedPeerPublicKeyBlock& owner, const PgpPeerSubkey& subkey)
{
    try
    {
        const auto& binding = subkey.binding;
        std::size_t pos = 0;
        std::size_t length = 0;
        unsigned char tag = 0;
        if (!readPacketHeader(binding, pos, tag, length) || tag != PGP_TAG_SIGNATURE ||
            length != binding.size() - pos || length < 6 || binding[pos] != 4)
        {
            return false;
        }
        pos += 4;
        const auto document = buildSubkeyBindingDocument(owner.masterBody, subkey.publicBody);
        for (int section = 0; section < 2; ++section)
        {
            if (binding.size() - pos < 2)
            {
                return false;
            }
            const auto sectionSize = readBigEndian16(binding, pos);
            pos += 2;
            if (sectionSize > binding.size() - pos)
            {
                return false;
            }
            const auto end = pos + sectionSize;
            while (pos < end)
            {
                std::size_t size = 0;
                if (!readSignatureSubpacketLength(binding, pos, end, size) || size == 0 || size > end - pos)
                {
                    return false;
                }
                if (size > 3 && (binding[pos] & 0x7F) == 32 && binding[pos + 1] == 4 && binding[pos + 2] == 0x19)
                {
                    const auto signature = writePacket(PGP_TAG_SIGNATURE, {binding.begin() + pos + 1, binding.begin() + pos + size});
                    bool valid = false;
                    if (verifyEcdsaDocument(*subkey.ecdsaKey, document, signature, &valid) && valid)
                    {
                        return true;
                    }
                }
                pos += size;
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

bool parsePeerPublicKeyBlock(const std::vector<unsigned char>& binary, ParsedPeerPublicKeyBlock& out)
{
    try
    {
        enum OwnerKind { OWNER_NONE, OWNER_MASTER, OWNER_UID, OWNER_SUBKEY };
        OwnerKind currentOwnerKind = OWNER_NONE;
        std::size_t currentOwnerIndex = 0;

        std::size_t pos = 0;
        while (pos < binary.size())
        {
            const auto packetStart = pos;
            unsigned char tag = 0;
            std::size_t bodyLength = 0;
            if (!readPacketHeader(binary, pos, tag, bodyLength) || pos + bodyLength > binary.size())
            {
                break;
            }
            const std::vector<unsigned char> body(binary.begin() + pos, binary.begin() + pos + bodyLength);
            pos += bodyLength;

            if (tag == PGP_TAG_PUBLIC_KEY)
            {
                // A second tag-6 in the same block genuinely starts a different key -- "first
                // master wins" stays correct here (unlike PGP_TAG_PUBLIC_SUBKEY below, which now
                // collects every subkey instead of only the first).
                if (out.haveMaster || body.size() < 6)
                {
                    currentOwnerKind = OWNER_NONE;
                    continue;
                }
                const unsigned char algo = body[5];
                if (algo == PGP_ALGO_RSA)
                {
                    CryptoPP::Integer n;
                    CryptoPP::Integer e;
                    unsigned char keyId[8];
                    if (!parseRsaPublicKeyPacketBody(body, n, e, keyId))
                    {
                        currentOwnerKind = OWNER_NONE;
                        continue;
                    }
                    CryptoPP::RSA::PublicKey key;
                    key.Initialize(n, e);
                    out.masterAlgorithm = PGP_KEY_ALGORITHM_RSA;
                    out.masterRsaKey = key;
                    std::memcpy(out.masterKeyId, keyId, 8);
                    out.haveMaster = true;
                }
                else if (algo == PGP_ALGO_ECDSA)
                {
                    out.masterEcdsa = parsePrimeEcPoint(body, PGP_ALGO_ECDSA);
                    if (!out.masterEcdsa)
                    {
                        return false;
                    }
                    out.masterAlgorithm = PGP_KEY_ALGORITHM_PRIME_EC;
                    out.haveMaster = true;
                }
                else if (algo == PGP_ALGO_EDDSA)
                {
                    unsigned char point[32];
                    unsigned char keyId[8];
                    if (!parseEd25519PublicKeyPacketBody(body, point, keyId))
                    {
                        currentOwnerKind = OWNER_NONE;
                        continue;
                    }
                    out.masterAlgorithm = PGP_KEY_ALGORITHM_ED25519_X25519;
                    std::memcpy(out.masterEd25519Key, point, 32);
                    std::memcpy(out.masterKeyId, keyId, 8);
                    out.haveMaster = true;
                }
                else
                {
                    currentOwnerKind = OWNER_NONE;
                    continue;
                }
                unsigned char masterFingerprintScratch[20];
                unsigned char masterKeyIdScratch[8];
                computeFingerprintAndKeyId(body, masterFingerprintScratch, masterKeyIdScratch);
                std::memcpy(out.masterFingerprint, masterFingerprintScratch, 20);
                std::memcpy(out.masterKeyId, masterKeyIdScratch, 8);
                out.masterBody = body;
                currentOwnerKind = OWNER_MASTER;
            }
            else if (tag == PGP_TAG_PUBLIC_SUBKEY)
            {
                if (body.size() < 6)
                {
                    currentOwnerKind = OWNER_NONE;
                    continue;
                }
                const unsigned char algo = body[5];
                const std::uint32_t creationTime = (static_cast<std::uint32_t>(body[1]) << 24) | (static_cast<std::uint32_t>(body[2]) << 16) |
                                                    (static_cast<std::uint32_t>(body[3]) << 8) | static_cast<std::uint32_t>(body[4]);
                PgpPeerSubkey newSubkey;
                newSubkey.creationTime = creationTime;
                newSubkey.publicBody = body;

                if (algo == PGP_ALGO_RSA)
                {
                    CryptoPP::Integer n;
                    CryptoPP::Integer e;
                    unsigned char keyId[8];
                    if (!parseRsaPublicKeyPacketBody(body, n, e, keyId))
                    {
                        currentOwnerKind = OWNER_NONE;
                        continue;
                    }
                    newSubkey.algorithm = PGP_KEY_ALGORITHM_RSA;
                    newSubkey.rsaKey.Initialize(n, e);
                    std::memcpy(newSubkey.keyId, keyId, 8);
                }
                else if (algo == PGP_ALGO_ECDH)
                {
                    unsigned char point[32]{};
                    unsigned char keyId[8];
                    unsigned char fingerprint[20];
                    if (!parseX25519PublicKeyPacketBody(body, point, keyId, fingerprint))
                    {
                        newSubkey.ecdhKey = parsePrimeEcdhPublicKey(body);
                        if (!newSubkey.ecdhKey)
                        {
                            currentOwnerKind = OWNER_NONE;
                            continue;
                        }
                        computeFingerprintAndKeyId(body, fingerprint, keyId);
                    }
                    newSubkey.algorithm = PGP_KEY_ALGORITHM_ED25519_X25519;
                    std::memcpy(newSubkey.x25519Key, point, 32);
                    std::memcpy(newSubkey.keyId, keyId, 8);
                    std::memcpy(newSubkey.fingerprint, fingerprint, 20);
                }
                else if (algo == PGP_ALGO_ECDSA)
                {
                    newSubkey.ecdsaKey = parsePrimeEcPoint(body, PGP_ALGO_ECDSA);
                    if (!newSubkey.ecdsaKey)
                    {
                        currentOwnerKind = OWNER_NONE;
                        continue;
                    }
                    newSubkey.algorithm = PGP_KEY_ALGORITHM_ED25519_X25519;
                    unsigned char fingerprint[20];
                    computeFingerprintAndKeyId(body, fingerprint, newSubkey.keyId);
                    std::memcpy(newSubkey.fingerprint, fingerprint, sizeof(fingerprint));
                }
                else if (algo == PGP_ALGO_EDDSA)
                {
                    // Peer's Ed25519 (EdDSA) SIGN subkey -- same family enum value as the ECDH/
                    // X25519 branch above (PGP_KEY_ALGORITHM_ED25519_X25519 is coarse), isEd25519
                    // is what actually distinguishes the two for selectPeerVerificationKeyMaterial.
                    unsigned char point[32];
                    unsigned char keyId[8];
                    if (!parseEd25519PublicKeyPacketBody(body, point, keyId))
                    {
                        currentOwnerKind = OWNER_NONE;
                        continue;
                    }
                    newSubkey.algorithm = PGP_KEY_ALGORITHM_ED25519_X25519;
                    newSubkey.isEd25519 = true;
                    std::memcpy(newSubkey.ed25519Key, point, 32);
                    std::memcpy(newSubkey.keyId, keyId, 8);
                }
                else
                {
                    currentOwnerKind = OWNER_NONE;
                    continue;
                }
                if (newSubkey.algorithm == PGP_KEY_ALGORITHM_RSA || newSubkey.isEd25519)
                {
                    unsigned char fingerprintScratch[20];
                    unsigned char keyIdScratch[8];
                    computeFingerprintAndKeyId(body, fingerprintScratch, keyIdScratch);
                    std::memcpy(newSubkey.fingerprint, fingerprintScratch, 20);
                }
                out.subkeys.push_back(newSubkey);
                currentOwnerKind = OWNER_SUBKEY;
                currentOwnerIndex = out.subkeys.size() - 1;
                // out.haveSubkey (the legacy single-valued flag) is deliberately NOT set here --
                // it's decided once, after the whole block is walked, by the "which subkey do we
                // pick" rule below (a subkey seen here might end up revoked/expired and excluded).
            }
            else if (tag == PGP_TAG_USER_ID)
            {
                PgpPeerUserId newUid;
                newUid.uidText.assign(body.begin(), body.end());
                out.userIds.push_back(newUid);
                currentOwnerKind = OWNER_UID;
                currentOwnerIndex = out.userIds.size() - 1;
            }
            else if (tag == PGP_TAG_SIGNATURE)
            {
                unsigned char signatureType = 0;
                bool haveKeyFlags = false;
                unsigned char keyFlags = 0;
                bool haveExpiration = false;
                std::uint32_t expirationSeconds = 0;
                bool isAdsk = false;
                if (!scanSignatureHashedSubpackets(body, signatureType, haveKeyFlags, keyFlags, haveExpiration, expirationSeconds,
                                                    &isAdsk))
                {
                    continue;
                }

                if (isAdsk && currentOwnerKind != OWNER_SUBKEY)
                {
                    return false;
                }
                if (signatureType == 0x30 && currentOwnerKind == OWNER_UID && currentOwnerIndex < out.userIds.size())
                {
                    auto& uid = out.userIds[currentOwnerIndex];
                    const std::vector<unsigned char> signature(binary.begin() + packetStart, binary.begin() + pos);
                    const auto document = buildUserIdCertificationDocument(out.masterBody, {uid.uidText.begin(), uid.uidText.end()});
                    // A third party can revoke its own certification, but only the owner can revoke the UID.
                    uid.isRevoked = uid.isRevoked || verifyPeerKeySignature(out, document, signature);
                }
                else if (currentOwnerKind == OWNER_SUBKEY && currentOwnerIndex < out.subkeys.size())
                {
                    auto& subkey = out.subkeys[currentOwnerIndex];
                    if (signatureType == 0x28)
                    {
                        subkey.isRevoked = true;
                        subkey.revocation.assign(binary.begin() + packetStart, binary.begin() + pos);
                    }
                    else if (signatureType == 0x18 && (isAdsk || !subkey.isAdsk))
                    {
                        subkey.isAdsk = isAdsk;
                        subkey.binding.assign(binary.begin() + packetStart, binary.begin() + pos);
                        if (haveKeyFlags)
                        {
                            out.subkeys[currentOwnerIndex].haveKeyFlags = true;
                            out.subkeys[currentOwnerIndex].keyFlags = keyFlags;
                        }
                        if (haveExpiration)
                        {
                            out.subkeys[currentOwnerIndex].haveExpiration = true;
                            out.subkeys[currentOwnerIndex].expirationSeconds = expirationSeconds;
                        }
                    }
                }
                // signature types targeting OWNER_MASTER/OWNER_NONE (direct-key sigs, primary-key
                // revocations) are intentionally not tracked here -- out of scope for the peer
                // multi-UID/multi-subkey fix; see this function's own header comment.
            }
        }

        if (!out.haveMaster)
        {
            return false;
        }

        std::erase_if(out.subkeys, [&](const auto& subkey)
        {
            return ((subkey.ecdsaKey && (!subkey.haveKeyFlags || (subkey.keyFlags & 0x02) == 0 ||
                    !verifyPrimeCrossCertification(out, subkey))) ||
                    (subkey.ecdhKey && !subkey.isAdsk && (!subkey.haveKeyFlags || (subkey.keyFlags & 0x0C) == 0))) ||
                ((subkey.ecdsaKey || (subkey.ecdhKey && !subkey.isAdsk)) &&
                 !verifyPeerSubkeySignature(out, subkey, subkey.binding));
        });

        for (const auto& subkey : out.subkeys)
        {
            if (!subkey.isAdsk)
            {
                continue;
            }
            if (subkey.isEd25519 || subkey.ecdsaKey || !verifyPeerSubkeySignature(out, subkey, subkey.binding) ||
                (subkey.isRevoked && !verifyPeerSubkeySignature(out, subkey, subkey.revocation)))
            {
                return false;
            }
            const auto now = static_cast<std::uint64_t>(std::time(nullptr));
            if (!subkey.isRevoked && (subkey.expirationSeconds == 0 ||
                static_cast<std::uint64_t>(subkey.creationTime) + subkey.expirationSeconds > now))
            {
                out.adsks.push_back(makeSubkeyRecipient(subkey));
            }
        }

        // Legacy single-valued subkey fields, populated from the "which subkey do we pick" rule
        // over everything collected above -- keeps ImportPeerPublicKey/
        // ImportAdditionalRecipientPublicKey correct and unmodified.
        const PgpPeerSubkey* chosen = chooseBestPeerEncryptionSubkey(out.subkeys);
        if (chosen != nullptr)
        {
            out.subkeyAlgorithm = chosen->algorithm;
            out.ecdhKey = chosen->ecdhKey;
            out.subkeyRsaKey = chosen->rsaKey;
            std::memcpy(out.subkeyX25519Key, chosen->x25519Key, 32);
            std::memcpy(out.subkeyKeyId, chosen->keyId, 8);
            std::memcpy(out.subkeyFingerprint, chosen->fingerprint, 20);
            out.haveSubkey = true;
        }
        // No usable subkey found (e.g. a bare master-key-only block, or every subkey revoked/
        // expired) -- mirror the pre-multi-recipient/pre-ECC behavior of falling back to
        // encrypting to the master key itself, but only when the master is RSA (an Ed25519 master
        // key cannot encrypt -- RFC 4880 key flags reserve that to Encrypt-flagged keys, i.e. an
        // X25519 subkey, which by construction never doubles as a signing master here).
        else if (out.masterAlgorithm == PGP_KEY_ALGORITHM_RSA)
        {
            out.subkeyAlgorithm = PGP_KEY_ALGORITHM_RSA;
            out.subkeyRsaKey = out.masterRsaKey;
            std::memcpy(out.subkeyKeyId, out.masterKeyId, 8);
            out.haveSubkey = true;
        }
        else
        {
            out.haveSubkey = false;
        }
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// ================================================================================================
// Read-only message inspection -- the shared machinery behind CPgpEngine's IsPublicKeyEncrypted/
// IsPasswordEncrypted/IsIntegrityProtected/GetCompression/ListEncryptionKeyIds/ListSigningKeyIds/
// ListSignatures methods (see PgpEngine.h for what each of them promises). ONE packet walker feeds
// all seven, and it is deliberately built on the same readPacketHeader/reassemblePartialBodyLengths
// primitives every other reader in this file uses rather than a second, simpler parser of its own:
// a naive walker would silently mis-handle old-format headers, indeterminate lengths and
// partial-body-length framing that the real readers already cope with, and would then disagree with
// DecryptBuffer/DecryptFile about the very same bytes.
//
// Nothing here decrypts or verifies anything -- the encrypted-data packets (SEIP/AEAD/SED) are
// noted and then stepped over, never opened.
// ================================================================================================

struct PgpInspectedSignature
{
    bool haveIssuerKeyId;
    unsigned char issuerKeyId[8];
    unsigned char signatureType;
    unsigned char hashAlgorithm;

    PgpInspectedSignature() : haveIssuerKeyId(false), signatureType(0), hashAlgorithm(0)
    {
        std::memset(issuerKeyId, 0, 8);
    }
};
// -----------------------------------------------------------------------------

struct PgpInspectedMessage
{
    bool sawAnyPacket;
    bool hasPkesk;
    bool hasSkesk;
    bool hasIntegrityProtectedData;   // SEIP (tag 18) or AEAD (tag 20).
    bool hasUnprotectedEncryptedData; // SED (tag 9), the obsolete MDC-less packet.
    bool hasCompressedData;
    unsigned char compressionAlgorithm;
    std::vector< std::vector<unsigned char> > recipientKeyIds; // one 8-byte entry per PKESK, in message order.
    std::vector<PgpInspectedSignature> signatures;             // tag 2 and tag 4 packets, in message order.

    PgpInspectedMessage() : sawAnyPacket(false), hasPkesk(false), hasSkesk(false),
                            hasIntegrityProtectedData(false), hasUnprotectedEncryptedData(false),
                            hasCompressedData(false), compressionAlgorithm(0)
    {
    }
};
// -----------------------------------------------------------------------------

// RFC 4880 section 5.2.3.1 signature SUBPACKET length -- deliberately NOT routed through
// decodeNewFormatBodyLength above, because the two encodings differ exactly where it matters: a
// subpacket's two-octet form covers a first octet of 192..254, whereas a packet BODY length
// reserves 224..254 for partial lengths instead. Reusing the body-length decoder here would decode
// every subpacket of length 8384..65535 as a bogus partial chunk.
bool readSignatureSubpacketLength(const std::vector<unsigned char>& data, std::size_t& pos, const std::size_t end, std::size_t& lengthOut)
{
    try
    {
        if (pos >= end)
        {
            return false;
        }
        const unsigned char first = data[pos];
        if (first < 192)
        {
            lengthOut = first;
            pos += 1;
            return true;
        }
        if (first < 255)
        {
            if (pos + 1 >= end)
            {
                return false;
            }
            lengthOut = (static_cast<std::size_t>(first - 192) << 8) + static_cast<std::size_t>(data[pos + 1]) + 192;
            pos += 2;
            return true;
        }
        if (pos + 4 >= end)
        {
            return false;
        }
        lengthOut = (static_cast<std::size_t>(data[pos + 1]) << 24) | (static_cast<std::size_t>(data[pos + 2]) << 16) |
                    (static_cast<std::size_t>(data[pos + 3]) << 8)  |  static_cast<std::size_t>(data[pos + 4]);
        pos += 5;
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Scans one signature subpacket area (data[begin, end), either the hashed or the unhashed one) for
// the issuer's Key ID. An explicit Issuer Key ID subpacket (type 16) wins when present; otherwise
// the Key ID is derived from an Issuer Fingerprint subpacket (type 33), which is where modern
// GnuPG puts the issuer in the HASHED area -- for a v4 fingerprint the Key ID is its low 8 bytes
// (RFC 4880 section 12.2), for the 32-byte v5/v6 fingerprints it is the leading 8 (crypto-refresh).
bool findIssuerKeyIdInSubpackets(const std::vector<unsigned char>& data, const std::size_t begin, const std::size_t end, unsigned char keyIdOut[8])
{
    try
    {
        bool found = false;
        bool foundExplicitIssuerSubpacket = false;
        std::size_t pos = begin;
        while (pos < end)
        {
            std::size_t subpacketLength = 0;
            if (!readSignatureSubpacketLength(data, pos, end, subpacketLength) || subpacketLength == 0 || pos + subpacketLength > end)
            {
                break;
            }
            const unsigned char subpacketType = static_cast<unsigned char>(data[pos] & 0x7F);
            const std::size_t bodyBegin = pos + 1;
            const std::size_t bodyLength = subpacketLength - 1;

            if (subpacketType == 16 && bodyLength == 8 && !foundExplicitIssuerSubpacket)
            {
                std::memcpy(keyIdOut, &data[bodyBegin], 8);
                found = true;
                foundExplicitIssuerSubpacket = true;
            }
            else if (subpacketType == 33 && !found && bodyLength >= 21 && data[bodyBegin] == 4)
            {
                std::memcpy(keyIdOut, &data[bodyBegin + 13], 8);
                found = true;
            }
            else if (subpacketType == 33 && !found && bodyLength >= 33 && (data[bodyBegin] == 5 || data[bodyBegin] == 6))
            {
                std::memcpy(keyIdOut, &data[bodyBegin + 1], 8);
                found = true;
            }

            pos += subpacketLength;
        }
        return found;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Scans one signature subpacket area for the Reason for Revocation subpacket (RFC 4880 5.2.3.23,
// type 29: 1-octet machine-readable reason code followed by an optional UTF-8 human-readable
// text) -- counterpart to buildRevocationReasonSubpacket, which only ever builds one; this is what
// lets GetRevocationReason read back what a Revoke*/RevokeKeyArmored call (or a peer's own
// revocation) already produced.
bool findRevocationReasonInSubpackets(const std::vector<unsigned char>& data, const std::size_t begin, const std::size_t end, unsigned char& reasonCodeOut, std::string& reasonTextOut)
{
    try
    {
        std::size_t pos = begin;
        while (pos < end)
        {
            std::size_t subpacketLength = 0;
            if (!readSignatureSubpacketLength(data, pos, end, subpacketLength) || subpacketLength == 0 || pos + subpacketLength > end)
            {
                break;
            }
            const unsigned char subpacketType = static_cast<unsigned char>(data[pos] & 0x7F);
            const std::size_t bodyBegin = pos + 1;
            const std::size_t bodyLength = subpacketLength - 1;

            if (subpacketType == 29 && bodyLength >= 1)
            {
                reasonCodeOut = data[bodyBegin];
                reasonTextOut.assign(reinterpret_cast<const char*>(data.data() + bodyBegin + 1), bodyLength - 1);
                return true;
            }

            pos += subpacketLength;
        }
        return false;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Packet-framed wrapper over findRevocationReasonInSubpackets above, for call sites holding a full
// tag-2 packet (header+body) -- same relationship findIssuerKeyIdOfSignaturePacket below has to
// findIssuerKeyIdInSubpackets. v4-signature-only (this engine's own format); returns false for a
// v3 signature or one that simply carries no Reason for Revocation subpacket at all.
bool findRevocationReasonInSignaturePacket(const std::vector<unsigned char>& signaturePacketBytes, unsigned char& reasonCodeOut, std::string& reasonTextOut)
{
    try
    {
        std::size_t pos = 0;
        unsigned char tag = 0;
        std::size_t bodyLength = 0;
        if (!readPacketHeader(signaturePacketBytes, pos, tag, bodyLength) || tag != PGP_TAG_SIGNATURE || pos + bodyLength > signaturePacketBytes.size())
        {
            return false;
        }
        if (bodyLength < 6 || signaturePacketBytes[pos] != 4)
        {
            return false;
        }
        std::size_t p = pos + 4;
        const std::size_t hashedLength = readBigEndian16(signaturePacketBytes, p);
        p += 2;
        const std::size_t hashedEnd = p + hashedLength;
        if (hashedEnd > pos + bodyLength)
        {
            return false;
        }
        return findRevocationReasonInSubpackets(signaturePacketBytes, p, hashedEnd, reasonCodeOut, reasonTextOut);
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Version-tolerant, algorithm-agnostic signature-packet reader for inspection only -- unlike
// parseSignaturePacketBody above (which exists to VERIFY, and therefore rejects anything outside
// this engine's own two supported RSA/SHA-256 and EdDSA/SHA-512 combinations), this one reports
// whatever signature type, hash algorithm and issuer a foreign producer wrote, without judging
// them. Returns false for a signature version whose field layout is not known here (anything but
// v3 and v4), so both List* methods skip exactly the same packets and their counts stay in step.
bool inspectSignaturePacketBody(const std::vector<unsigned char>& body, PgpInspectedSignature& out)
{
    try
    {
        if (body.empty())
        {
            return false;
        }

        if (body[0] == 3)
        {
            // v3 (RFC 4880 section 5.2.2): version, hashed-material length (always 5), signature
            // type, 4-octet creation time, 8-octet issuer Key ID, public-key algorithm, hash
            // algorithm -- the issuer sits in the packet itself, with no subpackets involved.
            if (body.size() < 17 || body[1] != 5)
            {
                return false;
            }
            out.signatureType = body[2];
            std::memcpy(out.issuerKeyId, &body[7], 8);
            out.haveIssuerKeyId = true;
            out.hashAlgorithm = body[16];
            return true;
        }

        if (body[0] == 4)
        {
            if (body.size() < 6)
            {
                return false;
            }
            out.signatureType = body[1];
            out.hashAlgorithm = body[3];

            std::size_t pos = 4;
            const std::size_t hashedLength = readBigEndian16(body, pos);
            pos += 2;
            if (pos + hashedLength > body.size())
            {
                return false;
            }
            const std::size_t hashedEnd = pos + hashedLength;
            out.haveIssuerKeyId = findIssuerKeyIdInSubpackets(body, pos, hashedEnd, out.issuerKeyId);
            pos = hashedEnd;

            if (!out.haveIssuerKeyId && pos + 2 <= body.size())
            {
                const std::size_t unhashedLength = readBigEndian16(body, pos);
                pos += 2;
                if (pos + unhashedLength <= body.size())
                {
                    out.haveIssuerKeyId = findIssuerKeyIdInSubpackets(body, pos, pos + unhashedLength, out.issuerKeyId);
                }
            }
            return true;
        }

        return false;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Packet-framed convenience wrapper over inspectSignaturePacketBody's own issuer-key-id
// extraction, for call sites (VerifyBuffer/VerifyClearSignedString/DecryptAndVerify*) holding a
// full tag-2 packet (header+body) rather than a bare body.
bool findIssuerKeyIdOfSignaturePacket(const std::vector<unsigned char>& signaturePacketBytes, unsigned char keyIdOut[8])
{
    try
    {
        std::size_t pos = 0;
        unsigned char tag = 0;
        std::size_t bodyLength = 0;
        if (!readPacketHeader(signaturePacketBytes, pos, tag, bodyLength) || tag != PGP_TAG_SIGNATURE || pos + bodyLength > signaturePacketBytes.size())
        {
            return false;
        }
        const std::vector<unsigned char> body(signaturePacketBytes.begin() + pos, signaturePacketBytes.begin() + pos + bodyLength);
        PgpInspectedSignature inspected;
        if (!inspectSignaturePacketBody(body, inspected) || !inspected.haveIssuerKeyId)
        {
            return false;
        }
        std::memcpy(keyIdOut, inspected.issuerKeyId, 8);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Verify-side counterpart to selectActiveSigningKeyMaterial above -- determines which of the
// peer's public keys (master, or one of the peer's own sign-capable subkeys collected by
// parsePeerPublicKeyBlock) actually produced a given signature packet, by reading its own embedded
// Issuer Key ID/Fingerprint subpacket. Falls back to the peer's master key when the issuer can't be
// read or doesn't match anything known, preserving this engine's pre-multi-subkey verify behavior
// exactly (every pre-existing VerifyBuffer/VerifyClearSignedString/DecryptAndVerify* call site keeps
// working unchanged for a master-signed message). An X25519 (ECDH) peer subkey is never selected
// here even on a keyId match -- it cannot sign, so such a match would indicate a hash collision,
// not a real signer; falling through to the master key is the safer choice.
const PgpEcdsaPublicKey* selectPeerEcdsaKey(const std::vector<unsigned char>& signature, const std::vector<PgpPeerSubkey>& subkeys, const PgpEcdsaPublicKey* primary)
{
    unsigned char issuer[8];
    if (findIssuerKeyIdOfSignaturePacket(signature, issuer))
    {
        for (const auto& subkey : subkeys)
        {
            if (subkey.ecdsaKey && !subkey.isRevoked && std::memcmp(subkey.keyId, issuer, sizeof(issuer)) == 0)
            {
                return subkey.ecdsaKey.get();
            }
        }
    }
    return primary;
}
// -----------------------------------------------------------------------------

void selectPeerVerificationKeyMaterial(const std::vector<unsigned char>& signaturePacketBytes,
                                        const PgpKeyAlgorithm masterAlgorithm, const CryptoPP::RSA::PublicKey& masterRsaKey, const unsigned char masterEd25519Key[32], const unsigned char masterKeyId[8],
                                        const std::vector<PgpPeerSubkey>& peerSubkeys,
                                        PgpKeyAlgorithm& outAlgorithm, CryptoPP::RSA::PublicKey& outRsaKey, unsigned char outEd25519Key[32])
{
    unsigned char issuerKeyId[8];
    if (findIssuerKeyIdOfSignaturePacket(signaturePacketBytes, issuerKeyId) && std::memcmp(issuerKeyId, masterKeyId, 8) != 0)
    {
        for (std::size_t i = 0; i < peerSubkeys.size(); ++i)
        {
            const PgpPeerSubkey& subkey = peerSubkeys[i];
            if (subkey.isAdsk || std::memcmp(subkey.keyId, issuerKeyId, 8) != 0)
            {
                continue;
            }
            if (subkey.algorithm == PGP_KEY_ALGORITHM_RSA)
            {
                outAlgorithm = PGP_KEY_ALGORITHM_RSA;
                outRsaKey = subkey.rsaKey;
                return;
            }
            if (subkey.isEd25519)
            {
                outAlgorithm = PGP_KEY_ALGORITHM_ED25519_X25519;
                std::memcpy(outEd25519Key, subkey.ed25519Key, 32);
                return;
            }
            break;
        }
    }
    outAlgorithm = masterAlgorithm;
    outRsaKey = masterRsaKey;
    std::memcpy(outEd25519Key, masterEd25519Key, 32);
}
// -----------------------------------------------------------------------------

// Decompresses a Compressed Data packet body (algorithm octet already stripped) so the inspection
// walker can keep walking the packets nested inside it. Handles the same four encodings
// DecryptFile/DecryptBuffer read (uncompressed/ZIP/ZLIB/BZip2, RFC 4880 section 9.3); anything
// else simply returns false and the nested packets stay unreported, which is honest rather than
// fatal -- the enclosing Compressed Data packet's own algorithm octet was already recorded.
bool decompressCompressedDataBodyForInspection(const unsigned char compressionAlgorithm, const unsigned char* body, const std::size_t bodySize, std::vector<unsigned char>& out)
{
    try
    {
        if (body == nullptr)
        {
            return false;
        }
        if (compressionAlgorithm == 0)
        {
            out.assign(body, body + bodySize);
            return true;
        }
        if (compressionAlgorithm == 1)
        {
            std::string decompressed;
            CryptoPP::Inflator inflator(new CryptoPP::StringSink(decompressed));
            inflator.Put(body, bodySize);
            inflator.MessageEnd();
            out.assign(decompressed.begin(), decompressed.end());
            return true;
        }
        if (compressionAlgorithm == 2)
        {
            std::string decompressed;
            CryptoPP::ZlibDecompressor inflator(new CryptoPP::StringSink(decompressed));
            inflator.Put(body, bodySize);
            inflator.MessageEnd();
            out.assign(decompressed.begin(), decompressed.end());
            return true;
        }
        if (compressionAlgorithm == 3)
        {
            const std::vector<unsigned char> compressed(body, body + bodySize);
            return bzip2DecompressBuffer(compressed, out);
        }
        return false;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

// Walks data[begin, end) as a sequence of whole OpenPGP packets, recording everything the seven
// inspection methods need. depth bounds the recursion into Compressed Data packets (a hostile or
// simply broken input could otherwise nest them without end); 3 is far beyond anything a real
// producer writes, where the deepest legitimate nesting is compressed -> literal.
void inspectPacketSequence(const std::vector<unsigned char>& data, const std::size_t begin, const std::size_t end, const int depth, PgpInspectedMessage& out)
{
    try
    {
        std::size_t pos = begin;
        while (pos < end)
        {
            unsigned char tag = 0;
            std::size_t bodyLength = 0;
            if (!readPacketHeader(data, pos, tag, bodyLength, end))
            {
                break;
            }
            if (bodyLength > end - pos)
            {
                break;
            }
            const std::size_t bodyBegin = pos;
            const std::size_t bodyEnd = pos + bodyLength;
            out.sawAnyPacket = true;

            if (tag == PGP_TAG_PKESK)
            {
                out.hasPkesk = true;
                if (bodyLength >= 10 && data[bodyBegin] == 3)
                {
                    out.recipientKeyIds.emplace_back(data.begin() + bodyBegin + 1, data.begin() + bodyBegin + 9);
                }
                else if (bodyLength >= 24 && data[bodyBegin] == 6 &&
                         data[bodyBegin + 1] == 21 && data[bodyBegin + 2] == 4)
                {
                    // The low eight octets of a v4 key fingerprint are its Key ID.
                    out.recipientKeyIds.emplace_back(data.begin() + bodyBegin + 15, data.begin() + bodyBegin + 23);
                }
            }
            else if (tag == PGP_TAG_SKESK)
            {
                out.hasSkesk = true;
            }
            else if (tag == PGP_TAG_SEIP || tag == PGP_TAG_AEAD)
            {
                out.hasIntegrityProtectedData = true;
            }
            else if (tag == PGP_TAG_SED)
            {
                out.hasUnprotectedEncryptedData = true;
            }
            else if (tag == PGP_TAG_SIGNATURE)
            {
                const std::vector<unsigned char> body(data.begin() + bodyBegin, data.begin() + bodyEnd);
                PgpInspectedSignature signature;
                if (inspectSignaturePacketBody(body, signature))
                {
                    out.signatures.push_back(signature);
                }
            }
            else if (tag == PGP_TAG_ONE_PASS_SIG)
            {
                // RFC 4880 section 5.4: version, signature type, hash algorithm, public-key
                // algorithm, 8-octet issuer Key ID, "nested" flag. This engine never WRITES one
                // (there is no one-pass signing API), but real GnuPG puts one in front of a
                // signed document, so it is read and reported like any other signature.
                if (bodyLength >= 13 && data[bodyBegin] == 3)
                {
                    PgpInspectedSignature signature;
                    signature.signatureType = data[bodyBegin + 1];
                    signature.hashAlgorithm = data[bodyBegin + 2];
                    std::memcpy(signature.issuerKeyId, &data[bodyBegin + 4], 8);
                    signature.haveIssuerKeyId = true;
                    out.signatures.push_back(signature);
                }
            }
            else if (tag == PGP_TAG_COMPRESSED_DATA)
            {
                if (bodyLength >= 1)
                {
                    if (!out.hasCompressedData)
                    {
                        out.hasCompressedData = true;
                        out.compressionAlgorithm = data[bodyBegin];
                    }
                    if (depth > 0)
                    {
                        std::vector<unsigned char> decompressed;
                        if (decompressCompressedDataBodyForInspection(data[bodyBegin], &data[bodyBegin] + 1, bodyLength - 1, decompressed) && !decompressed.empty())
                        {
                            std::vector<unsigned char> reassembledInner;
                            if (reassemblePartialBodyLengths(decompressed, reassembledInner))
                            {
                                decompressed.swap(reassembledInner);
                            }
                            inspectPacketSequence(decompressed, 0, decompressed.size(), depth - 1, out);
                        }
                    }
                }
            }

            pos = bodyEnd;
        }
    }
    catch (...)
    {
    }
}
// -----------------------------------------------------------------------------

// Turns whatever the caller handed an inspection method into raw OpenPGP packet bytes: raw binary
// straight through, an ASCII-armored block decoded (same auto-detection decodeKeyBlockToBinary
// uses for key blocks), and a clear-signed message reduced to its trailing signature block -- the
// only part of a clear-signed message that IS OpenPGP packets at all, the rest being plain text.
bool decodeInspectionInputToBinary(const unsigned char* inputBuffer, const int inputBufferSize, std::vector<unsigned char>& binary)
{
    try
    {
        if (inputBuffer == nullptr || inputBufferSize <= 0)
        {
            return false;
        }
        if (inputBufferSize >= 5 && std::memcmp(inputBuffer, "-----", 5) == 0)
        {
            const std::string text(reinterpret_cast<const char*>(inputBuffer), static_cast<std::size_t>(inputBufferSize));
            std::string blockType;
            if (text.compare(0, 34, "-----BEGIN PGP SIGNED MESSAGE-----") == 0)
            {
                const std::size_t sigBeginPos = text.find("-----BEGIN PGP SIGNATURE-----");
                if (sigBeginPos == std::string::npos)
                {
                    return false;
                }
                return armorDecode(text.substr(sigBeginPos), blockType, binary);
            }
            return armorDecode(text, blockType, binary);
        }
        binary.assign(inputBuffer, inputBuffer + inputBufferSize);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

bool inspectMessageBuffer(const unsigned char* inputBuffer, const int inputBufferSize, PgpInspectedMessage& out)
{
    try
    {
        std::vector<unsigned char> binary;
        if (!decodeInspectionInputToBinary(inputBuffer, inputBufferSize, binary) || binary.empty())
        {
            return false;
        }

        // Same partial-body-length splice parseAndDecryptMessage performs before parsing, for the
        // same reason: GnuPG frames anything past its own output buffer size that way, and the
        // walker below expects one contiguous body per packet. A no-op for every definite-length
        // or old-format message, which keeps using the original bytes untouched.
        std::vector<unsigned char> reassembled;
        const bool wasReassembled = reassemblePartialBodyLengths(binary, reassembled);
        const std::vector<unsigned char>& message = wasReassembled ? reassembled : binary;

        inspectPacketSequence(message, 0, message.size(), 3, out);
        return out.sawAnyPacket;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

std::string formatInspectionKeyIdHex(const bool haveKeyId, const unsigned char keyId[8])
{
    try
    {
        if (!haveKeyId)
        {
            return std::string(16, '?');
        }
        static const char* hexDigits = "0123456789ABCDEF";
        std::string hex;
        for (int i = 0; i < 8; ++i)
        {
            hex.push_back(hexDigits[(keyId[i] >> 4) & 0xF]);
            hex.push_back(hexDigits[keyId[i] & 0xF]);
        }
        return hex;
    }
    catch (...)
    {
        return std::string(16, '?');
    }
}
// -----------------------------------------------------------------------------

std::string formatInspectionOctetHex(const unsigned char value)
{
    try
    {
        static const char* hexDigits = "0123456789ABCDEF";
        std::string hex;
        hex.push_back(hexDigits[(value >> 4) & 0xF]);
        hex.push_back(hexDigits[value & 0xF]);
        return hex;
    }
    catch (...)
    {
        return std::string("00");
    }
}
// -----------------------------------------------------------------------------

// Shared tail of the three List* methods: hands `records` (already the exact packed fixed-stride
// byte image, NUL terminators included) to the caller under the repo's standard capacity-query
// convention -- with the one documented refinement that an EMPTY list is NO_ERROR with
// *outputBufferSize = 0 rather than BUFFER_TOO_SMALL, since no larger buffer would ever help.
int writeInspectionRecords(const std::string& records, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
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
// CPgpEngine
// ================================================================================================

CPgpEngine::~CPgpEngine()
{
}
// -----------------------------------------------------------------------------

CPgpEngine::CPgpEngine() : impl_(new Impl())
{
}
// -----------------------------------------------------------------------------

CPgpEngine::CPgpEngine(const int rsaKeyBits) : impl_(new Impl())
{
    impl_->rsaKeyBits = rsaKeyBits;
}
// -----------------------------------------------------------------------------

CPgpEngine::CPgpEngine(const PgpKeyAlgorithm keyAlgorithm) : impl_(new Impl())
{
    impl_->keyAlgorithm = keyAlgorithm;
}
// -----------------------------------------------------------------------------

// Generalizes the RSA-vs-Ed25519 signing-key dispatch duplicated across GenerateKeyPair (both its
// self-cert and subkey-binding signatures) and RevokeKeyArmored -- signs with THIS instance's own
// master key, whichever algorithm family it is.
std::vector<unsigned char> CPgpEngine::signWithOwnMasterKey(const unsigned char signatureType, const std::vector<unsigned char>& documentData, const std::vector<unsigned char>& extraHashedSubpacket) const
{
    if (impl_->ownPrimeMaster)
    {
        return buildPrimeSignature(*impl_->ownPrimeMaster, signatureType, documentData, extraHashedSubpacket, impl_->ownMasterKeyId);
    }
    return (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA) ?
        buildSignaturePacket(impl_->ownMasterPrivateKey, signatureType, documentData, extraHashedSubpacket, impl_->ownMasterKeyId) :
        buildEd25519SignaturePacket(impl_->ownEd25519PrivateKey, signatureType, documentData, extraHashedSubpacket, impl_->ownMasterKeyId);
}
// -----------------------------------------------------------------------------

// Recomputes this instance's own master-key public-key-packet body from stored Impl fields -- same
// approach RevokeKeyArmored already uses, so the result byte-matches the packet already embedded
// in every previously exported key block (required for new signatures over it to verify).
std::vector<unsigned char> CPgpEngine::buildOwnMasterPubBody(void) const
{
    if (impl_->ownPrimeMaster)
    {
        return impl_->ownPrimeMaster->publicBody;
    }
    return (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA) ?
        buildRsaPublicKeyPacketBody(impl_->keyCreationTime, impl_->ownMasterPublicKey.GetModulus(), impl_->ownMasterPublicKey.GetPublicExponent()) :
        buildEd25519PublicKeyPacketBody(impl_->keyCreationTime, impl_->ownEd25519PublicKey);
}
// -----------------------------------------------------------------------------

// Recomputes one own-subkey's public-key-packet body from its stored PgpOwnSubkey fields (indexed
// into impl_->ownSubkeys), same approach as buildOwnMasterPubBody above (RSA subkeys use the
// master's own RSA family; an Ed25519-family instance's subkeys are X25519 or Ed25519 depending on
// isEd25519Sign -- see AddSubkey's comment). Caller-validated index -- no bounds check here.
std::vector<unsigned char> CPgpEngine::buildOwnSubkeyPubBody(const int subkeyIndex) const
{
    const PgpOwnSubkey& subkey = impl_->ownSubkeys[static_cast<std::size_t>(subkeyIndex)];
    if (subkey.primeKey)
    {
        return subkey.primeKey->publicBody;
    }
    if (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA)
    {
        return buildRsaPublicKeyPacketBody(subkey.creationTime, subkey.rsaPublicKey.GetModulus(), subkey.rsaPublicKey.GetPublicExponent());
    }
    return subkey.isEd25519Sign ?
        buildEd25519PublicKeyPacketBody(subkey.creationTime, subkey.ed25519PublicKey) :
        buildX25519PublicKeyPacketBody(subkey.creationTime, subkey.x25519PublicKey);
}
// -----------------------------------------------------------------------------

// Reassembles this instance's own exported public/secret key blocks (armored, not yet including
// the "-----BEGIN...-----" wrapper -- callers armorEncode the result) from the current
// ownUserIds/ownSubkeys vectors -- pure concatenation of already-cached packet bytes, no signing.
// Replaces GenerateKeyPair-era caching of a single pre-baked armored string, so mutators
// (AddUserId/RevokeUserId/SetPrimaryUserId/AddSubkey/RevokeSubkey/SetKeyExpiration/ChangePassword)
// only need to update the relevant vector entry; export always reflects current state.
void CPgpEngine::renderOwnKeyBlocks(std::vector<unsigned char>& publicBlockOut, std::vector<unsigned char>& secretBlockOut) const
{
    publicBlockOut.clear();
    secretBlockOut.clear();
    if (!impl_->ownKeyGenerated)
    {
        return;
    }

    const std::vector<unsigned char> masterPubBody = buildOwnMasterPubBody();
    appendAll(publicBlockOut, writePacket(PGP_TAG_PUBLIC_KEY, masterPubBody));
    appendAll(secretBlockOut, writePacket(PGP_TAG_SECRET_KEY, impl_->ownMasterSecretPacketBody));

    for (const auto& signature : impl_->ownDirectSignatures)
    {
        appendAll(publicBlockOut, signature);
        appendAll(secretBlockOut, signature);
    }

    for (std::size_t i = 0; i < impl_->ownUserIds.size(); ++i)
    {
        const PgpOwnUserId& uid = impl_->ownUserIds[i];
        const std::vector<unsigned char> uidBody(uid.uidText.begin(), uid.uidText.end());
        const std::vector<unsigned char> uidPacket = writePacket(PGP_TAG_USER_ID, uidBody);
        appendAll(publicBlockOut, uidPacket);
        appendAll(publicBlockOut, uid.certSigPacket);
        if (uid.isRevoked)
        {
            appendAll(publicBlockOut, uid.revocationSigPacket);
        }
        appendAll(secretBlockOut, uidPacket);
        appendAll(secretBlockOut, uid.certSigPacket);
        if (uid.isRevoked)
        {
            appendAll(secretBlockOut, uid.revocationSigPacket);
        }
    }

    for (const auto& photo : impl_->ownPhotos)
    {
        const auto packet = writePacket(PGP_TAG_USER_ATTRIBUTE, photo.body);
        appendAll(publicBlockOut, packet);
        appendAll(publicBlockOut, photo.certification);
        appendAll(secretBlockOut, packet);
        appendAll(secretBlockOut, photo.certification);
    }

    for (std::size_t i = 0; i < impl_->ownSubkeys.size(); ++i)
    {
        const PgpOwnSubkey& subkey = impl_->ownSubkeys[i];
        const std::vector<unsigned char> subkeyPubBody = buildOwnSubkeyPubBody(static_cast<int>(i));
        appendAll(publicBlockOut, writePacket(PGP_TAG_PUBLIC_SUBKEY, subkeyPubBody));
        appendAll(publicBlockOut, subkey.bindingSigPacket);
        if (subkey.isRevoked)
        {
            appendAll(publicBlockOut, subkey.revocationSigPacket);
        }
        appendAll(secretBlockOut, writePacket(PGP_TAG_SECRET_SUBKEY, subkey.secretPacketBody));
        appendAll(secretBlockOut, subkey.bindingSigPacket);
        if (subkey.isRevoked)
        {
            appendAll(secretBlockOut, subkey.revocationSigPacket);
        }
    }

    for (const auto& adsk : impl_->ownAdsks)
    {
        const auto packet = writePacket(PGP_TAG_PUBLIC_SUBKEY, adsk.body);
        appendAll(publicBlockOut, packet);
        appendAll(publicBlockOut, adsk.certification);
        appendAll(secretBlockOut, packet);
        appendAll(secretBlockOut, adsk.certification);
    }
}
// -----------------------------------------------------------------------------

// Multi-subkey decryption fallback (see PgpOwnSubkey/AddSubkey) -- tries the flat
// ownSubkeyPrivateKey/ownX25519PrivateKey/ownSubkeyFingerprint/ownSubkeyKeyId fields FIRST (the
// fast path every pre-existing message still hits, since those fields always mirror
// ownSubkeys[0]), then falls back to searching ownSubkeys by key ID on miss -- so a peer who
// encrypted to a subkey added by AddSubkey() after our last export can still be decrypted.
bool CPgpEngine::parseAndDecryptMessageWithAnyOwnSubkey(const std::vector<unsigned char>& message, std::vector<unsigned char>& outPlaintext, std::vector<unsigned char>* outSignaturePacket) const
{
    if (impl_->ownPrimeMaster)
    {
        for (const auto& subkey : impl_->ownSubkeys)
        {
            if (subkey.primeKey && subkey.primeKey->ecdh &&
                parseAndDecryptMessage(impl_->keyAlgorithm, subkey.rsaPrivateKey, subkey.x25519PrivateKey,
                                       subkey.fingerprint, subkey.keyId, message, outPlaintext, outSignaturePacket, subkey.primeKey.get()))
            {
                return true;
            }
        }
        return false;
    }
    if (parseAndDecryptMessage(impl_->keyAlgorithm, impl_->ownSubkeyPrivateKey, impl_->ownX25519PrivateKey, impl_->ownSubkeyFingerprint, impl_->ownSubkeyKeyId, message, outPlaintext, outSignaturePacket))
    {
        return true;
    }
    for (std::size_t i = 0; i < impl_->ownSubkeys.size(); ++i)
    {
        const PgpOwnSubkey& subkey = impl_->ownSubkeys[i];
        if (parseAndDecryptMessage(impl_->keyAlgorithm, subkey.rsaPrivateKey, subkey.x25519PrivateKey, subkey.fingerprint, subkey.keyId, message, outPlaintext, outSignaturePacket))
        {
            return true;
        }
    }
    return false;
}
// -----------------------------------------------------------------------------

PgpKeyAlgorithm CPgpEngine::GetKeyAlgorithm(void) const
{
    try
    {
        return impl_ ? impl_->keyAlgorithm : PGP_KEY_ALGORITHM_RSA;
    }
    catch (...)
    {
        return PGP_KEY_ALGORITHM_RSA;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GenerateKeyPair(const char* userId, const int userIdSize, const char* password, const int passwordSize)
{
    return GenerateKeyPair(userId, userIdSize, password, passwordSize, 0);
}
// -----------------------------------------------------------------------------

int CPgpEngine::GenerateKeyPair(const char* userId, const int userIdSize, const char* password, const int passwordSize, const unsigned int expirationSeconds)
{
    try
    {
        if (!impl_ || userId == nullptr || userIdSize <= 0 || password == nullptr || passwordSize <= 0)
        {
            return INVALID_ARGUMENT;
        }

        const std::uint32_t creationTime = static_cast<std::uint32_t>(std::time(nullptr));
        std::vector<unsigned char> masterPubBody;
        std::vector<unsigned char> subkeyPubBody;
        unsigned char masterKeyId[8];
        unsigned char subkeyKeyId[8];
        std::vector<unsigned char> masterSecretBody;
        std::vector<unsigned char> subkeySecretBody;

        CryptoPP::RSA::PrivateKey rsaMasterPrivateKey;
        CryptoPP::RSA::PublicKey rsaMasterPublicKey;
        CryptoPP::RSA::PrivateKey rsaSubkeyPrivateKey;
        CryptoPP::RSA::PublicKey rsaSubkeyPublicKey;
        unsigned char edMasterPrivateKey[32];
        unsigned char edMasterPublicKey[32];
        unsigned char edSubkeyPrivateKey[32];
        unsigned char edSubkeyPublicKey[32];

        std::vector<unsigned char> certExtraSubpackets = buildKeyFlagsSubpacket(0x03);
        std::vector<unsigned char> bindExtraSubpackets = buildKeyFlagsSubpacket(0x0C);
        if (expirationSeconds > 0)
        {
            appendAll(certExtraSubpackets, buildKeyExpirationSubpacket(expirationSeconds));
            appendAll(bindExtraSubpackets, buildKeyExpirationSubpacket(expirationSeconds));
        }

        std::vector<unsigned char> certSigPacket;
        std::vector<unsigned char> bindSigPacket;

        if (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_PRIME_EC)
        {
            return INVALID_ARGUMENT;
        }

        if (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA)
        {
            if (impl_->rsaKeyBits != 1024 && impl_->rsaKeyBits != 2048 && impl_->rsaKeyBits != 3072 && impl_->rsaKeyBits != 4096)
            {
                return INVALID_ARGUMENT;
            }

            CryptoPP::AutoSeededRandomPool rng;

            rsaMasterPrivateKey.GenerateRandomWithKeySize(rng, static_cast<unsigned int>(impl_->rsaKeyBits));
            rsaMasterPublicKey = CryptoPP::RSA::PublicKey(rsaMasterPrivateKey);

            rsaSubkeyPrivateKey.GenerateRandomWithKeySize(rng, static_cast<unsigned int>(impl_->rsaKeyBits));
            rsaSubkeyPublicKey = CryptoPP::RSA::PublicKey(rsaSubkeyPrivateKey);

            masterPubBody = buildRsaPublicKeyPacketBody(creationTime, rsaMasterPublicKey.GetModulus(), rsaMasterPublicKey.GetPublicExponent());
            subkeyPubBody = buildRsaPublicKeyPacketBody(creationTime, rsaSubkeyPublicKey.GetModulus(), rsaSubkeyPublicKey.GetPublicExponent());
            unsigned char masterFingerprint[20];
            unsigned char subkeyFingerprint[20];
            computeFingerprintAndKeyId(masterPubBody, masterFingerprint, masterKeyId);
            computeFingerprintAndKeyId(subkeyPubBody, subkeyFingerprint, subkeyKeyId);

            const std::string userIdStrForCert(userId, static_cast<std::size_t>(userIdSize));
            const std::vector<unsigned char> userIdBodyForCert(userIdStrForCert.begin(), userIdStrForCert.end());
            certSigPacket = buildSignaturePacket(rsaMasterPrivateKey, 0x13, buildUserIdCertificationDocument(masterPubBody, userIdBodyForCert), certExtraSubpackets, masterKeyId);

            bindSigPacket = buildSignaturePacket(rsaMasterPrivateKey, 0x18, buildSubkeyBindingDocument(masterPubBody, subkeyPubBody), bindExtraSubpackets, masterKeyId);

            masterSecretBody = encryptSecretKeyMaterial(masterPubBody, buildRsaSecretKeyCleartext(rsaMasterPrivateKey), password, passwordSize, impl_->s2k);
            subkeySecretBody = encryptSecretKeyMaterial(subkeyPubBody, buildRsaSecretKeyCleartext(rsaSubkeyPrivateKey), password, passwordSize, impl_->s2k);
        }
        else
        {
            CryptoPP::AutoSeededRandomPool rng;

            CryptoPP::ed25519PrivateKey edPriv;
            edPriv.GenerateRandom(rng, CryptoPP::g_nullNameValuePairs);
            std::memcpy(edMasterPrivateKey, edPriv.GetPrivateKeyBytePtr(), 32);
            std::memcpy(edMasterPublicKey, edPriv.GetPublicKeyBytePtr(), 32);

            CryptoPP::x25519 dh;
            dh.GeneratePrivateKey(rng, edSubkeyPrivateKey);
            dh.GeneratePublicKey(rng, edSubkeyPrivateKey, edSubkeyPublicKey);

            masterPubBody = buildEd25519PublicKeyPacketBody(creationTime, edMasterPublicKey);
            subkeyPubBody = buildX25519PublicKeyPacketBody(creationTime, edSubkeyPublicKey);
            unsigned char masterFingerprint[20];
            unsigned char subkeyFingerprint[20];
            computeFingerprintAndKeyId(masterPubBody, masterFingerprint, masterKeyId);
            computeFingerprintAndKeyId(subkeyPubBody, subkeyFingerprint, subkeyKeyId);

            const std::string userIdStrForCert(userId, static_cast<std::size_t>(userIdSize));
            const std::vector<unsigned char> userIdBodyForCert(userIdStrForCert.begin(), userIdStrForCert.end());
            certSigPacket = buildEd25519SignaturePacket(edMasterPrivateKey, 0x13, buildUserIdCertificationDocument(masterPubBody, userIdBodyForCert), certExtraSubpackets, masterKeyId);

            bindSigPacket = buildEd25519SignaturePacket(edMasterPrivateKey, 0x18, buildSubkeyBindingDocument(masterPubBody, subkeyPubBody), bindExtraSubpackets, masterKeyId);

            masterSecretBody = encryptSecretKeyMaterial(masterPubBody, buildEd25519SecretKeyCleartext(edMasterPrivateKey), password, passwordSize, impl_->s2k);
            subkeySecretBody = encryptSecretKeyMaterial(subkeyPubBody, buildX25519SecretKeyCleartext(edSubkeyPrivateKey), password, passwordSize, impl_->s2k);
        }

        const std::vector<unsigned char> masterPubPacket = writePacket(PGP_TAG_PUBLIC_KEY, masterPubBody);
        const std::vector<unsigned char> subkeyPubPacket = writePacket(PGP_TAG_PUBLIC_SUBKEY, subkeyPubBody);

        const std::string userIdStr(userId, static_cast<std::size_t>(userIdSize));
        const std::vector<unsigned char> userIdBody(userIdStr.begin(), userIdStr.end());
        const std::vector<unsigned char> userIdPacket = writePacket(PGP_TAG_USER_ID, userIdBody);

        if (certSigPacket.empty() || bindSigPacket.empty() || masterSecretBody.empty() || subkeySecretBody.empty())
        {
            return UNEXPECTED_ERROR;
        }

        std::vector<unsigned char> publicKeyBlock;
        appendAll(publicKeyBlock, masterPubPacket);
        appendAll(publicKeyBlock, userIdPacket);
        appendAll(publicKeyBlock, certSigPacket);
        appendAll(publicKeyBlock, subkeyPubPacket);
        appendAll(publicKeyBlock, bindSigPacket);

        const std::vector<unsigned char> masterSecretPacket = writePacket(PGP_TAG_SECRET_KEY, masterSecretBody);
        const std::vector<unsigned char> subkeySecretPacket = writePacket(PGP_TAG_SECRET_SUBKEY, subkeySecretBody);

        std::vector<unsigned char> secretKeyBlock;
        appendAll(secretKeyBlock, masterSecretPacket);
        appendAll(secretKeyBlock, userIdPacket);
        appendAll(secretKeyBlock, certSigPacket);
        appendAll(secretKeyBlock, subkeySecretPacket);
        appendAll(secretKeyBlock, bindSigPacket);

        if (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA)
        {
            impl_->ownMasterPrivateKey = rsaMasterPrivateKey;
            impl_->ownMasterPublicKey = rsaMasterPublicKey;
            impl_->ownSubkeyPrivateKey = rsaSubkeyPrivateKey;
            impl_->ownSubkeyPublicKey = rsaSubkeyPublicKey;
        }
        else
        {
            std::memcpy(impl_->ownEd25519PrivateKey, edMasterPrivateKey, 32);
            std::memcpy(impl_->ownEd25519PublicKey, edMasterPublicKey, 32);
            std::memcpy(impl_->ownX25519PrivateKey, edSubkeyPrivateKey, 32);
            std::memcpy(impl_->ownX25519PublicKey, edSubkeyPublicKey, 32);
        }
        std::memcpy(impl_->ownMasterKeyId, masterKeyId, 8);
        std::memcpy(impl_->ownSubkeyKeyId, subkeyKeyId, 8);
        {
            // Recomputed from masterPubBody/subkeyPubBody rather than threading the per-branch local
            // fingerprint variables out of the if/else above -- cheap (one SHA-1 each) and keeps both
            // branches symmetric.
            unsigned char masterFingerprintForStorage[20];
            unsigned char masterKeyIdRecomputed[8];
            computeFingerprintAndKeyId(masterPubBody, masterFingerprintForStorage, masterKeyIdRecomputed);
            std::memcpy(impl_->ownMasterFingerprint, masterFingerprintForStorage, 20);

            unsigned char subkeyFingerprintForStorage[20];
            unsigned char subkeyKeyIdRecomputed[8];
            computeFingerprintAndKeyId(subkeyPubBody, subkeyFingerprintForStorage, subkeyKeyIdRecomputed);
            std::memcpy(impl_->ownSubkeyFingerprint, subkeyFingerprintForStorage, 20);

            // Seed the multi-UID/multi-subkey vectors with exactly this one UID/subkey (the flat
            // ownMaster*/ownSubkey* fields above stay populated unchanged, for every pre-existing
            // Encrypt/Sign/Verify/ClearSign call site). A second GenerateKeyPair call replaces the
            // whole identity, same v1 decision as before -- both vectors are cleared first.
            impl_->ownPrimeMaster.reset();
            impl_->ownUserIds.clear();
            impl_->ownPhotos.clear();
            impl_->ownAdsks.clear();
            impl_->ownDirectSignatures.clear();
            impl_->ownSubkeys.clear();
            impl_->ownMasterSecretPacketBody = masterSecretBody;

            PgpOwnUserId seededUid;
            seededUid.uidText = userIdStr;
            seededUid.certCreationTime = creationTime;
            seededUid.certSigPacket = certSigPacket;
            seededUid.isPrimary = true;
            seededUid.isRevoked = false;
            impl_->ownUserIds.push_back(seededUid);

            PgpOwnSubkey seededSubkey;
            if (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA)
            {
                seededSubkey.rsaPrivateKey = rsaSubkeyPrivateKey;
                seededSubkey.rsaPublicKey = rsaSubkeyPublicKey;
            }
            else
            {
                std::memcpy(seededSubkey.x25519PrivateKey, edSubkeyPrivateKey, 32);
                std::memcpy(seededSubkey.x25519PublicKey, edSubkeyPublicKey, 32);
            }
            std::memcpy(seededSubkey.keyId, subkeyKeyId, 8);
            std::memcpy(seededSubkey.fingerprint, subkeyFingerprintForStorage, 20);
            seededSubkey.creationTime = creationTime;
            seededSubkey.expirationSeconds = expirationSeconds;
            seededSubkey.keyFlags = 0x0C; // GenerateKeyPair's own subkey is always encrypt-only
            seededSubkey.bindingSigPacket = bindSigPacket;
            seededSubkey.isRevoked = false;
            seededSubkey.secretPacketBody = subkeySecretBody;
            impl_->ownSubkeys.push_back(seededSubkey);
        }
        impl_->keyCreationTime = creationTime;
        impl_->keyExpirationSeconds = expirationSeconds;
        CryptoPP::SHA256().CalculateDigest(impl_->passwordCheckHash, reinterpret_cast<const CryptoPP::byte*>(password), static_cast<std::size_t>(passwordSize));

        impl_->ownKeyGenerated = true;

        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetPublicKeyArmoredSize(void) const
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated)
        {
            return 0;
        }
        std::vector<unsigned char> publicBlock;
        std::vector<unsigned char> secretBlock;
        renderOwnKeyBlocks(publicBlock, secretBlock);
        return static_cast<int>(armorEncode("PGP PUBLIC KEY BLOCK", publicBlock).size());
    }
    catch (...)
    {
        return 0;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetSecretKeyArmoredSize(void) const
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated)
        {
            return 0;
        }
        std::vector<unsigned char> publicBlock;
        std::vector<unsigned char> secretBlock;
        renderOwnKeyBlocks(publicBlock, secretBlock);
        return static_cast<int>(armorEncode("PGP PRIVATE KEY BLOCK", secretBlock).size());
    }
    catch (...)
    {
        return 0;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::ExportPublicKeyArmored(const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<unsigned char> publicBlock;
        std::vector<unsigned char> secretBlock;
        renderOwnKeyBlocks(publicBlock, secretBlock);
        const std::string armored = armorEncode("PGP PUBLIC KEY BLOCK", publicBlock);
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

int CPgpEngine::ExportSecretKeyArmored(const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<unsigned char> publicBlock;
        std::vector<unsigned char> secretBlock;
        renderOwnKeyBlocks(publicBlock, secretBlock);
        const std::string armored = armorEncode("PGP PRIVATE KEY BLOCK", secretBlock);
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

int CPgpEngine::GetKeyId(char* outputBuffer, const int outputBufferCapacity) const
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
        static const char* hexDigits = "0123456789ABCDEF";
        for (int i = 0; i < 8; ++i)
        {
            outputBuffer[i * 2] = hexDigits[(impl_->ownMasterKeyId[i] >> 4) & 0xF];
            outputBuffer[i * 2 + 1] = hexDigits[impl_->ownMasterKeyId[i] & 0xF];
        }
        outputBuffer[16] = '\0';
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetKeyFingerprint(char* outputBuffer, const int outputBufferCapacity) const
{
    try
    {
        if (!impl_ || outputBuffer == nullptr || outputBufferCapacity < 41)
        {
            return BUFFER_TOO_SMALL;
        }
        if (!impl_->ownKeyGenerated)
        {
            outputBuffer[0] = '\0';
            return NO_ERROR;
        }
        static const char* hexDigits = "0123456789ABCDEF";
        for (int i = 0; i < 20; ++i)
        {
            outputBuffer[i * 2] = hexDigits[(impl_->ownMasterFingerprint[i] >> 4) & 0xF];
            outputBuffer[i * 2 + 1] = hexDigits[impl_->ownMasterFingerprint[i] & 0xF];
        }
        outputBuffer[40] = '\0';
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GenerateKeyPairForCurve(PgpEccCurve curve, const char* userId, int userIdSize, const char* password, int passwordSize, unsigned int expirationSeconds)
{
    try
    {
        if (!impl_ || curve < PgpEccCurve::Curve25519 || curve > PgpEccCurve::BrainpoolP512 ||
            userId == nullptr || userIdSize <= 0 || password == nullptr || passwordSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (curve == PgpEccCurve::Curve25519)
        {
            CPgpEngine candidate(PGP_KEY_ALGORITHM_ED25519_X25519);
            candidate.impl_ = std::make_unique<Impl>(*impl_);
            candidate.impl_->keyAlgorithm = PGP_KEY_ALGORITHM_ED25519_X25519;
            const int status = candidate.GenerateKeyPair(userId, userIdSize, password, passwordSize, expirationSeconds);
            if (status == NO_ERROR)
            {
                impl_.swap(candidate.impl_);
            }
            return status;
        }
        const auto& parameters = pgpPrimeCurves[static_cast<int>(curve) - 1];
        const auto creation = static_cast<std::uint32_t>(std::time(nullptr));
        const auto master = generatePrimeKey(parameters, creation, false);
        const auto encryption = generatePrimeKey(parameters, creation, true);
        if (!master || !encryption)
        {
            return UNEXPECTED_ERROR;
        }

        auto next = std::make_unique<Impl>(*impl_);
        next->keyAlgorithm = PGP_KEY_ALGORITHM_PRIME_EC;
        next->keyCreationTime = creation;
        next->keyExpirationSeconds = expirationSeconds;
        next->ownPrimeMaster = master;
        next->ownUserIds.clear();
        next->ownPhotos.clear();
        next->ownAdsks.clear();
        next->ownDirectSignatures.clear();
        next->ownSubkeys.clear();
        next->ownMasterPrivateKey = {};
        next->ownMasterPublicKey = {};
        next->ownSubkeyPrivateKey = {};
        next->ownSubkeyPublicKey = {};
        SecureZeroMemory(next->ownEd25519PrivateKey, sizeof(next->ownEd25519PrivateKey));
        SecureZeroMemory(next->ownX25519PrivateKey, sizeof(next->ownX25519PrivateKey));
        computeFingerprintAndKeyId(master->publicBody, next->ownMasterFingerprint, next->ownMasterKeyId);

        auto& uid = next->ownUserIds.emplace_back();
        uid.uidText.assign(userId, userId + userIdSize);
        uid.isPrimary = true;
        uid.certCreationTime = creation;
        auto& subkey = next->ownSubkeys.emplace_back();
        subkey.primeKey = encryption;
        subkey.creationTime = creation;
        subkey.expirationSeconds = expirationSeconds;
        subkey.keyFlags = 0x0C;
        computeFingerprintAndKeyId(encryption->publicBody, subkey.fingerprint, subkey.keyId);
        std::memcpy(next->ownSubkeyFingerprint, subkey.fingerprint, 20);
        std::memcpy(next->ownSubkeyKeyId, subkey.keyId, 8);

        auto certify = buildKeyFlagsSubpacket(0x03);
        auto bind = buildKeyFlagsSubpacket(0x0C);
        if (expirationSeconds != 0)
        {
            const auto expiration = buildKeyExpirationSubpacket(expirationSeconds);
            appendAll(certify, expiration);
            appendAll(bind, expiration);
        }
        uid.certSigPacket = buildPrimeSignature(*master, 0x13,
            buildUserIdCertificationDocument(master->publicBody, {userId, userId + userIdSize}), certify, next->ownMasterKeyId);
        subkey.bindingSigPacket = buildPrimeSignature(*master, 0x18,
            buildSubkeyBindingDocument(master->publicBody, encryption->publicBody), bind, next->ownMasterKeyId);
        next->ownMasterSecretPacketBody = encryptSecretKeyMaterial(master->publicBody, encodeMpi(master->secret.GetPrivateExponent()),
                                                                   password, passwordSize, next->s2k);
        subkey.secretPacketBody = encryptSecretKeyMaterial(encryption->publicBody, encodeMpi(encryption->secret.GetPrivateExponent()),
                                                          password, passwordSize, next->s2k);
        if (uid.certSigPacket.empty() || subkey.bindingSigPacket.empty() ||
            next->ownMasterSecretPacketBody.empty() || subkey.secretPacketBody.empty())
        {
            return UNEXPECTED_ERROR;
        }
        CryptoPP::SHA256().CalculateDigest(next->passwordCheckHash, reinterpret_cast<const unsigned char*>(password), passwordSize);
        next->ownKeyGenerated = true;
        impl_.swap(next);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

unsigned int CPgpEngine::GetKeyExpirationSeconds(void) const
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated)
        {
            return 0;
        }
        return static_cast<unsigned int>(impl_->keyExpirationSeconds);
    }
    catch (...)
    {
        return 0;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::RevokeKeyArmored(const char* password, const int passwordSize, const unsigned char reasonCode, const char* reasonText, const int reasonTextSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0 || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        // Recomputed (not cached) from the same creationTime/key material GenerateKeyPair used,
        // so this byte-matches the public-key-packet body already embedded in the exported public
        // key block -- required for the revocation signature to hash the same material a keyring
        // importing it will see.
        const auto document = buildKeyHashPrefix(buildOwnMasterPubBody());
        const auto reasonSubpacket = buildRevocationReasonSubpacket(reasonCode, reasonText, reasonTextSize);
        const auto revocationSigPacket = signWithOwnMasterKey(0x20, document, reasonSubpacket);
        if (revocationSigPacket.empty())
        {
            return UNEXPECTED_ERROR;
        }

        const std::string armored = armorEncode("PGP PUBLIC KEY BLOCK", revocationSigPacket);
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

int CPgpEngine::GetRevocationReason(const char* revocationCertArmored, const int revocationCertArmoredSize, unsigned char* reasonCode, const int reasonTextOutputBufferCapacity, char* reasonTextOutputBuffer, int* reasonTextOutputBufferSize) const
{
    try
    {
        if (revocationCertArmored == nullptr || revocationCertArmoredSize <= 0 || reasonCode == nullptr || reasonTextOutputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }

        const std::string armored(revocationCertArmored, static_cast<std::size_t>(revocationCertArmoredSize));
        std::string blockType;
        std::vector<unsigned char> signaturePacketBytes;
        if (!armorDecode(armored, blockType, signaturePacketBytes))
        {
            return INVALID_DATA;
        }

        std::size_t checkPos = 0;
        unsigned char checkTag = 0;
        std::size_t checkBodyLength = 0;
        if (!readPacketHeader(signaturePacketBytes, checkPos, checkTag, checkBodyLength) || checkTag != PGP_TAG_SIGNATURE)
        {
            return INVALID_DATA;
        }

        unsigned char foundReasonCode = 0;
        std::string foundReasonText;
        if (!findRevocationReasonInSignaturePacket(signaturePacketBytes, foundReasonCode, foundReasonText))
        {
            foundReasonCode = 0;
            foundReasonText.clear();
        }

        *reasonCode = foundReasonCode;
        if (reasonTextOutputBuffer == nullptr || reasonTextOutputBufferCapacity < static_cast<int>(foundReasonText.size() + 1))
        {
            *reasonTextOutputBufferSize = static_cast<int>(foundReasonText.size() + 1);
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(reasonTextOutputBuffer, foundReasonText.data(), foundReasonText.size());
        reasonTextOutputBuffer[foundReasonText.size()] = '\0';
        *reasonTextOutputBufferSize = static_cast<int>(foundReasonText.size() + 1);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetKeyBlockRevocationReason(const unsigned char* keyBlock, int keyBlockSize, PgpRevocationTarget target,
                                            int targetIndex, int revocationIndex, bool* found, unsigned char* reasonCode,
                                            int reasonTextCapacity, char* reasonText, int* reasonTextSize) const
{
    if (found == nullptr || reasonCode == nullptr || reasonTextSize == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *found = false;
    *reasonCode = 0;
    *reasonTextSize = 0;
    if (keyBlock == nullptr || keyBlockSize <= 0 || targetIndex < 0 || revocationIndex < 0 || reasonTextCapacity < 0 ||
        (target != PGP_REVOCATION_USER_ID && target != PGP_REVOCATION_SUBKEY))
    {
        return INVALID_ARGUMENT;
    }
    try
    {
        std::vector<unsigned char> binary;
        if (!decodeInspectionInputToBinary(keyBlock, keyBlockSize, binary))
        {
            return INVALID_DATA;
        }
        std::size_t pos = 0;
        unsigned char tag = 0;
        std::size_t bodyLength = 0;
        if (!readPacketHeader(binary, pos, tag, bodyLength) || tag != PGP_TAG_PUBLIC_KEY || bodyLength < 6 ||
            bodyLength > binary.size() - pos)
        {
            return INVALID_DATA;
        }
        pos += bodyLength;

        const unsigned char targetTag = target == PGP_REVOCATION_USER_ID ? PGP_TAG_USER_ID : PGP_TAG_PUBLIC_SUBKEY;
        const unsigned char signatureType = target == PGP_REVOCATION_USER_ID ? 0x30 : 0x28;
        int seenTargets = 0;
        int seenRevocations = 0;
        bool selected = false;
        bool targetExists = false;
        bool hasRevocation = false;
        unsigned char code = 0;
        std::string text;
        while (pos < binary.size())
        {
            if (!readPacketHeader(binary, pos, tag, bodyLength) || bodyLength > binary.size() - pos ||
                tag == PGP_TAG_PUBLIC_KEY || tag == PGP_TAG_SECRET_KEY || tag == PGP_TAG_SECRET_SUBKEY)
            {
                return INVALID_DATA;
            }
            const std::size_t end = pos + bodyLength;
            if (tag == PGP_TAG_USER_ID || tag == PGP_TAG_PUBLIC_SUBKEY || tag == PGP_TAG_USER_ATTRIBUTE)
            {
                selected = tag == targetTag && seenTargets == targetIndex;
                if (tag == targetTag)
                {
                    ++seenTargets;
                }
                targetExists = targetExists || selected;
            }
            else if (selected && tag == PGP_TAG_SIGNATURE && bodyLength >= 2 &&
                     binary[pos] == 4 && binary[pos + 1] == signatureType && seenRevocations++ == revocationIndex)
            {
                if (bodyLength < 6)
                {
                    return INVALID_DATA;
                }
                const std::size_t hashedStart = pos + 6;
                const std::size_t hashedLength = readBigEndian16(binary, pos + 4);
                if (hashedLength > end - hashedStart)
                {
                    return INVALID_DATA;
                }
                findRevocationReasonInSubpackets(binary, hashedStart, hashedStart + hashedLength, code, text);
                hasRevocation = true;
            }
            pos = end;
        }
        if (!targetExists)
        {
            return INVALID_ARGUMENT;
        }
        if (!hasRevocation)
        {
            return NO_ERROR;
        }
        *found = true;
        *reasonCode = code;
        *reasonTextSize = static_cast<int>(text.size() + 1);
        if (reasonText == nullptr || reasonTextCapacity < *reasonTextSize)
        {
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(reasonText, text.c_str(), *reasonTextSize);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}

int CPgpEngine::AddUserId(const char* password, const int passwordSize, const char* userId, const int userIdSize, const bool makePrimary)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0 || userId == nullptr || userIdSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        const std::vector<unsigned char> masterPubBody = buildOwnMasterPubBody();
        const std::string uidStr(userId, static_cast<std::size_t>(userIdSize));
        const std::vector<unsigned char> uidBody(uidStr.begin(), uidStr.end());

        std::vector<unsigned char> extra = buildKeyFlagsSubpacket(0x03);
        if (impl_->keyExpirationSeconds > 0)
        {
            appendAll(extra, buildKeyExpirationSubpacket(impl_->keyExpirationSeconds));
        }

        PgpOwnUserId newUid;
        newUid.uidText = uidStr;
        newUid.certCreationTime = static_cast<std::uint32_t>(std::time(nullptr));
        newUid.certSigPacket = signWithOwnMasterKey(0x13, buildUserIdCertificationDocument(masterPubBody, uidBody), extra);
        newUid.isPrimary = false;
        newUid.isRevoked = false;
        if (newUid.certSigPacket.empty())
        {
            return UNEXPECTED_ERROR;
        }
        impl_->ownUserIds.push_back(newUid);

        if (makePrimary)
        {
            const int status = SetPrimaryUserId(password, passwordSize, static_cast<int>(impl_->ownUserIds.size()) - 1);
            if (status != NO_ERROR)
            {
                return status;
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

// deluid equivalent -- revokes (0x30 signature layered on the existing 0x13 self-cert), does not
// delete: hard-deleting a UID breaks third-party certifications on it, matching real gpg's own
// current behavior. The last remaining non-revoked UID can still be revoked here (unlike gpg's
// --quick-revoke-uid, which refuses to revoke a key's only remaining non-revoked UID) -- this
// engine leaves that policy choice to the caller.
int CPgpEngine::RevokeUserId(const char* password, const int passwordSize, const int userIdIndex, const unsigned char reasonCode, const char* reasonText, const int reasonTextSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (userIdIndex < 0 || userIdIndex >= static_cast<int>(impl_->ownUserIds.size()))
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        PgpOwnUserId& uid = impl_->ownUserIds[static_cast<std::size_t>(userIdIndex)];
        const std::vector<unsigned char> masterPubBody = buildOwnMasterPubBody();
        const std::vector<unsigned char> uidBody(uid.uidText.begin(), uid.uidText.end());
        const std::vector<unsigned char> reasonSubpacket = buildRevocationReasonSubpacket(reasonCode, reasonText, reasonTextSize);

        const std::vector<unsigned char> revocationSig = signWithOwnMasterKey(0x30, buildUserIdCertificationDocument(masterPubBody, uidBody), reasonSubpacket);
        if (revocationSig.empty())
        {
            return UNEXPECTED_ERROR;
        }

        uid.revocationSigPacket = revocationSig;
        uid.isRevoked = true;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::SetPrimaryUserId(const char* password, const int passwordSize, const int userIdIndex)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (userIdIndex < 0 || userIdIndex >= static_cast<int>(impl_->ownUserIds.size()))
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        PgpOwnUserId& target = impl_->ownUserIds[static_cast<std::size_t>(userIdIndex)];
        const std::vector<unsigned char> masterPubBody = buildOwnMasterPubBody();
        const std::vector<unsigned char> uidBody(target.uidText.begin(), target.uidText.end());

        // RFC 4880's "newest self-cert wins" resolution rule means the previous certSigPacket for
        // this UID need not be kept or separately marked -- overwriting it here is sufficient, and
        // no other UID's own self-cert needs re-signing to clear its (implicit or absent) primary
        // flag; isPrimary bookkeeping below is purely in-memory.
        std::vector<unsigned char> extra = buildKeyFlagsSubpacket(0x03);
        if (impl_->keyExpirationSeconds > 0)
        {
            appendAll(extra, buildKeyExpirationSubpacket(impl_->keyExpirationSeconds));
        }
        appendAll(extra, buildPrimaryUserIdSubpacket(true));

        const std::vector<unsigned char> newCert = signWithOwnMasterKey(0x13, buildUserIdCertificationDocument(masterPubBody, uidBody), extra);
        if (newCert.empty())
        {
            return UNEXPECTED_ERROR;
        }

        target.certSigPacket = newCert;
        for (std::size_t i = 0; i < impl_->ownUserIds.size(); ++i)
        {
            impl_->ownUserIds[i].isPrimary = (static_cast<int>(i) == userIdIndex);
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetUserIdCount(void) const
{
    try
    {
        return (!impl_ || !impl_->ownKeyGenerated) ? 0 : static_cast<int>(impl_->ownUserIds.size());
    }
    catch (...)
    {
        return 0;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetUserId(const int userIdIndex, char* outputBuffer, const int outputBufferCapacity, int* outputBufferSize) const
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (userIdIndex < 0 || userIdIndex >= static_cast<int>(impl_->ownUserIds.size()))
        {
            return INVALID_ARGUMENT;
        }
        const std::string& uidText = impl_->ownUserIds[static_cast<std::size_t>(userIdIndex)].uidText;
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(uidText.size()))
        {
            *outputBufferSize = static_cast<int>(uidText.size());
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, uidText.data(), uidText.size());
        *outputBufferSize = static_cast<int>(uidText.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetUserIdIsPrimary(const int userIdIndex, bool* isPrimary) const
{
    try
    {
        if (!impl_ || isPrimary == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (userIdIndex < 0 || userIdIndex >= static_cast<int>(impl_->ownUserIds.size()))
        {
            return INVALID_ARGUMENT;
        }
        *isPrimary = impl_->ownUserIds[static_cast<std::size_t>(userIdIndex)].isPrimary;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetUserIdIsRevoked(const int userIdIndex, bool* isRevoked) const
{
    try
    {
        if (!impl_ || isRevoked == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (userIdIndex < 0 || userIdIndex >= static_cast<int>(impl_->ownUserIds.size()))
        {
            return INVALID_ARGUMENT;
        }
        *isRevoked = impl_->ownUserIds[static_cast<std::size_t>(userIdIndex)].isRevoked;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::AddSubkey(const char* password, const int passwordSize, const unsigned char keyFlags, const unsigned int expirationSeconds)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }
        if (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_ED25519_X25519 && keyFlags != 0x0C && keyFlags != 0x02)
        {
            // Ed25519-family engines support an X25519 (ECDH, encrypt-only, keyFlags==0x0C) or an
            // Ed25519 (EdDSA, sign-only, keyFlags==0x02) subkey -- an authenticate (0x20) subkey
            // there would need a third code path this engine does not yet have. See IPgpEngine.h's
            // own comment.
            return NOT_IMPLEMENTED;
        }

        const std::vector<unsigned char> masterPubBody = buildOwnMasterPubBody();
        const std::uint32_t creationTime = static_cast<std::uint32_t>(std::time(nullptr));

        PgpOwnSubkey newSubkey;
        std::vector<unsigned char> subkeyPubBody;

        if (impl_->ownPrimeMaster)
        {
            const bool encryption = (keyFlags & 0x0C) != 0;
            if (keyFlags == 0 || (keyFlags & ~0x2E) != 0 || (encryption && (keyFlags & 0x22) != 0))
            {
                return INVALID_ARGUMENT;
            }
            const auto& pub = impl_->ownPrimeMaster->publicBody;
            const auto curve = std::find_if(std::begin(pgpPrimeCurves), std::end(pgpPrimeCurves), [&](const auto& candidate)
            {
                return candidate.oid.size() == pub[6] && std::equal(candidate.oid.begin(), candidate.oid.end(), pub.begin() + 7);
            });
            if (curve == std::end(pgpPrimeCurves))
            {
                return INVALID_DATA;
            }
            newSubkey.primeKey = generatePrimeKey(*curve, creationTime, encryption);
            if (!newSubkey.primeKey)
            {
                return UNEXPECTED_ERROR;
            }
            subkeyPubBody = newSubkey.primeKey->publicBody;
            newSubkey.secretPacketBody = encryptSecretKeyMaterial(subkeyPubBody, encodeMpi(newSubkey.primeKey->secret.GetPrivateExponent()),
                                                                 password, passwordSize, impl_->s2k);
        }
        else if (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA)
        {
            if (impl_->rsaKeyBits != 1024 && impl_->rsaKeyBits != 2048 && impl_->rsaKeyBits != 3072 && impl_->rsaKeyBits != 4096)
            {
                return INVALID_ARGUMENT;
            }
            CryptoPP::AutoSeededRandomPool rng;
            newSubkey.rsaPrivateKey.GenerateRandomWithKeySize(rng, static_cast<unsigned int>(impl_->rsaKeyBits));
            newSubkey.rsaPublicKey = CryptoPP::RSA::PublicKey(newSubkey.rsaPrivateKey);
            subkeyPubBody = buildRsaPublicKeyPacketBody(creationTime, newSubkey.rsaPublicKey.GetModulus(), newSubkey.rsaPublicKey.GetPublicExponent());
            newSubkey.secretPacketBody = encryptSecretKeyMaterial(subkeyPubBody, buildRsaSecretKeyCleartext(newSubkey.rsaPrivateKey), password, passwordSize, impl_->s2k);
        }
        else if (keyFlags == 0x02)
        {
            // Ed25519 (EdDSA) sign subkey -- same raw-scalar generation GenerateKeyPair's own
            // Ed25519 MASTER-key path uses (see its own comment), just for a subkey this time.
            CryptoPP::AutoSeededRandomPool rng;
            CryptoPP::ed25519PrivateKey edPriv;
            edPriv.GenerateRandom(rng, CryptoPP::g_nullNameValuePairs);
            std::memcpy(newSubkey.ed25519PrivateKey, edPriv.GetPrivateKeyBytePtr(), 32);
            std::memcpy(newSubkey.ed25519PublicKey, edPriv.GetPublicKeyBytePtr(), 32);
            newSubkey.isEd25519Sign = true;
            subkeyPubBody = buildEd25519PublicKeyPacketBody(creationTime, newSubkey.ed25519PublicKey);
            newSubkey.secretPacketBody = encryptSecretKeyMaterial(subkeyPubBody, buildEd25519SecretKeyCleartext(newSubkey.ed25519PrivateKey), password, passwordSize, impl_->s2k);
        }
        else
        {
            CryptoPP::AutoSeededRandomPool rng;
            CryptoPP::x25519 dh;
            dh.GeneratePrivateKey(rng, newSubkey.x25519PrivateKey);
            dh.GeneratePublicKey(rng, newSubkey.x25519PrivateKey, newSubkey.x25519PublicKey);
            subkeyPubBody = buildX25519PublicKeyPacketBody(creationTime, newSubkey.x25519PublicKey);
            newSubkey.secretPacketBody = encryptSecretKeyMaterial(subkeyPubBody, buildX25519SecretKeyCleartext(newSubkey.x25519PrivateKey), password, passwordSize, impl_->s2k);
        }

        unsigned char subkeyFingerprint[20];
        unsigned char subkeyKeyId[8];
        computeFingerprintAndKeyId(subkeyPubBody, subkeyFingerprint, subkeyKeyId);

        std::vector<unsigned char> extra = buildKeyFlagsSubpacket(keyFlags);
        if (expirationSeconds > 0)
        {
            appendAll(extra, buildKeyExpirationSubpacket(expirationSeconds));
        }
        std::memcpy(newSubkey.keyId, subkeyKeyId, 8);
        newSubkey.keyFlags = keyFlags;
        const auto document = buildSubkeyBindingDocument(masterPubBody, subkeyPubBody);
        if (!appendPrimeCrossCertification(newSubkey, document, extra))
        {
            return UNEXPECTED_ERROR;
        }
        newSubkey.bindingSigPacket = signWithOwnMasterKey(0x18, document, extra);
        if (newSubkey.bindingSigPacket.empty() || newSubkey.secretPacketBody.empty())
        {
            return UNEXPECTED_ERROR;
        }

        std::memcpy(newSubkey.fingerprint, subkeyFingerprint, 20);
        newSubkey.creationTime = creationTime;
        newSubkey.expirationSeconds = expirationSeconds;
        newSubkey.keyFlags = keyFlags;
        newSubkey.isRevoked = false;

        impl_->ownSubkeys.push_back(newSubkey);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::RevokeSubkey(const char* password, const int passwordSize, const int subkeyIndex, const unsigned char reasonCode, const char* reasonText, const int reasonTextSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (subkeyIndex < 0 || subkeyIndex >= static_cast<int>(impl_->ownSubkeys.size()))
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        PgpOwnSubkey& subkey = impl_->ownSubkeys[static_cast<std::size_t>(subkeyIndex)];
        const std::vector<unsigned char> masterPubBody = buildOwnMasterPubBody();
        const std::vector<unsigned char> subkeyPubBody = buildOwnSubkeyPubBody(subkeyIndex);
        const std::vector<unsigned char> reasonSubpacket = buildRevocationReasonSubpacket(reasonCode, reasonText, reasonTextSize);

        const std::vector<unsigned char> revocationSig = signWithOwnMasterKey(0x28, buildSubkeyBindingDocument(masterPubBody, subkeyPubBody), reasonSubpacket);
        if (revocationSig.empty())
        {
            return UNEXPECTED_ERROR;
        }

        subkey.revocationSigPacket = revocationSig;
        subkey.isRevoked = true;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

// subkeyIndex == -1 targets the primary key itself -- expressed by re-issuing the PRIMARY UID's
// self-cert (0x13) with an updated key-expiration-time subpacket, the same mechanism GenerateKeyPair
// itself uses, matching real gpg's own --quick-set-expire (no subkey argument) semantics. Otherwise
// subkeyIndex selects an entry in ownSubkeys, re-issuing its subkey-binding signature (0x18).
int CPgpEngine::SetKeyExpiration(const char* password, const int passwordSize, const int subkeyIndex, const unsigned int expirationSeconds)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        const std::vector<unsigned char> masterPubBody = buildOwnMasterPubBody();

        if (subkeyIndex == -1)
        {
            int primaryIndex = -1;
            for (std::size_t i = 0; i < impl_->ownUserIds.size(); ++i)
            {
                if (impl_->ownUserIds[i].isPrimary)
                {
                    primaryIndex = static_cast<int>(i);
                    break;
                }
            }
            if (primaryIndex < 0 && !impl_->ownUserIds.empty())
            {
                primaryIndex = 0;
            }
            if (primaryIndex < 0)
            {
                return UNEXPECTED_ERROR;
            }

            PgpOwnUserId& primaryUid = impl_->ownUserIds[static_cast<std::size_t>(primaryIndex)];
            const std::vector<unsigned char> uidBody(primaryUid.uidText.begin(), primaryUid.uidText.end());
            std::vector<unsigned char> extra = buildKeyFlagsSubpacket(0x03);
            if (expirationSeconds > 0)
            {
                appendAll(extra, buildKeyExpirationSubpacket(expirationSeconds));
            }
            if (primaryUid.isPrimary)
            {
                appendAll(extra, buildPrimaryUserIdSubpacket(true));
            }
            const std::vector<unsigned char> newCert = signWithOwnMasterKey(0x13, buildUserIdCertificationDocument(masterPubBody, uidBody), extra);
            if (newCert.empty())
            {
                return UNEXPECTED_ERROR;
            }
            primaryUid.certSigPacket = newCert;
            impl_->keyExpirationSeconds = expirationSeconds;
            return NO_ERROR;
        }

        if (subkeyIndex < 0 || subkeyIndex >= static_cast<int>(impl_->ownSubkeys.size()))
        {
            return INVALID_ARGUMENT;
        }
        PgpOwnSubkey& subkey = impl_->ownSubkeys[static_cast<std::size_t>(subkeyIndex)];
        const std::vector<unsigned char> subkeyPubBody = buildOwnSubkeyPubBody(subkeyIndex);
        std::vector<unsigned char> extra = buildKeyFlagsSubpacket(subkey.keyFlags);
        if (expirationSeconds > 0)
        {
            appendAll(extra, buildKeyExpirationSubpacket(expirationSeconds));
        }
        const auto document = buildSubkeyBindingDocument(masterPubBody, subkeyPubBody);
        if (!appendPrimeCrossCertification(subkey, document, extra))
        {
            return UNEXPECTED_ERROR;
        }
        const std::vector<unsigned char> newBinding = signWithOwnMasterKey(0x18, document, extra);
        if (newBinding.empty())
        {
            return UNEXPECTED_ERROR;
        }
        subkey.bindingSigPacket = newBinding;
        subkey.expirationSeconds = expirationSeconds;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetSubkeyCount(void) const
{
    try
    {
        return (!impl_ || !impl_->ownKeyGenerated) ? 0 : static_cast<int>(impl_->ownSubkeys.size());
    }
    catch (...)
    {
        return 0;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetSubkeyKeyId(const int subkeyIndex, char* outputBuffer, const int outputBufferCapacity) const
{
    try
    {
        if (!impl_ || outputBuffer == nullptr || outputBufferCapacity < 17)
        {
            return BUFFER_TOO_SMALL;
        }
        if (subkeyIndex < 0 || subkeyIndex >= static_cast<int>(impl_->ownSubkeys.size()))
        {
            return INVALID_ARGUMENT;
        }
        static const char* hexDigits = "0123456789ABCDEF";
        const unsigned char* keyId = impl_->ownSubkeys[static_cast<std::size_t>(subkeyIndex)].keyId;
        for (int i = 0; i < 8; ++i)
        {
            outputBuffer[i * 2] = hexDigits[(keyId[i] >> 4) & 0xF];
            outputBuffer[i * 2 + 1] = hexDigits[keyId[i] & 0xF];
        }
        outputBuffer[16] = '\0';
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetSubkeyFingerprint(const int subkeyIndex, char* outputBuffer, const int outputBufferCapacity) const
{
    try
    {
        if (!impl_ || outputBuffer == nullptr || outputBufferCapacity < 41)
        {
            return BUFFER_TOO_SMALL;
        }
        if (subkeyIndex < 0 || subkeyIndex >= static_cast<int>(impl_->ownSubkeys.size()))
        {
            return INVALID_ARGUMENT;
        }
        static const char* hexDigits = "0123456789ABCDEF";
        const unsigned char* fingerprint = impl_->ownSubkeys[static_cast<std::size_t>(subkeyIndex)].fingerprint;
        for (int i = 0; i < 20; ++i)
        {
            outputBuffer[i * 2] = hexDigits[(fingerprint[i] >> 4) & 0xF];
            outputBuffer[i * 2 + 1] = hexDigits[fingerprint[i] & 0xF];
        }
        outputBuffer[40] = '\0';
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetSubkeyIsRevoked(const int subkeyIndex, bool* isRevoked) const
{
    try
    {
        if (!impl_ || isRevoked == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (subkeyIndex < 0 || subkeyIndex >= static_cast<int>(impl_->ownSubkeys.size()))
        {
            return INVALID_ARGUMENT;
        }
        *isRevoked = impl_->ownSubkeys[static_cast<std::size_t>(subkeyIndex)].isRevoked;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetSubkeyExpirationSeconds(const int subkeyIndex, unsigned int* expirationSeconds) const
{
    try
    {
        if (!impl_ || expirationSeconds == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (subkeyIndex < 0 || subkeyIndex >= static_cast<int>(impl_->ownSubkeys.size()))
        {
            return INVALID_ARGUMENT;
        }
        *expirationSeconds = static_cast<unsigned int>(impl_->ownSubkeys[static_cast<std::size_t>(subkeyIndex)].expirationSeconds);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

// passwd equivalent -- re-runs encryptSecretKeyMaterial for the own master key and every own
// subkey's secret material under newPassword. No decryption step is needed first: the cleartext
// private key material is already held in memory at all times (Impl's own RSA/Ed25519/X25519
// members), unlike gpg's own on-disk-encrypted keyring.
int CPgpEngine::ChangePassword(const char* oldPassword, const int oldPasswordSize, const char* newPassword, const int newPasswordSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated)
        {
            return INVALID_ARGUMENT;
        }
        if (oldPassword == nullptr || oldPasswordSize <= 0 || newPassword == nullptr || newPasswordSize <= 0)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, oldPassword, oldPasswordSize))
        {
            return INVALID_ARGUMENT;
        }

        const std::vector<unsigned char> masterPubBody = buildOwnMasterPubBody();
        std::vector<unsigned char> masterCleartext = impl_->ownPrimeMaster ? encodeMpi(impl_->ownPrimeMaster->secret.GetPrivateExponent()) :
            (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA) ?
            buildRsaSecretKeyCleartext(impl_->ownMasterPrivateKey) : buildEd25519SecretKeyCleartext(impl_->ownEd25519PrivateKey);
        const std::vector<unsigned char> newMasterSecretBody = encryptSecretKeyMaterial(masterPubBody, masterCleartext, newPassword, newPasswordSize, impl_->s2k);
        if (newMasterSecretBody.empty())
        {
            return UNEXPECTED_ERROR;
        }

        std::vector<std::vector<unsigned char>> newSubkeySecretBodies(impl_->ownSubkeys.size());
        for (std::size_t i = 0; i < impl_->ownSubkeys.size(); ++i)
        {
            const PgpOwnSubkey& subkey = impl_->ownSubkeys[i];
            const std::vector<unsigned char> subkeyPubBody = buildOwnSubkeyPubBody(static_cast<int>(i));
            const std::vector<unsigned char> subkeyCleartext = subkey.primeKey ? encodeMpi(subkey.primeKey->secret.GetPrivateExponent()) :
                (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA) ?
                buildRsaSecretKeyCleartext(subkey.rsaPrivateKey) :
                (subkey.isEd25519Sign ? buildEd25519SecretKeyCleartext(subkey.ed25519PrivateKey) : buildX25519SecretKeyCleartext(subkey.x25519PrivateKey));
            newSubkeySecretBodies[i] = encryptSecretKeyMaterial(subkeyPubBody, subkeyCleartext, newPassword, newPasswordSize, impl_->s2k);
            if (newSubkeySecretBodies[i].empty())
            {
                return UNEXPECTED_ERROR;
            }
        }

        impl_->ownMasterSecretPacketBody = newMasterSecretBody;
        for (std::size_t i = 0; i < impl_->ownSubkeys.size(); ++i)
        {
            impl_->ownSubkeys[i].secretPacketBody = newSubkeySecretBodies[i];
        }
        CryptoPP::SHA256().CalculateDigest(impl_->passwordCheckHash, reinterpret_cast<const CryptoPP::byte*>(newPassword), static_cast<std::size_t>(newPasswordSize));
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::ImportPeerPublicKey(const unsigned char* keyBlockBuffer, const int keyBlockBufferSize)
{
    try
    {
        if (!impl_ || keyBlockBuffer == nullptr || keyBlockBufferSize <= 0)
        {
            return INVALID_ARGUMENT;
        }

        std::vector<unsigned char> binary;
        if (!decodeKeyBlockToBinary(keyBlockBuffer, keyBlockBufferSize, binary))
        {
            return INVALID_DATA;
        }

        ParsedPeerPublicKeyBlock parsed;
        if (!parsePeerPublicKeyBlock(binary, parsed))
        {
            return INVALID_DATA;
        }

        impl_->peerEcdsaKey = parsed.masterEcdsa;
        impl_->peerPrimeEcdhKey = parsed.ecdhKey;
        impl_->peerCanEncrypt = parsed.haveSubkey;
        impl_->peerMasterAlgorithm = parsed.masterAlgorithm;
        impl_->peerSubkeyAlgorithm = parsed.subkeyAlgorithm;
        if (parsed.masterAlgorithm == PGP_KEY_ALGORITHM_RSA)
        {
            impl_->peerMasterPublicKey = parsed.masterRsaKey;
        }
        else
        {
            std::memcpy(impl_->peerEd25519PublicKey, parsed.masterEd25519Key, 32);
        }
        std::memcpy(impl_->peerMasterKeyId, parsed.masterKeyId, 8);
        std::memcpy(impl_->peerMasterFingerprint, parsed.masterFingerprint, 20);

        if (parsed.subkeyAlgorithm == PGP_KEY_ALGORITHM_RSA)
        {
            impl_->peerSubkeyPublicKey = parsed.subkeyRsaKey;
        }
        else
        {
            std::memcpy(impl_->peerX25519PublicKey, parsed.subkeyX25519Key, 32);
        }
        std::memcpy(impl_->peerSubkeyFingerprint, parsed.subkeyFingerprint, 20);
        std::memcpy(impl_->peerSubkeyKeyId, parsed.subkeyKeyId, 8);

        impl_->peerUserIds = parsed.userIds;
        impl_->peerSubkeys = std::move(parsed.subkeys);
        impl_->peerAdsks = std::move(parsed.adsks);

        impl_->peerKeyImported = true;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetPeerUserIdCount(void) const
{
    try
    {
        return (!impl_ || !impl_->peerKeyImported) ? 0 : static_cast<int>(impl_->peerUserIds.size());
    }
    catch (...)
    {
        return 0;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetPeerUserId(const int userIdIndex, char* outputBuffer, const int outputBufferCapacity, int* outputBufferSize) const
{
    try
    {
        if (!impl_ || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (userIdIndex < 0 || userIdIndex >= static_cast<int>(impl_->peerUserIds.size()))
        {
            return INVALID_ARGUMENT;
        }
        const std::string& uidText = impl_->peerUserIds[static_cast<std::size_t>(userIdIndex)].uidText;
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(uidText.size()))
        {
            *outputBufferSize = static_cast<int>(uidText.size());
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, uidText.data(), uidText.size());
        *outputBufferSize = static_cast<int>(uidText.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetPeerSubkeyCount(void) const
{
    try
    {
        return (!impl_ || !impl_->peerKeyImported) ? 0 : static_cast<int>(impl_->peerSubkeys.size());
    }
    catch (...)
    {
        return 0;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetPeerSubkeyKeyId(const int subkeyIndex, char* outputBuffer, const int outputBufferCapacity) const
{
    try
    {
        if (!impl_ || outputBuffer == nullptr || outputBufferCapacity < 17)
        {
            return BUFFER_TOO_SMALL;
        }
        if (subkeyIndex < 0 || subkeyIndex >= static_cast<int>(impl_->peerSubkeys.size()))
        {
            return INVALID_ARGUMENT;
        }
        static const char* hexDigits = "0123456789ABCDEF";
        const unsigned char* keyId = impl_->peerSubkeys[static_cast<std::size_t>(subkeyIndex)].keyId;
        for (int i = 0; i < 8; ++i)
        {
            outputBuffer[i * 2] = hexDigits[(keyId[i] >> 4) & 0xF];
            outputBuffer[i * 2 + 1] = hexDigits[keyId[i] & 0xF];
        }
        outputBuffer[16] = '\0';
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetPeerKeyId(char* outputBuffer, const int outputBufferCapacity) const
{
    try
    {
        if (!impl_ || outputBuffer == nullptr || outputBufferCapacity < 17)
        {
            return BUFFER_TOO_SMALL;
        }
        if (!impl_->peerKeyImported)
        {
            outputBuffer[0] = '\0';
            return NO_ERROR;
        }
        static const char* hexDigits = "0123456789ABCDEF";
        for (int i = 0; i < 8; ++i)
        {
            outputBuffer[i * 2] = hexDigits[(impl_->peerMasterKeyId[i] >> 4) & 0xF];
            outputBuffer[i * 2 + 1] = hexDigits[impl_->peerMasterKeyId[i] & 0xF];
        }
        outputBuffer[16] = '\0';
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::ImportAdditionalRecipientPublicKey(const unsigned char* keyBlockBuffer, const int keyBlockBufferSize)
{
    try
    {
        if (!impl_ || !impl_->peerKeyImported || keyBlockBuffer == nullptr || keyBlockBufferSize <= 0)
        {
            return INVALID_ARGUMENT;
        }

        std::vector<unsigned char> binary;
        if (!decodeKeyBlockToBinary(keyBlockBuffer, keyBlockBufferSize, binary))
        {
            return INVALID_DATA;
        }

        ParsedPeerPublicKeyBlock parsed;
        if (!parsePeerPublicKeyBlock(binary, parsed) || !parsed.haveSubkey)
        {
            return INVALID_DATA;
        }

        PgpEncryptionRecipient recipient;
        recipient.algorithm = parsed.subkeyAlgorithm;
        recipient.ecdhKey = parsed.ecdhKey;
        if (parsed.subkeyAlgorithm == PGP_KEY_ALGORITHM_RSA)
        {
            recipient.rsaPublicKey = parsed.subkeyRsaKey;
            std::memcpy(recipient.rsaKeyId, parsed.subkeyKeyId, 8);
            std::memcpy(recipient.rsaFingerprint, parsed.subkeyFingerprint, 20);
        }
        else
        {
            std::memcpy(recipient.x25519PublicKey, parsed.subkeyX25519Key, 32);
            std::memcpy(recipient.x25519KeyId, parsed.subkeyKeyId, 8);
            std::memcpy(recipient.x25519Fingerprint, parsed.subkeyFingerprint, 20);
        }

        impl_->additionalRecipients.reserve(impl_->additionalRecipients.size() + 1 + parsed.adsks.size());
        impl_->additionalRecipients.push_back(std::move(recipient));
        impl_->additionalRecipients.insert(impl_->additionalRecipients.end(),
                                           std::make_move_iterator(parsed.adsks.begin()), std::make_move_iterator(parsed.adsks.end()));
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

namespace
{
template<class String>
void appendHkpEscaped(String& output, const std::string& input)
{
    constexpr char hex[] = "0123456789ABCDEF";
    for (const unsigned char ch : input)
    {
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
            ch == '-' || ch == '_' || ch == '.' || ch == '~')
        {
            output += ch;
        }
        else
        {
            output += '%';
            output += hex[ch >> 4];
            output += hex[ch & 15];
        }
    }
}

int requestHkp(const char* keyserverUrl, int keyserverUrlSize, const std::wstring& target,
               const std::string& postBody, std::size_t maxResponseSize, DWORD& status, std::string& response)
{
    if (keyserverUrl == nullptr || keyserverUrlSize <= 0 || std::memchr(keyserverUrl, '\0', keyserverUrlSize))
    {
        return INVALID_ARGUMENT;
    }
    try
    {
        std::string url(keyserverUrl, keyserverUrlSize);
        const bool secure = _strnicmp(url.c_str(), "hkps://", 7) == 0;
        if (!secure && _strnicmp(url.c_str(), "hkp://", 6) != 0)
        {
            return INVALID_ARGUMENT;
        }
        const std::size_t authorityStart = secure ? 7 : 6;
        const std::size_t authorityEnd = url.find_first_of("/?#", authorityStart);
        const std::string authority = url.substr(authorityStart, authorityEnd - authorityStart);
        if (authority.empty() || authority.find_first_of("@\\ \r\n\t") != std::string::npos ||
            (authorityEnd != std::string::npos && url.substr(authorityEnd) != "/"))
        {
            return INVALID_ARGUMENT;
        }
        const auto ipv6End = authority.find(']');
        const bool explicitPort = authority.find(':', ipv6End == std::string::npos ? 0 : ipv6End + 1) != std::string::npos;
        const std::string httpUrl = (secure ? "https://" : "http://") + authority;
        std::wstring wideUrl;
        if (!convertUtf8PathToWide(httpUrl.c_str(), wideUrl))
        {
            return INVALID_ARGUMENT;
        }
        URL_COMPONENTSW parts = {};
        parts.dwStructSize = sizeof(parts);
        parts.dwHostNameLength = static_cast<DWORD>(-1);
        if (!WinHttpCrackUrl(wideUrl.c_str(), 0, 0, &parts) || parts.dwHostNameLength == 0 || parts.nPort == 0)
        {
            return INVALID_ARGUMENT;
        }
        const INTERNET_PORT port = !secure && !explicitPort ? 11371 : parts.nPort;
        const std::wstring host(parts.lpszHostName, parts.dwHostNameLength);
        using HttpHandle = std::unique_ptr<void, decltype(&WinHttpCloseHandle)>;
        const HttpHandle session(WinHttpOpen(L"CryptoAPI-HKP/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                             WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0), &WinHttpCloseHandle);
        if (!session || !WinHttpSetTimeouts(session.get(), 10000, 10000, 10000, 10000))
        {
            return UNEXPECTED_ERROR;
        }
        const HttpHandle connection(WinHttpConnect(session.get(), host.c_str(), port, 0), &WinHttpCloseHandle);
        if (!connection)
        {
            return UNEXPECTED_ERROR;
        }
        const HttpHandle request(WinHttpOpenRequest(connection.get(), postBody.empty() ? L"GET" : L"POST", target.c_str(), nullptr,
                                                     WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                     secure ? WINHTTP_FLAG_SECURE : 0), &WinHttpCloseHandle);
        const DWORD bodySize = static_cast<DWORD>(postBody.size());
        const wchar_t* headers = postBody.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : L"Content-Type: application/x-www-form-urlencoded";
        DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if (!request || !WinHttpSetOption(request.get(), WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy)) ||
            !WinHttpSendRequest(request.get(), headers, postBody.empty() ? 0 : static_cast<DWORD>(-1),
                                postBody.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(postBody.data()),
                                bodySize, bodySize, 0) ||
            !WinHttpReceiveResponse(request.get(), nullptr))
        {
            return UNEXPECTED_ERROR;
        }
        DWORD statusSize = sizeof(status);
        if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                 WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX))
        {
            return UNEXPECTED_ERROR;
        }
        if (status != HTTP_STATUS_OK || maxResponseSize == 0)
        {
            return NO_ERROR;
        }
        char chunk[8192];
        for (;;)
        {
            DWORD read = 0;
            if (!WinHttpReadData(request.get(), chunk, sizeof(chunk), &read))
            {
                return UNEXPECTED_ERROR;
            }
            if (read == 0)
            {
                break;
            }
            if (response.size() + read > maxResponseSize)
            {
                return INVALID_DATA;
            }
            response.append(chunk, read);
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}

bool normalizeHkpFingerprint(const char* fingerprint, int size, std::string& normalized)
{
    if (fingerprint == nullptr || size != 40)
    {
        return false;
    }
    normalized.clear();
    for (int index = 0; index < size; ++index)
    {
        const char ch = fingerprint[index];
        if ((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'F'))
        {
            normalized += ch;
        }
        else if (ch >= 'a' && ch <= 'f')
        {
            normalized += static_cast<char>(ch - 'a' + 'A');
        }
        else
        {
            return false;
        }
    }
    return true;
}

std::string formatHkpFingerprint(const unsigned char fingerprint[20])
{
    constexpr char hex[] = "0123456789ABCDEF";
    std::string value;
    for (int index = 0; index < 20; ++index)
    {
        value += hex[fingerprint[index] >> 4];
        value += hex[fingerprint[index] & 15];
    }
    return value;
}

int fetchHkpPublicKey(const char* url, int urlSize, const std::string& fingerprint,
                      bool& found, std::string& response, std::vector<unsigned char>& binary)
{
    std::wstring target = L"/pks/lookup?op=get&search=0x";
    target.append(fingerprint.begin(), fingerprint.end());
    DWORD httpStatus = 0;
    const int status = requestHkp(url, urlSize, target, {}, 1024 * 1024, httpStatus, response);
    if (status != NO_ERROR || httpStatus == HTTP_STATUS_NOT_FOUND)
    {
        return status;
    }
    if (httpStatus != HTTP_STATUS_OK)
    {
        return UNEXPECTED_ERROR;
    }
    constexpr char header[] = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
    if (response.compare(0, sizeof(header) - 1, header) != 0 ||
        !decodeKeyBlockToBinary(reinterpret_cast<const unsigned char*>(response.data()), static_cast<int>(response.size()), binary))
    {
        return INVALID_DATA;
    }
    std::size_t pos = 0;
    unsigned char tag = 0;
    std::size_t length = 0;
    if (!readPacketHeader(binary, pos, tag, length) || tag != PGP_TAG_PUBLIC_KEY ||
        length < 6 || length > 65535 || length > binary.size() - pos || binary[pos] != 4)
    {
        return INVALID_DATA;
    }
    unsigned char actual[20];
    unsigned char keyId[8];
    const std::vector<unsigned char> primary(binary.begin() + pos, binary.begin() + pos + length);
    computeFingerprintAndKeyId(primary, actual, keyId);
    if (formatHkpFingerprint(actual) != fingerprint)
    {
        return INVALID_DATA;
    }
    pos += length;
    while (pos < binary.size())
    {
        if (!readPacketHeader(binary, pos, tag, length) || length > binary.size() - pos ||
            tag == PGP_TAG_PUBLIC_KEY || tag == PGP_TAG_SECRET_KEY || tag == PGP_TAG_SECRET_SUBKEY)
        {
            return INVALID_DATA;
        }
        pos += length;
    }
    // Return only the packet sequence checked above, even if the server appended more armor.
    response = armorEncode("PGP PUBLIC KEY BLOCK", binary);
    found = true;
    return NO_ERROR;
}

bool verifyHkpPeerUpdate(const std::vector<unsigned char>& binary, const ParsedPeerPublicKeyBlock& parsed)
{
    std::size_t pos = 0;
    unsigned char tag = 0;
    std::size_t length = 0;
    if (!readPacketHeader(binary, pos, tag, length))
    {
        return false;
    }
    const std::vector<unsigned char> master(binary.begin() + pos, binary.begin() + pos + length);
    pos += length;
    unsigned char ownerTag = tag;
    std::vector<unsigned char> document;
    std::set<std::pair<unsigned char, std::vector<unsigned char>>> subjects;
    bool certified = true;
    while (pos < binary.size())
    {
        const std::size_t packetStart = pos;
        if (!readPacketHeader(binary, pos, tag, length))
        {
            return false;
        }
        const auto end = pos + length;
        if (tag == PGP_TAG_USER_ID || tag == PGP_TAG_PUBLIC_SUBKEY || tag == PGP_TAG_USER_ATTRIBUTE)
        {
            if (!certified)
            {
                return false;
            }
            ownerTag = tag;
            certified = tag == PGP_TAG_USER_ATTRIBUTE;
            if (!certified)
            {
                const std::vector<unsigned char> body(binary.begin() + pos, binary.begin() + end);
                if (!subjects.emplace(tag, body).second)
                {
                    return false;
                }
                document = tag == PGP_TAG_USER_ID ? buildUserIdCertificationDocument(master, body)
                                                  : buildSubkeyBindingDocument(master, body);
            }
        }
        else if (tag == PGP_TAG_SIGNATURE)
        {
            if (length < 2)
            {
                return false;
            }
            const unsigned char type = binary[pos + 1];
            // The native peer model has no primary-revocation state. Do not apply such a block.
            if (type == 0x20)
            {
                return false;
            }
            const bool uidCertification = ownerTag == PGP_TAG_USER_ID && type >= 0x10 && type <= 0x13;
            const bool subkeyBinding = ownerTag == PGP_TAG_PUBLIC_SUBKEY && type == 0x18;
            const bool uidRevocation = ownerTag == PGP_TAG_USER_ID && type == 0x30;
            const bool subkeyRevocation = ownerTag == PGP_TAG_PUBLIC_SUBKEY && type == 0x28;
            const bool revocation = uidRevocation || subkeyRevocation;
            if (uidCertification || subkeyBinding || revocation)
            {
                const std::vector<unsigned char> signature(binary.begin() + packetStart, binary.begin() + end);
                if (!verifyPeerKeySignature(parsed, document, signature))
                {
                    unsigned char issuer[8];
                    const bool thirdPartyRevocation = uidRevocation && findIssuerKeyIdOfSignaturePacket(signature, issuer) &&
                        std::memcmp(issuer, parsed.masterKeyId, sizeof(issuer)) != 0;
                    if (!uidCertification && !thirdPartyRevocation)
                    {
                        return false;
                    }
                }
                else if (!revocation)
                {
                    certified = true;
                }
            }
        }
        pos = end;
    }
    return certified;
}
} // namespace

int CPgpEngine::SearchKeys(const char* keyserverUrl, int keyserverUrlSize, const char* query, int querySize,
                           int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const
{
    if (outputBufferSize == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *outputBufferSize = 0;
    if (query == nullptr || querySize <= 0 || outputBufferCapacity < 0 || std::memchr(query, '\0', querySize) ||
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, query, querySize, nullptr, 0))
    {
        return INVALID_ARGUMENT;
    }
    try
    {
        std::wstring target = L"/pks/lookup?op=index&options=mr&fingerprint=on&search=";
        appendHkpEscaped(target, std::string(query, querySize));
        DWORD httpStatus = 0;
        std::string records;
        const int status = requestHkp(keyserverUrl, keyserverUrlSize, target, {}, 1024 * 1024, httpStatus, records);
        if (status != NO_ERROR)
        {
            return status;
        }
        if (httpStatus == HTTP_STATUS_NOT_FOUND)
        {
            records = "info:1:0\n";
        }
        else if (httpStatus != HTTP_STATUS_OK)
        {
            return UNEXPECTED_ERROR;
        }
        if (records.compare(0, 7, "info:1:") != 0 || records.find('\0') != std::string::npos)
        {
            return INVALID_DATA;
        }
        return writeInspectionRecords(records, outputBufferCapacity, outputBuffer, outputBufferSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}

int CPgpEngine::ReceiveKey(const char* keyserverUrl, int keyserverUrlSize, const char* fingerprint, int fingerprintSize,
                           bool* found, int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const
{
    if (found == nullptr || outputBufferSize == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *found = false;
    *outputBufferSize = 0;
    try
    {
        std::string normalized;
        if (outputBufferCapacity < 0 || !normalizeHkpFingerprint(fingerprint, fingerprintSize, normalized))
        {
            return INVALID_ARGUMENT;
        }
        std::string response;
        std::vector<unsigned char> binary;
        const int status = fetchHkpPublicKey(keyserverUrl, keyserverUrlSize, normalized, *found, response, binary);
        return status == NO_ERROR && *found
            ? writeInspectionRecords(response, outputBufferCapacity, outputBuffer, outputBufferSize)
            : status;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}

int CPgpEngine::SendKey(const char* keyserverUrl, int keyserverUrlSize) const
{
    if (!impl_ || !impl_->ownKeyGenerated)
    {
        return INVALID_ARGUMENT;
    }
    try
    {
        std::vector<unsigned char> publicBlock;
        std::vector<unsigned char> secretBlock;
        renderOwnKeyBlocks(publicBlock, secretBlock);
        std::string body = "keytext=";
        appendHkpEscaped(body, armorEncode("PGP PUBLIC KEY BLOCK", publicBlock));
        if (body.size() > MAXDWORD)
        {
            return INVALID_DATA;
        }
        DWORD httpStatus = 0;
        std::string response;
        const int status = requestHkp(keyserverUrl, keyserverUrlSize, L"/pks/add", body, 0, httpStatus, response);
        if (status != NO_ERROR)
        {
            return status;
        }
        return httpStatus >= 200 && httpStatus < 300 ? NO_ERROR : UNEXPECTED_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}

int CPgpEngine::RefreshPeerKey(const char* keyserverUrl, int keyserverUrlSize, bool* updated)
{
    if (updated == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *updated = false;
    if (!impl_ || !impl_->peerKeyImported)
    {
        return INVALID_ARGUMENT;
    }
    try
    {
        bool found = false;
        std::string response;
        std::vector<unsigned char> binary;
        const int status = fetchHkpPublicKey(keyserverUrl, keyserverUrlSize, formatHkpFingerprint(impl_->peerMasterFingerprint),
                                             found, response, binary);
        if (status != NO_ERROR || !found)
        {
            return status;
        }
        ParsedPeerPublicKeyBlock parsed;
        if (!parsePeerPublicKeyBlock(binary, parsed) || !verifyHkpPeerUpdate(binary, parsed))
        {
            return INVALID_DATA;
        }
        // A server may have an older snapshot. Preserve previously observed revocations.
        for (const auto& subkey : impl_->peerSubkeys)
        {
            if (subkey.isRevoked && std::none_of(parsed.subkeys.begin(), parsed.subkeys.end(), [&](const PgpPeerSubkey& candidate)
                { return candidate.isRevoked && std::memcmp(subkey.fingerprint, candidate.fingerprint, 20) == 0; }))
            {
                return INVALID_DATA;
            }
        }
        for (const auto& uid : impl_->peerUserIds)
        {
            if (uid.isRevoked && std::none_of(parsed.userIds.begin(), parsed.userIds.end(), [&](const PgpPeerUserId& candidate)
                { return candidate.isRevoked && uid.uidText == candidate.uidText; }))
            {
                return INVALID_DATA;
            }
        }
        const int importStatus = ImportPeerPublicKey(binary.data(), static_cast<int>(binary.size()));
        *updated = importStatus == NO_ERROR;
        return importStatus;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}

// -----------------------------------------------------------------------------

int CPgpEngine::AddAdditionalDecryptionSubkey(const unsigned char* keyBlock, int keyBlockSize, const char* fingerprint, int fingerprintSize, const char* password, int passwordSize)
{
    try
    {
        std::string normalized;
        if (!impl_ || !impl_->ownKeyGenerated || keyBlock == nullptr || keyBlockSize <= 0 ||
            password == nullptr || passwordSize <= 0 || !checkPasswordHash(impl_->passwordCheckHash, password, passwordSize) ||
            !normalizeHkpFingerprint(fingerprint, fingerprintSize, normalized))
        {
            return INVALID_ARGUMENT;
        }
        std::vector<unsigned char> binary;
        ParsedPeerPublicKeyBlock source;
        if (!decodeKeyBlockToBinary(keyBlock, keyBlockSize, binary) || !parsePeerPublicKeyBlock(binary, source) ||
            std::memcmp(source.masterFingerprint, impl_->ownMasterFingerprint, 20) == 0)
        {
            return INVALID_DATA;
        }
        const auto found = std::find_if(source.subkeys.begin(), source.subkeys.end(), [&](const auto& subkey)
        {
            return formatHkpFingerprint(subkey.fingerprint) == normalized;
        });
        const auto now = static_cast<std::uint64_t>(std::time(nullptr));
        if (found == source.subkeys.end() || found->isRevoked || found->isAdsk || found->isEd25519 ||
            !found->haveKeyFlags || (found->keyFlags & 0x0C) == 0 ||
            (found->expirationSeconds != 0 && static_cast<std::uint64_t>(found->creationTime) + found->expirationSeconds <= now) ||
            !verifyPeerSubkeySignature(source, *found, found->binding))
        {
            return INVALID_DATA;
        }
        if (std::any_of(impl_->ownAdsks.begin(), impl_->ownAdsks.end(), [&](const auto& entry) { return entry.body == found->publicBody; }))
        {
            return NO_ERROR;
        }

        std::vector<unsigned char> hashedSubpackets;
        appendSubpacket(hashedSubpackets, 27, {0, 4});
        if (found->expirationSeconds != 0)
        {
            appendAll(hashedSubpackets, buildKeyExpirationSubpacket(found->expirationSeconds));
        }
        const auto document = buildSubkeyBindingDocument(buildOwnMasterPubBody(), found->publicBody);
        auto signature = signWithOwnMasterKey(0x18, document, hashedSubpackets);
        if (signature.empty())
        {
            return UNEXPECTED_ERROR;
        }
        impl_->ownAdsks.push_back({found->publicBody, std::move(signature)});
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::AddDesignatedRevoker(const unsigned char* keyBlock, int keyBlockSize, const char* password, int passwordSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || keyBlock == nullptr || keyBlockSize <= 0 ||
            password == nullptr || passwordSize <= 0 || !checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        std::vector<unsigned char> binary;
        ParsedPeerPublicKeyBlock revoker;
        if (!decodeKeyBlockToBinary(keyBlock, keyBlockSize, binary) || !parsePeerPublicKeyBlock(binary, revoker))
        {
            return INVALID_DATA;
        }
        if (std::memcmp(revoker.masterFingerprint, impl_->ownMasterFingerprint, 20) == 0)
        {
            return INVALID_ARGUMENT;
        }

        const unsigned char algorithm = revoker.masterEcdsa ? PGP_ALGO_ECDSA :
            revoker.masterAlgorithm == PGP_KEY_ALGORITHM_RSA ? PGP_ALGO_RSA : PGP_ALGO_EDDSA;
        std::vector<unsigned char> revocationKey{0x80, algorithm};
        revocationKey.insert(revocationKey.end(), revoker.masterFingerprint, revoker.masterFingerprint + 20);
        std::vector<unsigned char> hashedSubpackets;
        appendSubpacket(hashedSubpackets, 12, revocationKey);
        const auto document = buildKeyHashPrefix(buildOwnMasterPubBody());
        auto signature = signWithOwnMasterKey(0x1F, document, hashedSubpackets);
        if (signature.empty())
        {
            return UNEXPECTED_ERROR;
        }
        if (std::find(impl_->ownDirectSignatures.begin(), impl_->ownDirectSignatures.end(), signature) ==
            impl_->ownDirectSignatures.end())
        {
            impl_->ownDirectSignatures.push_back(std::move(signature));
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GenerateDesignatedRevocation(const unsigned char* keyBlock, int keyBlockSize, const char* password, int passwordSize, int capacity, char* output, int* outputSize)
{
    if (outputSize == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *outputSize = 0;
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || keyBlock == nullptr || keyBlockSize <= 0 || capacity < 0 ||
            password == nullptr || passwordSize <= 0 || !checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        std::vector<unsigned char> binary;
        ParsedPeerPublicKeyBlock owner;
        if (!decodeKeyBlockToBinary(keyBlock, keyBlockSize, binary) || !parsePeerPublicKeyBlock(binary, owner) ||
            std::memcmp(owner.masterFingerprint, impl_->ownMasterFingerprint, 20) == 0)
        {
            return INVALID_DATA;
        }
        std::size_t pos = 0;
        std::size_t length = 0;
        unsigned char tag = 0;
        if (!readPacketHeader(binary, pos, tag, length) || tag != PGP_TAG_PUBLIC_KEY ||
            length < 6 || length > 65535 || length > binary.size() - pos)
        {
            return INVALID_DATA;
        }
        const std::vector<unsigned char> master(binary.begin() + pos, binary.begin() + pos + length);
        unsigned char fingerprint[20];
        unsigned char keyId[8];
        computeFingerprintAndKeyId(master, fingerprint, keyId);
        if (std::memcmp(fingerprint, owner.masterFingerprint, sizeof(fingerprint)) != 0)
        {
            return INVALID_DATA;
        }

        const std::size_t insertion = pos + length;
        pos = insertion;
        const auto document = buildKeyHashPrefix(master);
        const unsigned char algorithm = impl_->ownPrimeMaster ? PGP_ALGO_ECDSA :
            impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA ? PGP_ALGO_RSA : PGP_ALGO_EDDSA;
        bool designated = false;
        while (pos < binary.size())
        {
            const auto start = pos;
            if (!readPacketHeader(binary, pos, tag, length) || length > binary.size() - pos ||
                tag == PGP_TAG_PUBLIC_KEY || tag == PGP_TAG_SECRET_KEY || tag == PGP_TAG_SECRET_SUBKEY)
            {
                return INVALID_DATA;
            }
            const auto end = pos + length;
            if (!designated && tag == PGP_TAG_SIGNATURE && length >= 6 &&
                binary[pos] == 4 && binary[pos + 1] == 0x1F)
            {
                const auto hashedLength = readBigEndian16(binary, pos + 4);
                std::size_t sub = pos + 6;
                if (hashedLength > end - sub)
                {
                    return INVALID_DATA;
                }
                const auto hashedEnd = sub + hashedLength;
                while (sub < hashedEnd)
                {
                    std::size_t size = 0;
                    if (!readSignatureSubpacketLength(binary, sub, hashedEnd, size) ||
                        size == 0 || size > hashedEnd - sub)
                    {
                        return INVALID_DATA;
                    }
                    if (size == 23 && (binary[sub] & 0x7F) == 12 && (binary[sub + 1] & 0x80) != 0 &&
                        binary[sub + 2] == algorithm &&
                        std::memcmp(binary.data() + sub + 3, impl_->ownMasterFingerprint, 20) == 0)
                    {
                        const std::vector<unsigned char> signature(binary.begin() + start, binary.begin() + end);
                        bool valid = false;
                        const bool checked = owner.masterEcdsa ? verifyEcdsaDocument(*owner.masterEcdsa, document, signature, &valid) :
                            owner.masterAlgorithm == PGP_KEY_ALGORITHM_RSA
                            ? verifySignaturePacket(owner.masterRsaKey, document, signature, &valid)
                            : verifyEd25519SignaturePacket(owner.masterEd25519Key, document, signature, &valid);
                        designated = checked && valid;
                        break;
                    }
                    sub += size;
                }
            }
            pos = end;
        }
        if (!designated)
        {
            return INVALID_DATA;
        }

        const auto signature = signWithOwnMasterKey(0x20, document, {});
        if (signature.empty())
        {
            return UNEXPECTED_ERROR;
        }
        binary.insert(binary.begin() + insertion, signature.begin(), signature.end());
        const auto armored = armorEncode("PGP PUBLIC KEY BLOCK", binary);
        if (armored.size() > INT_MAX)
        {
            return INVALID_DATA;
        }
        *outputSize = static_cast<int>(armored.size());
        if (output == nullptr || capacity < *outputSize)
        {
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(output, armored.data(), armored.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::AddPhotoId(const unsigned char* jpeg, int jpegSize, const char* password, int passwordSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || jpeg == nullptr || jpegSize < 4 ||
            jpegSize > 1024 * 1024 || password == nullptr || passwordSize <= 0 ||
            !checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }
        if (jpeg[0] != 0xFF || jpeg[1] != 0xD8 || jpeg[jpegSize - 2] != 0xFF || jpeg[jpegSize - 1] != 0xD9)
        {
            return INVALID_DATA;
        }

        PgpOwnSignedPacket photo;
        std::vector<unsigned char> attributeHeader(16, 0);
        attributeHeader[0] = 16;
        attributeHeader[2] = 1;
        attributeHeader[3] = 1;
        attributeHeader.insert(attributeHeader.end(), jpeg, jpeg + jpegSize);
        appendSubpacket(photo.body, 1, attributeHeader);
        const auto master = buildOwnMasterPubBody();
        const auto document = buildUserIdCertificationDocument(master, photo.body, 0xD1);
        photo.certification = signWithOwnMasterKey(0x13, document, {});
        if (photo.certification.empty())
        {
            return UNEXPECTED_ERROR;
        }
        impl_->ownPhotos.push_back(std::move(photo));
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetKeyBlockJpegPhoto(const unsigned char* keyBlock, int keyBlockSize, int photoIndex, int capacity, unsigned char* output, int* outputSize) const
{
    if (outputSize == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *outputSize = 0;
    try
    {
        if (keyBlock == nullptr || keyBlockSize <= 0 || photoIndex < 0 || capacity < 0)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<unsigned char> binary;
        if (!decodeKeyBlockToBinary(keyBlock, keyBlockSize, binary))
        {
            return INVALID_DATA;
        }
        std::size_t pos = 0;
        std::size_t length = 0;
        unsigned char tag = 0;
        if (!readPacketHeader(binary, pos, tag, length) || tag != PGP_TAG_PUBLIC_KEY ||
            length < 6 || length > binary.size() - pos)
        {
            return INVALID_DATA;
        }
        pos += length;
        const unsigned char* photo = nullptr;
        int photoSize = 0;
        while (pos < binary.size())
        {
            if (!readPacketHeader(binary, pos, tag, length) || length > binary.size() - pos ||
                tag == PGP_TAG_PUBLIC_KEY || tag == PGP_TAG_SECRET_KEY || tag == PGP_TAG_SECRET_SUBKEY)
            {
                return INVALID_DATA;
            }
            const auto end = pos + length;
            if (tag == PGP_TAG_USER_ATTRIBUTE)
            {
                while (pos < end)
                {
                    std::size_t attributeSize = 0;
                    if (!readSignatureSubpacketLength(binary, pos, end, attributeSize) ||
                        attributeSize == 0 || attributeSize > end - pos)
                    {
                        return INVALID_DATA;
                    }
                    if (binary[pos] == 1)
                    {
                        if (attributeSize < 5)
                        {
                            return INVALID_DATA;
                        }
                        const auto* header = binary.data() + pos + 1;
                        const std::size_t headerSize = header[0] | (std::size_t(header[1]) << 8);
                        if (headerSize < 4 || headerSize >= attributeSize - 1)
                        {
                            return INVALID_DATA;
                        }
                        if (header[2] == 1 && header[3] == 1)
                        {
                            if (headerSize != 16 || attributeSize - 1 - headerSize < 2 ||
                                header[headerSize] != 0xFF || header[headerSize + 1] != 0xD8)
                            {
                                return INVALID_DATA;
                            }
                            if (photoIndex-- == 0)
                            {
                                photo = header + headerSize;
                                photoSize = static_cast<int>(attributeSize - 1 - headerSize);
                            }
                        }
                    }
                    pos += attributeSize;
                }
            }
            pos = end;
        }
        if (photo == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        *outputSize = photoSize;
        if (output == nullptr || capacity < photoSize)
        {
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(output, photo, photoSize);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::ImportPeerPublicKeyFromKbx(const char* filePath, const char* fingerprint, int fingerprintSize, bool* found)
{
    if (found == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *found = false;
    try
    {
        std::wstring path;
        std::string normalized;
        if (!impl_ || !convertUtf8PathToWide(filePath, path) || path.empty() ||
            !normalizeHkpFingerprint(fingerprint, fingerprintSize, normalized))
        {
            return INVALID_ARGUMENT;
        }

        constexpr std::streamoff maxKbxSize = 64 * 1024 * 1024;
        constexpr std::size_t headerSize = 32;
        std::ifstream input(std::filesystem::path(path), std::ios::binary | std::ios::ate);
        if (!input)
        {
            return FILE_IO_ERROR;
        }
        const auto fileSize = input.tellg();
        if (fileSize == std::streampos(-1))
        {
            return FILE_IO_ERROR;
        }
        if (fileSize < static_cast<std::streamoff>(headerSize) || fileSize > maxKbxSize)
        {
            return INVALID_DATA;
        }
        std::vector<unsigned char> file(static_cast<std::size_t>(fileSize));
        input.seekg(0);
        if (!input.read(reinterpret_cast<char*>(file.data()), static_cast<std::streamsize>(file.size())))
        {
            return FILE_IO_ERROR;
        }

        const auto readU32 = [](const unsigned char* bytes)
        {
            return (std::uint32_t(bytes[0]) << 24) | (std::uint32_t(bytes[1]) << 16) |
                   (std::uint32_t(bytes[2]) << 8) | std::uint32_t(bytes[3]);
        };
        if (readU32(file.data()) != headerSize || file[4] != 1 || file[5] != 1 ||
            std::memcmp(file.data() + 8, "KBXf", 4) != 0)
        {
            return INVALID_DATA;
        }

        std::vector<unsigned char> selected;
        for (std::size_t offset = headerSize; offset < file.size();)
        {
            const auto* blob = file.data() + offset;
            if (file.size() - offset < 5)
            {
                return INVALID_DATA;
            }
            const std::size_t blobSize = readU32(blob);
            if (blobSize < 5 || blobSize > file.size() - offset || blob[4] == 1)
            {
                return INVALID_DATA;
            }
            offset += blobSize;
            if (blob[4] != 2)
            {
                continue;
            }

            constexpr std::size_t checksumSize = CryptoPP::SHA1::DIGESTSIZE;
            if (blobSize < 20 + checksumSize)
            {
                return INVALID_DATA;
            }
            if (blob[5] != 1 && blob[5] != 2)
            {
                return NOT_IMPLEMENTED;
            }
            const std::size_t keyCount = (std::size_t(blob[16]) << 8) | blob[17];
            const std::size_t keyInfoSize = (std::size_t(blob[18]) << 8) | blob[19];
            const std::size_t dataOffset = readU32(blob + 8);
            const std::size_t dataSize = readU32(blob + 12);
            const std::size_t checksumOffset = blobSize - checksumSize;
            if (keyCount == 0 || keyInfoSize < (blob[5] == 1 ? 28u : 56u) ||
                dataOffset < 20 || dataOffset > checksumOffset ||
                keyCount > (dataOffset - 20) / keyInfoSize ||
                dataSize == 0 || dataSize > checksumOffset - dataOffset)
            {
                return INVALID_DATA;
            }
            if ((blob[5] == 2 && (blob[53] & 0x80) != 0) ||
                formatHkpFingerprint(blob + 20) != normalized)
            {
                continue;
            }

            unsigned char checksum[checksumSize];
            CryptoPP::SHA1().CalculateDigest(checksum, blob, checksumOffset);
            if (!selected.empty() || (blob[7] & 1) != 0 ||
                std::memcmp(checksum, blob + checksumOffset, checksumSize) != 0)
            {
                return INVALID_DATA;
            }
            selected.assign(blob + dataOffset, blob + dataOffset + dataSize);
            std::size_t pos = 0;
            std::size_t length = 0;
            unsigned char tag = 0;
            if (!readPacketHeader(selected, pos, tag, length) || tag != PGP_TAG_PUBLIC_KEY ||
                length < 6 || length > 65535 || length > selected.size() - pos || selected[pos] != 4)
            {
                return INVALID_DATA;
            }
            unsigned char actual[20];
            unsigned char keyId[8];
            const std::vector<unsigned char> primary(selected.begin() + pos, selected.begin() + pos + length);
            computeFingerprintAndKeyId(primary, actual, keyId);
            if (formatHkpFingerprint(actual) != normalized)
            {
                return INVALID_DATA;
            }
            pos += length;
            while (pos < selected.size())
            {
                if (!readPacketHeader(selected, pos, tag, length) || length > selected.size() - pos ||
                    tag == PGP_TAG_PUBLIC_KEY || tag == PGP_TAG_SECRET_KEY || tag == PGP_TAG_SECRET_SUBKEY)
                {
                    return INVALID_DATA;
                }
                pos += length;
            }
        }

        if (selected.empty())
        {
            return NO_ERROR;
        }
        const int status = ImportPeerPublicKey(selected.data(), static_cast<int>(selected.size()));
        *found = status == NO_ERROR;
        return status;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

namespace
{
constexpr std::streamoff maxSavedIdentitySize = 4 * 1024 * 1024;

struct SensitiveIdentityBytes
{
    std::vector<unsigned char> data;
    ~SensitiveIdentityBytes()
    {
        if (!data.empty())
        {
            SecureZeroMemory(data.data(), data.size());
        }
    }
};

bool unlockNativeSecretMaterial(const std::vector<unsigned char>& body, std::size_t pos, const char* password,
                                int passwordSize, std::vector<unsigned char>& plaintext)
{
    if (pos > body.size() || body.size() - pos <= 29 + 20 ||
        body[pos] != 254 || body[pos + 2] != 3)
    {
        return false;
    }
    const auto cipher = body[pos + 1];
    const auto hash = body[pos + 3];
    if (cipher < PGP_SYMMETRIC_AES128 || cipher > PGP_SYMMETRIC_AES256 ||
        hash < PGP_S2K_HASH_SHA256 || hash > PGP_S2K_HASH_SHA224)
    {
        return false;
    }
    const auto keySize = pgpSymmetricSessionKeyLength(body[pos + 1]);
    const PgpS2kParameters s2k{body[pos + 12], static_cast<PgpS2kHashAlgorithm>(hash),
                             static_cast<PgpSymmetricAlgorithm>(cipher)};
    SensitiveIdentityBytes key{deriveS2kKey(password, passwordSize, body.data() + pos + 4, s2k, keySize)};
    if (key.data.size() != keySize)
    {
        return false;
    }
    plaintext.resize(body.size() - pos - 29);
    CryptoPP::CFB_Mode<CryptoPP::AES>::Decryption decrypt;
    decrypt.SetKeyWithIV(key.data.data(), key.data.size(), body.data() + pos + 13, 16);
    decrypt.ProcessData(plaintext.data(), body.data() + pos + 29, plaintext.size());
    const std::size_t mpiSize = plaintext.size() - 20;
    unsigned char digest[20];
    CryptoPP::SHA1().CalculateDigest(digest, plaintext.data(), mpiSize);
    return CryptoPP::VerifyBufsEqual(digest, plaintext.data() + mpiSize, sizeof(digest));
}

bool unlockNativeRsaPacket(const std::vector<unsigned char>& body, const char* password, int passwordSize,
                           std::vector<unsigned char>& publicBody, CryptoPP::RSA::PrivateKey& privateKey)
{
    if (body.size() < 6 || body[0] != 4 || body[5] != PGP_ALGO_RSA)
    {
        return false;
    }
    std::size_t pos = 6;
    CryptoPP::Integer n, e;
    SensitiveIdentityBytes unlocked;
    if (!readMpi(body, pos, n) || !readMpi(body, pos, e) ||
        !unlockNativeSecretMaterial(body, pos, password, passwordSize, unlocked.data))
    {
        return false;
    }
    const auto& plaintext = unlocked.data;
    const auto mpiSize = plaintext.size() - 20;
    std::size_t mpi = 0;
    CryptoPP::Integer d, p, q, u;
    const CryptoPP::Integer one = CryptoPP::Integer::One();
    if (!readMpi(plaintext, mpi, d) || !readMpi(plaintext, mpi, p) || !readMpi(plaintext, mpi, q) ||
        !readMpi(plaintext, mpi, u) || mpi != mpiSize || p <= one || q <= one || p * q != n ||
        (u * p) % q != one)
    {
        return false;
    }
    privateKey.Initialize(n, e, d, p, q, d % (p - one), d % (q - one), q.InverseMod(p));
    CryptoPP::AutoSeededRandomPool rng;
    if (!privateKey.Validate(rng, 2))
    {
        return false;
    }
    publicBody.assign(body.begin(), body.begin() + pos);
    return true;
}

std::shared_ptr<const PgpOwnPrimeKey> unlockNativePrimePacket(const std::vector<unsigned char>& body, const char* password, int passwordSize)
{
    if (body.size() < 10 || body[0] != 4 || (body[5] != PGP_ALGO_ECDSA && body[5] != PGP_ALGO_ECDH))
    {
        return {};
    }
    const std::size_t mpi = 7 + body[6];
    if (mpi + 2 > body.size())
    {
        return {};
    }
    const auto width = (readBigEndian16(body, mpi) + 7u) / 8;
    std::size_t protection = mpi + 2 + width;
    if (body[5] == PGP_ALGO_ECDH)
    {
        protection += 4;
    }
    if (protection >= body.size())
    {
        return {};
    }
    auto key = std::make_shared<PgpOwnPrimeKey>();
    key->publicBody.assign(body.begin(), body.begin() + protection);
    std::shared_ptr<const PgpEcdsaPublicKey> publicKey;
    if (body[5] == PGP_ALGO_ECDH)
    {
        key->ecdh = parsePrimeEcdhPublicKey(key->publicBody);
        if (key->ecdh)
        {
            publicKey = key->ecdh->key;
        }
    }
    else
    {
        publicKey = parsePrimeEcPoint(key->publicBody, PGP_ALGO_ECDSA);
    }
    SensitiveIdentityBytes clear;
    if (!publicKey || !unlockNativeSecretMaterial(body, protection, password, passwordSize, clear.data))
    {
        return {};
    }
    std::size_t scalarPos = 0;
    CryptoPP::Integer scalar;
    const auto& parameters = publicKey->GetGroupParameters();
    if (!readMpi(clear.data, scalarPos, scalar) || scalarPos != clear.data.size() - 20 ||
        scalar <= 0 || scalar >= parameters.GetSubgroupOrder())
    {
        return {};
    }
    key->secret.Initialize(parameters, scalar);
    PgpEcdsaPublicKey calculated;
    key->secret.MakePublicKey(calculated);
    if (!(calculated.GetPublicElement() == publicKey->GetPublicElement()))
    {
        return {};
    }
    const auto fieldWidth = parameters.GetCurve().GetField().MaxElementByteLength();
    key->hash = fieldWidth <= 32 ? 8 : fieldWidth <= 48 ? 9 : 10;
    return key;
}
// -----------------------------------------------------------------------------

bool unlockNativeCurvePacket(const std::vector<unsigned char>& body, const char* password, int passwordSize,
                             bool signing, std::vector<unsigned char>& publicBody,
                             unsigned char privateKey[32], unsigned char publicKey[32])
{
    const auto* oid = signing ? PGP_ED25519_OID : PGP_X25519_OID;
    const auto oidSize = signing ? sizeof(PGP_ED25519_OID) : sizeof(PGP_X25519_OID);
    std::size_t pos = 7 + oidSize;
    if (body.size() < pos || body[0] != 4 || body[5] != (signing ? PGP_ALGO_EDDSA : PGP_ALGO_ECDH) ||
        body[6] != oidSize || std::memcmp(body.data() + 7, oid, oidSize) != 0 ||
        !readNativePointMpi(body, pos, publicKey))
    {
        return false;
    }
    if (!signing)
    {
        constexpr unsigned char parameters[] = {3, 1, 8, 7};
        if (body.size() - pos < sizeof(parameters) || std::memcmp(body.data() + pos, parameters, sizeof(parameters)) != 0)
        {
            return false;
        }
        pos += sizeof(parameters);
    }
    SensitiveIdentityBytes unlocked;
    CryptoPP::Integer scalar;
    std::size_t mpi = 0;
    if (!unlockNativeSecretMaterial(body, pos, password, passwordSize, unlocked.data) ||
        !readMpi(unlocked.data, mpi, scalar) || mpi != unlocked.data.size() - 20 || scalar.ByteCount() > 32)
    {
        return false;
    }
    scalar.Encode(privateKey, 32);
    unsigned char derived[32];
    if (signing)
    {
        const CryptoPP::ed25519Signer signer(privateKey);
        const auto& key = static_cast<const CryptoPP::ed25519PrivateKey&>(signer.GetPrivateKey());
        std::memcpy(derived, key.GetPublicKeyBytePtr(), 32);
    }
    else
    {
        CryptoPP::AutoSeededRandomPool rng;
        CryptoPP::x25519().GeneratePublicKey(rng, privateKey, derived);
    }
    if (!CryptoPP::VerifyBufsEqual(publicKey, derived, sizeof(derived)))
    {
        return false;
    }
    publicBody.assign(body.begin(), body.begin() + pos);
    return true;
}

std::uint32_t readIdentityTime(const std::vector<unsigned char>& body, std::size_t offset)
{
    return (static_cast<std::uint32_t>(body[offset]) << 24) |
           (static_cast<std::uint32_t>(body[offset + 1]) << 16) |
           (static_cast<std::uint32_t>(body[offset + 2]) << 8) | body[offset + 3];
}

void readUidFlags(const std::vector<unsigned char>& signatureBody, PgpOwnUserId& uid)
{
    const std::size_t end = 6 + readBigEndian16(signatureBody, 4);
    for (std::size_t pos = 6; pos < end;)
    {
        std::size_t size = 0;
        if (!readSignatureSubpacketLength(signatureBody, pos, end, size) || size == 0 || size > end - pos)
        {
            return;
        }
        const unsigned char type = signatureBody[pos] & 0x7F;
        if (type == 2 && size == 5)
        {
            uid.certCreationTime = readIdentityTime(signatureBody, pos + 1);
        }
        else if (type == 25 && size == 2)
        {
            uid.isPrimary = signatureBody[pos + 1] != 0;
        }
        pos += size;
    }
}
} // namespace

int CPgpEngine::SaveOwnIdentity(const char* directory) const
{
    if (!impl_ || !impl_->ownKeyGenerated || directory == nullptr || *directory == '\0')
    {
        return INVALID_ARGUMENT;
    }
    try
    {
        std::wstring wide;
        if (!convertUtf8PathToWide(directory, wide))
        {
            return INVALID_ARGUMENT;
        }
        const auto folder = std::filesystem::absolute(wide);
        std::filesystem::create_directories(folder);
        const auto destination = folder / (formatHkpFingerprint(impl_->ownMasterFingerprint) + ".asc");
        std::vector<unsigned char> publicBlock, secretBlock;
        renderOwnKeyBlocks(publicBlock, secretBlock);
        const auto armored = armorEncode("PGP PRIVATE KEY BLOCK", secretBlock);
        if (armored.empty() || armored.size() > maxSavedIdentitySize)
        {
            return INVALID_DATA;
        }
        wchar_t temporary[MAX_PATH];
        if (!GetTempFileNameW(folder.c_str(), L"pgp", 0, temporary))
        {
            return FILE_IO_ERROR;
        }
        struct RemoveTemporaryFile
        {
            const wchar_t* path;
            ~RemoveTemporaryFile() { DeleteFileW(path); }
        } cleanup{temporary};
        std::ofstream output(std::filesystem::path(temporary), std::ios::binary | std::ios::trunc);
        output.write(armored.data(), static_cast<std::streamsize>(armored.size()));
        output.close();
        return output && MoveFileW(temporary, destination.c_str()) ? NO_ERROR : FILE_IO_ERROR;
    }
    catch (...)
    {
        return FILE_IO_ERROR;
    }
}

namespace
{
int readSavedIdentity(const std::filesystem::path& path, std::vector<unsigned char>& binary)
{
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input)
    {
        return FILE_IO_ERROR;
    }
    const auto size = input.tellg();
    if (size <= 0 || size > maxSavedIdentitySize)
    {
        return INVALID_DATA;
    }
    std::string armored(static_cast<std::size_t>(size), '\0');
    input.seekg(0);
    if (!input.read(armored.data(), static_cast<std::streamsize>(size)))
    {
        return FILE_IO_ERROR;
    }
    std::string label;
    return armorDecode(armored, label, binary) && label == "PGP PRIVATE KEY BLOCK" ? NO_ERROR : INVALID_DATA;
}

int matchesSavedUid(const std::filesystem::path& path, const std::string& query, bool& matches)
{
    std::vector<unsigned char> binary;
    const int status = readSavedIdentity(path, binary);
    if (status != NO_ERROR)
    {
        return status;
    }
    std::size_t pos = 0;
    unsigned char tag = 0;
    std::size_t length = 0;
    if (!readPacketHeader(binary, pos, tag, length) || tag != PGP_TAG_SECRET_KEY || length > binary.size() - pos)
    {
        return INVALID_DATA;
    }
    pos += length;
    matches = false;
    while (pos < binary.size())
    {
        if (!readPacketHeader(binary, pos, tag, length) || length > binary.size() - pos)
        {
            return INVALID_DATA;
        }
        if (tag == PGP_TAG_USER_ID && !matches)
        {
            const auto begin = binary.begin() + pos;
            const auto end = begin + length;
            matches = std::search(begin, end, query.begin(), query.end(), [](unsigned char a, unsigned char b)
            {
                return std::tolower(a) == std::tolower(b);
            }) != end;
        }
        pos += length;
    }
    return NO_ERROR;
}

int listSavedIdentities(const char* directory, const char* query, int querySize, bool byKeyId,
                        int capacity, char* output, int* outputSize)
{
    if (outputSize == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *outputSize = 0;
    try
    {
        std::wstring wide;
        if (capacity < 0 || !convertUtf8PathToWide(directory, wide) || wide.empty())
        {
            return INVALID_ARGUMENT;
        }
        std::string term;
        if (query != nullptr)
        {
            if (querySize <= 0 || std::memchr(query, '\0', querySize) != nullptr ||
                (byKeyId && querySize != 16) ||
                !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, query, querySize, nullptr, 0))
            {
                return INVALID_ARGUMENT;
            }
            term.assign(query, querySize);
            if (byKeyId)
            {
                for (char& ch : term)
                {
                    if (!std::isxdigit(static_cast<unsigned char>(ch)))
                    {
                        return INVALID_ARGUMENT;
                    }
                    ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
                }
            }
        }
        std::set<std::string> fingerprints;
        for (const auto& entry : std::filesystem::directory_iterator(wide))
        {
            if (entry.path().extension() == L".asc" && !std::filesystem::is_symlink(entry.path()) && std::filesystem::is_regular_file(entry.path()))
            {
                const auto name = pathToUtf8(entry.path().stem());
                std::string fingerprint;
                if (name.size() == 40 && normalizeHkpFingerprint(name.data(), 40, fingerprint))
                {
                    bool matches = term.empty();
                    if (!matches && byKeyId)
                    {
                        matches = fingerprint.compare(24, 16, term) == 0;
                    }
                    else if (!matches)
                    {
                        const int status = matchesSavedUid(entry.path(), term, matches);
                        if (status != NO_ERROR)
                        {
                            return status;
                        }
                    }
                    if (matches)
                    {
                        fingerprints.insert(std::move(fingerprint));
                    }
                }
            }
        }
        std::string rows;
        for (const auto& fingerprint : fingerprints)
        {
            rows += fingerprint;
            rows += '\n';
        }
        if (rows.size() > INT_MAX)
        {
            return INVALID_DATA;
        }
        return writeInspectionRecords(rows, capacity, output, outputSize);
    }
    catch (...)
    {
        return FILE_IO_ERROR;
    }
}
} // namespace

int CPgpEngine::ListOwnIdentities(const char* directory, int capacity, char* output, int* outputSize) const
{
    return listSavedIdentities(directory, nullptr, 0, false, capacity, output, outputSize);
}

int CPgpEngine::FindOwnIdentities(const char* directory, const char* query, int querySize, bool byKeyId,
                                 int capacity, char* output, int* outputSize) const
{
    if (query == nullptr)
    {
        if (outputSize != nullptr)
        {
            *outputSize = 0;
        }
        return INVALID_ARGUMENT;
    }
    return listSavedIdentities(directory, query, querySize, byKeyId, capacity, output, outputSize);
}

int CPgpEngine::LoadOwnIdentity(const char* directory, const char* fingerprint, int fingerprintSize,
                               const char* password, int passwordSize)
{
    if (!impl_ || password == nullptr || passwordSize <= 0)
    {
        return INVALID_ARGUMENT;
    }
    try
    {
        std::wstring wide;
        std::string normalized;
        if (!convertUtf8PathToWide(directory, wide) || wide.empty() ||
            !normalizeHkpFingerprint(fingerprint, fingerprintSize, normalized))
        {
            return INVALID_ARGUMENT;
        }
        const auto path = std::filesystem::path(wide) / (normalized + ".asc");
        std::vector<unsigned char> binary;
        const int readStatus = readSavedIdentity(path, binary);
        if (readStatus != NO_ERROR)
        {
            return readStatus;
        }
        std::size_t pos = 0;
        unsigned char tag = 0;
        std::size_t length = 0;
        if (!readPacketHeader(binary, pos, tag, length) || tag != PGP_TAG_SECRET_KEY || length > binary.size() - pos)
        {
            return INVALID_DATA;
        }
        auto next = std::make_unique<Impl>(*impl_);
        next->ownUserIds.clear();
        next->ownPhotos.clear();
        next->ownAdsks.clear();
        next->ownDirectSignatures.clear();
        next->ownSubkeys.clear();
        next->keyExpirationSeconds = 0;
        next->ownMasterSecretPacketBody.assign(binary.begin() + pos, binary.begin() + pos + length);
        std::vector<unsigned char> master;
        const bool curve = length >= 6 && binary[pos + 5] == PGP_ALGO_EDDSA;
        next->keyAlgorithm = curve ? PGP_KEY_ALGORITHM_ED25519_X25519 : PGP_KEY_ALGORITHM_RSA;
        const bool prime = length >= 6 && binary[pos + 5] == PGP_ALGO_ECDSA;
        next->ownPrimeMaster.reset();
        if (prime)
        {
            next->ownPrimeMaster = unlockNativePrimePacket(next->ownMasterSecretPacketBody, password, passwordSize);
            if (!next->ownPrimeMaster)
            {
                return INVALID_DATA;
            }
            next->keyAlgorithm = PGP_KEY_ALGORITHM_PRIME_EC;
            master = next->ownPrimeMaster->publicBody;
            next->ownMasterPrivateKey = {};
            next->ownSubkeyPrivateKey = {};
            SecureZeroMemory(next->ownEd25519PrivateKey, sizeof(next->ownEd25519PrivateKey));
            SecureZeroMemory(next->ownX25519PrivateKey, sizeof(next->ownX25519PrivateKey));
        }
        else if (curve)
        {
            if (!unlockNativeCurvePacket(next->ownMasterSecretPacketBody, password, passwordSize, true, master,
                                          next->ownEd25519PrivateKey, next->ownEd25519PublicKey))
            {
                return INVALID_DATA;
            }
            next->ownMasterPrivateKey = {};
            next->ownMasterPublicKey = {};
            next->ownSubkeyPrivateKey = {};
            next->ownSubkeyPublicKey = {};
        }
        else if (!unlockNativeRsaPacket(next->ownMasterSecretPacketBody, password, passwordSize, master, next->ownMasterPrivateKey))
        {
            return INVALID_DATA;
        }
        computeFingerprintAndKeyId(master, next->ownMasterFingerprint, next->ownMasterKeyId);
        if (formatHkpFingerprint(next->ownMasterFingerprint) != normalized)
        {
            return INVALID_DATA;
        }
        if (!curve && !prime)
        {
            next->ownMasterPublicKey = CryptoPP::RSA::PublicKey(next->ownMasterPrivateKey);
            next->rsaKeyBits = next->ownMasterPrivateKey.GetModulus().BitCount();
            SecureZeroMemory(next->ownEd25519PrivateKey, sizeof(next->ownEd25519PrivateKey));
            SecureZeroMemory(next->ownX25519PrivateKey, sizeof(next->ownX25519PrivateKey));
        }
        next->keyCreationTime = readIdentityTime(master, 1);
        pos += length;

        const auto primePublic = prime ? parsePrimeEcPoint(master, PGP_ALGO_ECDSA) : nullptr;
        std::vector<unsigned char> document;
        PgpOwnUserId* uid = nullptr;
        PgpOwnSignedPacket* photo = nullptr;
        PgpOwnSignedPacket* adsk = nullptr;
        PgpOwnSubkey* subkey = nullptr;
        while (pos < binary.size())
        {
            const auto start = pos;
            if (!readPacketHeader(binary, pos, tag, length) || length > binary.size() - pos)
            {
                return INVALID_DATA;
            }
            const std::vector<unsigned char> body(binary.begin() + pos, binary.begin() + pos + length);
            pos += length;
            if (tag != PGP_TAG_SIGNATURE)
            {
                adsk = nullptr;
            }
            if (tag == PGP_TAG_USER_ID)
            {
                subkey = nullptr;
                photo = nullptr;
                uid = &next->ownUserIds.emplace_back();
                uid->uidText.assign(body.begin(), body.end());
                document = buildUserIdCertificationDocument(master, body);
            }
            else if (tag == PGP_TAG_USER_ATTRIBUTE)
            {
                uid = nullptr;
                subkey = nullptr;
                photo = &next->ownPhotos.emplace_back();
                photo->body = body;
                document = buildUserIdCertificationDocument(master, body, 0xD1);
            }
            else if (tag == PGP_TAG_PUBLIC_SUBKEY && body.size() >= 6 && body.size() <= 65535 && body[0] == 4)
            {
                uid = nullptr;
                subkey = nullptr;
                photo = nullptr;
                adsk = &next->ownAdsks.emplace_back();
                adsk->body = body;
                document = buildSubkeyBindingDocument(master, body);
            }
            else if (tag == PGP_TAG_SECRET_SUBKEY)
            {
                uid = nullptr;
                photo = nullptr;
                subkey = &next->ownSubkeys.emplace_back();
                subkey->secretPacketBody = body;
                std::vector<unsigned char> subkeyPublic;
                if (prime)
                {
                    subkey->primeKey = unlockNativePrimePacket(body, password, passwordSize);
                    if (!subkey->primeKey)
                    {
                        return INVALID_DATA;
                    }
                    subkeyPublic = subkey->primeKey->publicBody;
                }
                else if (curve)
                {
                    subkey->isEd25519Sign = body.size() >= 6 && body[5] == PGP_ALGO_EDDSA;
                    auto* privateKey = subkey->isEd25519Sign ? subkey->ed25519PrivateKey : subkey->x25519PrivateKey;
                    auto* publicKey = subkey->isEd25519Sign ? subkey->ed25519PublicKey : subkey->x25519PublicKey;
                    if (!unlockNativeCurvePacket(body, password, passwordSize, subkey->isEd25519Sign, subkeyPublic,
                                                  privateKey, publicKey))
                    {
                        return INVALID_DATA;
                    }
                }
                else if (!unlockNativeRsaPacket(body, password, passwordSize, subkeyPublic, subkey->rsaPrivateKey))
                {
                    return INVALID_DATA;
                }
                else
                {
                    subkey->rsaPublicKey = CryptoPP::RSA::PublicKey(subkey->rsaPrivateKey);
                }
                computeFingerprintAndKeyId(subkeyPublic, subkey->fingerprint, subkey->keyId);
                subkey->creationTime = readIdentityTime(subkeyPublic, 1);
                document = buildSubkeyBindingDocument(master, subkeyPublic);
            }
            else if (tag == PGP_TAG_SIGNATURE && !uid && !subkey && !photo && body.size() >= 2 &&
                     body[0] == 4 && body[1] == 0x1F)
            {
                const std::vector<unsigned char> signature(binary.begin() + start, binary.begin() + pos);
                const auto signedKey = buildKeyHashPrefix(master);
                bool valid = false;
                const bool checked = prime
                    ? verifyEcdsaDocument(*primePublic, signedKey, signature, &valid)
                    : curve
                    ? verifyEd25519SignaturePacket(next->ownEd25519PublicKey, signedKey, signature, &valid)
                    : verifySignaturePacket(next->ownMasterPublicKey, signedKey, signature, &valid);
                if (!checked || !valid)
                {
                    return INVALID_DATA;
                }
                next->ownDirectSignatures.push_back(signature);
            }
            else if (tag == PGP_TAG_SIGNATURE && (uid || subkey || photo || adsk))
            {
                const std::vector<unsigned char> signature(binary.begin() + start, binary.begin() + pos);
                bool valid = false, hasFlags = false, hasExpiration = false;
                unsigned char type = 0, flags = 0;
                std::uint32_t expiration = 0;
                bool isAdsk = false;
                const bool verified = prime
                    ? verifyEcdsaDocument(*primePublic, document, signature, &valid)
                    : curve
                    ? verifyEd25519SignaturePacket(next->ownEd25519PublicKey, document, signature, &valid)
                    : verifySignaturePacket(next->ownMasterPublicKey, document, signature, &valid);
                if (!verified || !valid ||
                    !scanSignatureHashedSubpackets(body, type, hasFlags, flags, hasExpiration, expiration, &isAdsk))
                {
                    return INVALID_DATA;
                }
                if (uid && type == 0x13)
                {
                    uid->certSigPacket = signature;
                    readUidFlags(body, *uid);
                    if (hasExpiration)
                    {
                        next->keyExpirationSeconds = expiration;
                    }
                }
                else if (uid && type == 0x30)
                {
                    uid->isRevoked = true;
                    uid->revocationSigPacket = signature;
                }
                else if (photo && type == 0x13 && photo->certification.empty())
                {
                    photo->certification = signature;
                }
                else if (adsk && type == 0x18 && isAdsk && adsk->certification.empty())
                {
                    adsk->certification = signature;
                }
                else if (subkey && type == 0x18)
                {
                    subkey->bindingSigPacket = signature;
                    subkey->keyFlags = flags;
                    subkey->expirationSeconds = expiration;
                }
                else if (subkey && type == 0x28)
                {
                    subkey->isRevoked = true;
                    subkey->revocationSigPacket = signature;
                }
                else
                {
                    return INVALID_DATA;
                }
            }
            else
            {
                return INVALID_DATA;
            }
        }
        if (next->ownUserIds.empty() || next->ownSubkeys.empty() ||
            std::any_of(next->ownAdsks.begin(), next->ownAdsks.end(), [](const auto& entry) { return entry.certification.empty(); }) ||
            std::any_of(next->ownPhotos.begin(), next->ownPhotos.end(), [](const auto& entry) { return entry.certification.empty(); }) ||
            std::any_of(next->ownUserIds.begin(), next->ownUserIds.end(), [](const auto& entry) { return entry.certSigPacket.empty(); }) ||
            std::any_of(next->ownSubkeys.begin(), next->ownSubkeys.end(), [](const auto& entry) { return entry.bindingSigPacket.empty(); }))
        {
            return INVALID_DATA;
        }
        if (std::none_of(next->ownUserIds.begin(), next->ownUserIds.end(), [](const auto& entry) { return entry.isPrimary; }))
        {
            next->ownUserIds.front().isPrimary = true;
        }
        const auto first = std::find_if(next->ownSubkeys.begin(), next->ownSubkeys.end(),
                                        [](const auto& entry) { return !entry.isEd25519Sign; });
        if (first == next->ownSubkeys.end())
        {
            return INVALID_DATA;
        }
        if (curve)
        {
            std::memcpy(next->ownX25519PrivateKey, first->x25519PrivateKey, sizeof(first->x25519PrivateKey));
            std::memcpy(next->ownX25519PublicKey, first->x25519PublicKey, sizeof(first->x25519PublicKey));
        }
        else
        {
            next->ownSubkeyPrivateKey = first->rsaPrivateKey;
            next->ownSubkeyPublicKey = first->rsaPublicKey;
        }
        std::memcpy(next->ownSubkeyKeyId, first->keyId, sizeof(first->keyId));
        std::memcpy(next->ownSubkeyFingerprint, first->fingerprint, sizeof(first->fingerprint));
        CryptoPP::SHA256().CalculateDigest(next->passwordCheckHash, reinterpret_cast<const unsigned char*>(password), passwordSize);
        next->ownKeyGenerated = true;
        impl_.swap(next);
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}

int CPgpEngine::SetS2kCount(const unsigned int byteCount)
{
    if (!impl_ || byteCount < decodeS2kCount(0) || byteCount > decodeS2kCount(255))
    {
        return INVALID_ARGUMENT;
    }
    unsigned char coded = 0;
    while (decodeS2kCount(coded) < byteCount)
    {
        ++coded;
    }
    impl_->s2k.countCoded = coded;
    return NO_ERROR;
}

unsigned int CPgpEngine::GetS2kCount(void) const
{
    return decodeS2kCount(impl_ ? impl_->s2k.countCoded : PgpS2kParameters{}.countCoded);
}

int CPgpEngine::SetS2kHash(const PgpS2kHashAlgorithm algorithm)
{
    if (!impl_ || (algorithm != PGP_S2K_HASH_SHA224 && algorithm != PGP_S2K_HASH_SHA256 &&
                   algorithm != PGP_S2K_HASH_SHA384 && algorithm != PGP_S2K_HASH_SHA512))
    {
        return INVALID_ARGUMENT;
    }
    impl_->s2k.hash = algorithm;
    return NO_ERROR;
}

PgpS2kHashAlgorithm CPgpEngine::GetS2kHash(void) const
{
    return impl_ ? impl_->s2k.hash : PgpS2kParameters{}.hash;
}

int CPgpEngine::SetS2kCipher(const PgpSymmetricAlgorithm algorithm)
{
    if (!impl_ || (algorithm != PGP_SYMMETRIC_AES128 && algorithm != PGP_SYMMETRIC_AES192 &&
                   algorithm != PGP_SYMMETRIC_AES256))
    {
        return INVALID_ARGUMENT;
    }
    impl_->s2k.cipher = algorithm;
    return NO_ERROR;
}

PgpSymmetricAlgorithm CPgpEngine::GetS2kCipher(void) const
{
    return impl_ ? impl_->s2k.cipher : PgpS2kParameters{}.cipher;
}

int CPgpEngine::SetSymmetricCipherPreference(const PgpSymmetricAlgorithm algorithm)
{
    try
    {
        if (!impl_ || algorithm < PGP_SYMMETRIC_BLOWFISH || algorithm > PGP_SYMMETRIC_CAMELLIA256 ||
            pgpSymmetricSessionKeyLength(static_cast<unsigned char>(algorithm)) == 0)
        {
            return INVALID_ARGUMENT;
        }
        if (impl_->dataFormat != PgpDataFormat::SeipdV1 && !ocbCipher(static_cast<unsigned char>(algorithm)))
        {
            return INVALID_ARGUMENT;
        }
        impl_->symmetricCipherPreference = algorithm;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

PgpSymmetricAlgorithm CPgpEngine::GetSymmetricCipherPreference(void) const
{
    try
    {
        return impl_ ? impl_->symmetricCipherPreference : PGP_SYMMETRIC_AES256;
    }
    catch (...)
    {
        return PGP_SYMMETRIC_AES256;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::SetAeadEnabled(bool enabled)
{
    if (!impl_ || (enabled && !ocbCipher(static_cast<unsigned char>(impl_->symmetricCipherPreference))))
    {
        return INVALID_ARGUMENT;
    }
    impl_->dataFormat = enabled ? PgpDataFormat::LibrePgpOcb : PgpDataFormat::SeipdV1;
    return NO_ERROR;
}
// -----------------------------------------------------------------------------

int CPgpEngine::SetSeipdV2Enabled(bool enabled)
{
    if (!impl_ || (enabled && !ocbCipher(static_cast<unsigned char>(impl_->symmetricCipherPreference))))
    {
        return INVALID_ARGUMENT;
    }
    impl_->dataFormat = enabled ? PgpDataFormat::SeipdV2 : PgpDataFormat::SeipdV1;
    return NO_ERROR;
}
// -----------------------------------------------------------------------------

int CPgpEngine::EncryptBuffer(const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || !impl_->peerKeyImported || !impl_->peerCanEncrypt || outputBufferSize == nullptr || inputBufferSize < 0 || (inputBufferSize > 0 && inputBuffer == nullptr))
        {
            return INVALID_ARGUMENT;
        }

        std::vector<PgpEncryptionRecipient> recipients;
        {
            PgpEncryptionRecipient primary;
            primary.algorithm = impl_->peerSubkeyAlgorithm;
            primary.ecdhKey = impl_->peerPrimeEcdhKey;
            if (impl_->peerSubkeyAlgorithm == PGP_KEY_ALGORITHM_RSA)
            {
                primary.rsaPublicKey = impl_->peerSubkeyPublicKey;
                std::memcpy(primary.rsaKeyId, impl_->peerSubkeyKeyId, 8);
                std::memcpy(primary.rsaFingerprint, impl_->peerSubkeyFingerprint, 20);
            }
            else
            {
                std::memcpy(primary.x25519PublicKey, impl_->peerX25519PublicKey, 32);
                std::memcpy(primary.x25519KeyId, impl_->peerSubkeyKeyId, 8);
                std::memcpy(primary.x25519Fingerprint, impl_->peerSubkeyFingerprint, 20);
            }
            recipients.push_back(primary);
        }
        recipients.insert(recipients.end(), impl_->peerAdsks.begin(), impl_->peerAdsks.end());
        for (std::size_t i = 0; i < impl_->additionalRecipients.size(); ++i)
        {
            recipients.push_back(impl_->additionalRecipients[i]);
        }

        std::vector<unsigned char> message;
        if (!buildEncryptedMessageMultiRecipient(recipients, static_cast<unsigned char>(impl_->symmetricCipherPreference), inputBuffer, static_cast<std::size_t>(inputBufferSize), message, impl_->dataFormat))
        {
            return UNEXPECTED_ERROR;
        }

        // Capacity-query callers (outputBuffer == nullptr) and the follow-up real call are two
        // INDEPENDENT invocations of buildEncryptedMessageMultiRecipient above, each generating its
        // own fresh random session key/RSA-PKCS1v1.5 padding -- RFC 4880's MPI encoding drops any
        // leading all-zero byte from the encrypted value, so the two calls' PKESK packets can
        // legitimately differ in length by a byte or two per recipient (observed directly via
        // RunPgpMixedRecipientEncryptDecryptTest). A capacity-query answer measured from ONE random
        // sample is therefore not a reliable upper bound for a SECOND, independently-randomized
        // build. Padding the reported size by a small per-recipient margin (never triggered by a
        // real byte-count mismatch, since real recipients never exceed it) keeps the two calls
        // consistent without having to cache/reuse the first build's exact bytes.
        const std::size_t capacityMargin = recipients.size() * 2;
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(message.size()))
        {
            *outputBufferSize = static_cast<int>(message.size() + (outputBuffer == nullptr ? capacityMargin : 0));
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, message.data(), message.size());
        *outputBufferSize = static_cast<int>(message.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::EncryptStringArmored(const char* inputString, const int inputStringSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || !impl_->peerKeyImported || !impl_->peerCanEncrypt || outputBufferSize == nullptr || inputStringSize < 0 || (inputStringSize > 0 && inputString == nullptr))
        {
            return INVALID_ARGUMENT;
        }

        std::vector<PgpEncryptionRecipient> recipients;
        {
            PgpEncryptionRecipient primary;
            primary.algorithm = impl_->peerSubkeyAlgorithm;
            primary.ecdhKey = impl_->peerPrimeEcdhKey;
            if (impl_->peerSubkeyAlgorithm == PGP_KEY_ALGORITHM_RSA)
            {
                primary.rsaPublicKey = impl_->peerSubkeyPublicKey;
                std::memcpy(primary.rsaKeyId, impl_->peerSubkeyKeyId, 8);
                std::memcpy(primary.rsaFingerprint, impl_->peerSubkeyFingerprint, 20);
            }
            else
            {
                std::memcpy(primary.x25519PublicKey, impl_->peerX25519PublicKey, 32);
                std::memcpy(primary.x25519KeyId, impl_->peerSubkeyKeyId, 8);
                std::memcpy(primary.x25519Fingerprint, impl_->peerSubkeyFingerprint, 20);
            }
            recipients.push_back(primary);
        }
        recipients.insert(recipients.end(), impl_->peerAdsks.begin(), impl_->peerAdsks.end());
        for (std::size_t i = 0; i < impl_->additionalRecipients.size(); ++i)
        {
            recipients.push_back(impl_->additionalRecipients[i]);
        }

        const unsigned char* inputBytes = reinterpret_cast<const unsigned char*>(inputString);
        std::vector<unsigned char> message;
        if (!buildEncryptedMessageMultiRecipient(recipients, static_cast<unsigned char>(impl_->symmetricCipherPreference), inputBytes, static_cast<std::size_t>(inputStringSize), message, impl_->dataFormat))
        {
            return UNEXPECTED_ERROR;
        }

        const std::string armored = armorEncode("PGP MESSAGE", message, impl_->dataFormat != PgpDataFormat::SeipdV2);
        // Same independent-random-build capacity-query caveat as EncryptBuffer above (see its
        // comment) -- the margin is applied post-Base64 here (~4/3 expansion of the raw-byte
        // margin, rounded up generously) since armored.size() is what's actually compared/reported.
        const std::size_t capacityMargin = recipients.size() * 4;
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(armored.size()))
        {
            *outputBufferSize = static_cast<int>(armored.size() + (outputBuffer == nullptr ? capacityMargin : 0));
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

// Combined sign+encrypt -- real gpg's own default "--sign --encrypt" wire format (One-Pass-
// Signature + Literal Data + Signature, all inside the SAME compressed+encrypted container), NOT
// the same as calling EncryptBuffer/SignBuffer separately (which would produce two independent
// messages). Requires both this instance's own identity (for signing, same precondition SignBuffer
// has) AND an imported peer key (for encryption, same precondition EncryptBuffer has).
int CPgpEngine::EncryptAndSignBuffer(const char* password, const int passwordSize, const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || !impl_->peerKeyImported || !impl_->peerCanEncrypt || password == nullptr || passwordSize <= 0 ||
            outputBufferSize == nullptr || inputBufferSize < 0 || (inputBufferSize > 0 && inputBuffer == nullptr))
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        std::vector<PgpEncryptionRecipient> recipients;
        {
            PgpEncryptionRecipient primary;
            primary.algorithm = impl_->peerSubkeyAlgorithm;
            primary.ecdhKey = impl_->peerPrimeEcdhKey;
            if (impl_->peerSubkeyAlgorithm == PGP_KEY_ALGORITHM_RSA)
            {
                primary.rsaPublicKey = impl_->peerSubkeyPublicKey;
                std::memcpy(primary.rsaKeyId, impl_->peerSubkeyKeyId, 8);
                std::memcpy(primary.rsaFingerprint, impl_->peerSubkeyFingerprint, 20);
            }
            else
            {
                std::memcpy(primary.x25519PublicKey, impl_->peerX25519PublicKey, 32);
                std::memcpy(primary.x25519KeyId, impl_->peerSubkeyKeyId, 8);
                std::memcpy(primary.x25519Fingerprint, impl_->peerSubkeyFingerprint, 20);
            }
            recipients.push_back(primary);
        }
        recipients.insert(recipients.end(), impl_->peerAdsks.begin(), impl_->peerAdsks.end());
        for (std::size_t i = 0; i < impl_->additionalRecipients.size(); ++i)
        {
            recipients.push_back(impl_->additionalRecipients[i]);
        }

        CryptoPP::RSA::PrivateKey signingRsaKey;
        unsigned char signingEd25519Key[32];
        unsigned char signingKeyId[8];
        selectActiveSigningKeyMaterial(impl_->ownSubkeys, impl_->ownMasterPrivateKey, impl_->ownEd25519PrivateKey, impl_->ownMasterKeyId,
                                        signingRsaKey, signingEd25519Key, signingKeyId);

        std::vector<unsigned char> message;
        const auto* primeSigner = selectPrimeSigningKey(impl_->ownSubkeys, impl_->ownPrimeMaster.get(), signingKeyId);
        if (!buildEncryptedSignedMessageMultiRecipient( recipients, impl_->keyAlgorithm, signingRsaKey, signingEd25519Key,
                                                        signingKeyId, static_cast<unsigned char>(impl_->symmetricCipherPreference), inputBuffer, static_cast<std::size_t>(inputBufferSize), message, primeSigner, impl_->dataFormat))
        {
            return UNEXPECTED_ERROR;
        }

        // Same independent-random-build capacity-query caveat as EncryptBuffer above.
        const std::size_t capacityMargin = recipients.size() * 2;
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(message.size()))
        {
            *outputBufferSize = static_cast<int>(message.size() + (outputBuffer == nullptr ? capacityMargin : 0));
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, message.data(), message.size());
        *outputBufferSize = static_cast<int>(message.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::EncryptAndSignStringArmored(const char* password, const int passwordSize, const char* inputString, const int inputStringSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || !impl_->peerKeyImported || !impl_->peerCanEncrypt || password == nullptr || passwordSize <= 0 ||
            outputBufferSize == nullptr || inputStringSize < 0 || (inputStringSize > 0 && inputString == nullptr))
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        std::vector<PgpEncryptionRecipient> recipients;
        {
            PgpEncryptionRecipient primary;
            primary.algorithm = impl_->peerSubkeyAlgorithm;
            primary.ecdhKey = impl_->peerPrimeEcdhKey;
            if (impl_->peerSubkeyAlgorithm == PGP_KEY_ALGORITHM_RSA)
            {
                primary.rsaPublicKey = impl_->peerSubkeyPublicKey;
                std::memcpy(primary.rsaKeyId, impl_->peerSubkeyKeyId, 8);
                std::memcpy(primary.rsaFingerprint, impl_->peerSubkeyFingerprint, 20);
            }
            else
            {
                std::memcpy(primary.x25519PublicKey, impl_->peerX25519PublicKey, 32);
                std::memcpy(primary.x25519KeyId, impl_->peerSubkeyKeyId, 8);
                std::memcpy(primary.x25519Fingerprint, impl_->peerSubkeyFingerprint, 20);
            }
            recipients.push_back(primary);
        }
        recipients.insert(recipients.end(), impl_->peerAdsks.begin(), impl_->peerAdsks.end());
        for (std::size_t i = 0; i < impl_->additionalRecipients.size(); ++i)
        {
            recipients.push_back(impl_->additionalRecipients[i]);
        }

        CryptoPP::RSA::PrivateKey signingRsaKey;
        unsigned char signingEd25519Key[32];
        unsigned char signingKeyId[8];
        selectActiveSigningKeyMaterial(impl_->ownSubkeys, impl_->ownMasterPrivateKey, impl_->ownEd25519PrivateKey, impl_->ownMasterKeyId,
                                        signingRsaKey, signingEd25519Key, signingKeyId);

        const unsigned char* inputBytes = reinterpret_cast<const unsigned char*>(inputString);
        std::vector<unsigned char> message;
        const auto* primeSigner = selectPrimeSigningKey(impl_->ownSubkeys, impl_->ownPrimeMaster.get(), signingKeyId);
        if (!buildEncryptedSignedMessageMultiRecipient( recipients, impl_->keyAlgorithm, signingRsaKey, signingEd25519Key,
                                                        signingKeyId, static_cast<unsigned char>(impl_->symmetricCipherPreference), inputBytes, static_cast<std::size_t>(inputStringSize), message, primeSigner, impl_->dataFormat))
        {
            return UNEXPECTED_ERROR;
        }

        const std::string armored = armorEncode("PGP MESSAGE", message, impl_->dataFormat != PgpDataFormat::SeipdV2);
        const std::size_t capacityMargin = recipients.size() * 4;
        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(armored.size()))
        {
            *outputBufferSize = static_cast<int>(armored.size() + (outputBuffer == nullptr ? capacityMargin : 0));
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

int CPgpEngine::DecryptBuffer(const char* password, const int passwordSize, const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0 || inputBuffer == nullptr || inputBufferSize <= 0 || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        const std::vector<unsigned char> message(inputBuffer, inputBuffer + inputBufferSize);
        std::vector<unsigned char> plaintext;
        if (!parseAndDecryptMessageWithAnyOwnSubkey(message, plaintext, nullptr))
        {
            return INVALID_DATA;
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

int CPgpEngine::DecryptStringArmored(const char* password, const int passwordSize, const char* inputString, const int inputStringSize, const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0 || inputString == nullptr || inputStringSize <= 0 || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        const std::string armored(inputString, static_cast<std::size_t>(inputStringSize));
        std::string blockType;
        std::vector<unsigned char> message;
        if (!armorDecode(armored, blockType, message))
        {
            return INVALID_DATA;
        }

        std::vector<unsigned char> plaintext;
        if (!parseAndDecryptMessageWithAnyOwnSubkey(message, plaintext, nullptr))
        {
            return INVALID_DATA;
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

// Counterpart to EncryptAndSignBuffer -- decrypts AND requires/verifies the embedded (one-pass)
// signature against the imported peer's master key. INVALID_DATA if the decrypted content carries
// no signature at all (use DecryptBuffer for a plain encrypted-only message instead).
int CPgpEngine::DecryptAndVerifyBuffer(const char* password, const int passwordSize, const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize, bool* isSignatureValid)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || !impl_->peerKeyImported || password == nullptr || passwordSize <= 0 ||
            inputBuffer == nullptr || inputBufferSize <= 0 || outputBufferSize == nullptr || isSignatureValid == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        const std::vector<unsigned char> message(inputBuffer, inputBuffer + inputBufferSize);
        std::vector<unsigned char> plaintext;
        std::vector<unsigned char> sigPacketBytes;
        if (!parseAndDecryptMessageWithAnyOwnSubkey(message, plaintext, &sigPacketBytes))
        {
            return INVALID_DATA;
        }

        PgpKeyAlgorithm verifyAlgorithm;
        CryptoPP::RSA::PublicKey verifyRsaKey;
        unsigned char verifyEd25519Key[32];
        selectPeerVerificationKeyMaterial(sigPacketBytes, impl_->peerMasterAlgorithm, impl_->peerMasterPublicKey, impl_->peerEd25519PublicKey, impl_->peerMasterKeyId, impl_->peerSubkeys,
                                           verifyAlgorithm, verifyRsaKey, verifyEd25519Key);

        bool verified = false;
        const auto* ecdsa = selectPeerEcdsaKey(sigPacketBytes, impl_->peerSubkeys, impl_->peerEcdsaKey.get());
        const bool technicalOk = ecdsa ? verifyEcdsaDocument(*ecdsa, plaintext, sigPacketBytes, &verified) :
            ((verifyAlgorithm == PGP_KEY_ALGORITHM_RSA) ?
                verifySignaturePacket(verifyRsaKey, plaintext, sigPacketBytes, &verified) :
                verifyEd25519SignaturePacket(verifyEd25519Key, plaintext, sigPacketBytes, &verified));
        if (!technicalOk)
        {
            return INVALID_DATA;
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
        *isSignatureValid = verified;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::DecryptAndVerifyStringArmored(const char* password, const int passwordSize, const char* inputString, const int inputStringSize, const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize, bool* isSignatureValid)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || !impl_->peerKeyImported || password == nullptr || passwordSize <= 0 ||
            inputString == nullptr || inputStringSize <= 0 || outputBufferSize == nullptr || isSignatureValid == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        const std::string armored(inputString, static_cast<std::size_t>(inputStringSize));
        std::string blockType;
        std::vector<unsigned char> message;
        if (!armorDecode(armored, blockType, message))
        {
            return INVALID_DATA;
        }

        std::vector<unsigned char> plaintext;
        std::vector<unsigned char> sigPacketBytes;
        if (!parseAndDecryptMessageWithAnyOwnSubkey(message, plaintext, &sigPacketBytes))
        {
            return INVALID_DATA;
        }

        PgpKeyAlgorithm verifyAlgorithm;
        CryptoPP::RSA::PublicKey verifyRsaKey;
        unsigned char verifyEd25519Key[32];
        selectPeerVerificationKeyMaterial(sigPacketBytes, impl_->peerMasterAlgorithm, impl_->peerMasterPublicKey, impl_->peerEd25519PublicKey, impl_->peerMasterKeyId, impl_->peerSubkeys,
                                           verifyAlgorithm, verifyRsaKey, verifyEd25519Key);

        bool verified = false;
        const auto* ecdsa = selectPeerEcdsaKey(sigPacketBytes, impl_->peerSubkeys, impl_->peerEcdsaKey.get());
        const bool technicalOk = ecdsa ? verifyEcdsaDocument(*ecdsa, plaintext, sigPacketBytes, &verified) :
            ((verifyAlgorithm == PGP_KEY_ALGORITHM_RSA) ?
                verifySignaturePacket(verifyRsaKey, plaintext, sigPacketBytes, &verified) :
                verifyEd25519SignaturePacket(verifyEd25519Key, plaintext, sigPacketBytes, &verified));
        if (!technicalOk)
        {
            return INVALID_DATA;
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
        *isSignatureValid = verified;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::SignBuffer(const char* password, const int passwordSize, const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize)
{
    return signDetachedBuffer(password, passwordSize, inputBuffer, inputBufferSize, outputBufferCapacity, outputBuffer, outputBufferSize, false);
}
// -----------------------------------------------------------------------------

int CPgpEngine::SignBufferV3(const char* password, int passwordSize, const unsigned char* inputBuffer, int inputBufferSize, int capacity, unsigned char* output, int* outputSize)
{
    return signDetachedBuffer(password, passwordSize, inputBuffer, inputBufferSize, capacity, output, outputSize, true);
}
// -----------------------------------------------------------------------------

int CPgpEngine::signDetachedBuffer(const char* password, const int passwordSize, const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize, bool legacyV3)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0 || inputBufferSize < 0 || (inputBufferSize > 0 && inputBuffer == nullptr) || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        if (legacyV3 && impl_->keyAlgorithm != PGP_KEY_ALGORITHM_RSA)
        {
            return NOT_IMPLEMENTED;
        }
        std::vector<unsigned char> documentData;
        if (inputBufferSize > 0)
        {
            documentData.assign(inputBuffer, inputBuffer + inputBufferSize);
        }

        CryptoPP::RSA::PrivateKey signingRsaKey;
        unsigned char signingEd25519Key[32];
        unsigned char signingKeyId[8];
        selectActiveSigningKeyMaterial(impl_->ownSubkeys, impl_->ownMasterPrivateKey, impl_->ownEd25519PrivateKey, impl_->ownMasterKeyId,
                                        signingRsaKey, signingEd25519Key, signingKeyId);
        const auto* primeSigner = selectPrimeSigningKey(impl_->ownSubkeys, impl_->ownPrimeMaster.get(), signingKeyId);

        std::vector<unsigned char> sigPacket;
        if (primeSigner)
        {
            sigPacket = buildPrimeSignature(*primeSigner, 0x00, documentData, {}, signingKeyId);
        }
        else if (legacyV3)
        {
            sigPacket = buildV3RsaSignature(signingRsaKey, documentData, signingKeyId);
        }
        else if (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA)
        {
            sigPacket = buildSignaturePacket(signingRsaKey, 0x00, documentData, {}, signingKeyId);
        }
        else
        {
            sigPacket = buildEd25519SignaturePacket(signingEd25519Key, 0x00, documentData, {}, signingKeyId);
        }
        if (sigPacket.empty())
        {
            return UNEXPECTED_ERROR;
        }

        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(sigPacket.size()))
        {
            *outputBufferSize = static_cast<int>(sigPacket.size());
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, sigPacket.data(), sigPacket.size());
        *outputBufferSize = static_cast<int>(sigPacket.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::VerifyBuffer(const unsigned char* inputBuffer, const int inputBufferSize, const unsigned char* signatureBuffer, const int signatureBufferSize, bool* isValid)
{
    try
    {
        if (!impl_ || !impl_->peerKeyImported || isValid == nullptr || inputBufferSize < 0 || (inputBufferSize > 0 && inputBuffer == nullptr) || signatureBuffer == nullptr || signatureBufferSize <= 0)
        {
            return INVALID_ARGUMENT;
        }

        const std::vector<unsigned char> documentData(inputBuffer, inputBuffer + inputBufferSize);
        const std::vector<unsigned char> sigPacketBytes(signatureBuffer, signatureBuffer + signatureBufferSize);

        PgpKeyAlgorithm verifyAlgorithm;
        CryptoPP::RSA::PublicKey verifyRsaKey;
        unsigned char verifyEd25519Key[32];
        selectPeerVerificationKeyMaterial(sigPacketBytes, impl_->peerMasterAlgorithm, impl_->peerMasterPublicKey, impl_->peerEd25519PublicKey, impl_->peerMasterKeyId, impl_->peerSubkeys,
                                           verifyAlgorithm, verifyRsaKey, verifyEd25519Key);

        bool verified = false;
        const auto* ecdsa = selectPeerEcdsaKey(sigPacketBytes, impl_->peerSubkeys, impl_->peerEcdsaKey.get());
        const bool technicalOk = ecdsa ? verifyEcdsaDocument(*ecdsa, documentData, sigPacketBytes, &verified) :
            ((verifyAlgorithm == PGP_KEY_ALGORITHM_RSA) ?
                verifySignaturePacket(verifyRsaKey, documentData, sigPacketBytes, &verified) :
                verifyEd25519SignaturePacket(verifyEd25519Key, documentData, sigPacketBytes, &verified));
        if (!technicalOk)
        {
            return INVALID_DATA;
        }

        *isValid = verified;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::ClearSignString(const char* password, const int passwordSize, const char* inputString, const int inputStringSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0 || inputString == nullptr || inputStringSize < 0 || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        const std::string text(inputString, static_cast<std::size_t>(inputStringSize));
        const std::vector<std::string> lines = splitAndCanonicalizeLines(text);

        // RFC 4880 section 7.1: every line is hashed with a trailing CRLF EXCEPT the last one,
        // which has no line ending added (matches GnuPG's own clear-sign hashing -- verified
        // against real gpg.exe, which reports BAD signature if a trailing CRLF is added here).
        std::vector<unsigned char> documentData;
        for (std::size_t i = 0; i < lines.size(); ++i)
        {
            documentData.insert(documentData.end(), lines[i].begin(), lines[i].end());
            if (i + 1 < lines.size())
            {
                documentData.push_back('\r');
                documentData.push_back('\n');
            }
        }

        CryptoPP::RSA::PrivateKey signingRsaKey;
        unsigned char signingEd25519Key[32];
        unsigned char signingKeyId[8];
        selectActiveSigningKeyMaterial(impl_->ownSubkeys, impl_->ownMasterPrivateKey, impl_->ownEd25519PrivateKey, impl_->ownMasterKeyId,
                                        signingRsaKey, signingEd25519Key, signingKeyId);
        const auto* primeSigner = selectPrimeSigningKey(impl_->ownSubkeys, impl_->ownPrimeMaster.get(), signingKeyId);

        const std::vector<unsigned char> sigPacket = primeSigner ? buildPrimeSignature(*primeSigner, 0x01, documentData, {}, signingKeyId) :
            (impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA) ?
            buildSignaturePacket(signingRsaKey, 0x01, documentData, std::vector<unsigned char>(), signingKeyId) :
            buildEd25519SignaturePacket(signingEd25519Key, 0x01, documentData, std::vector<unsigned char>(), signingKeyId);
        if (sigPacket.empty())
        {
            return UNEXPECTED_ERROR;
        }

        const auto hash = primeSigner ? primeSigner->hash : impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA ? 8 : 10;
        const char* hashName = hash == 8 ? "SHA256" : hash == 9 ? "SHA384" : "SHA512";
        std::string out = std::string("-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: ") + hashName + "\r\n\r\n";
        for (std::size_t i = 0; i < lines.size(); ++i)
        {
            if (!lines[i].empty() && lines[i][0] == '-')
            {
                out += "- ";
            }
            out += lines[i];
            out += "\r\n";
        }
        out += armorEncode("PGP SIGNATURE", sigPacket);

        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(out.size()))
        {
            *outputBufferSize = static_cast<int>(out.size());
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, out.data(), out.size());
        *outputBufferSize = static_cast<int>(out.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

// Parses the canonical signed body text out of a clear-signed ("-----BEGIN PGP SIGNED MESSAGE-----")
// block -- dash-unescapes each line and strips trailing spaces/tabs (RFC 4880 section 7.1's own
// canonicalization), then CRLF-joins them (no trailing line ending after the last line). Shared by
// VerifyClearSignedString (which goes on to hash outDocumentData) and ExtractClearSignedText (which
// just returns it) -- both need the exact same bytes. outSigPacketBytes == nullptr (
// ExtractClearSignedText's case) skips armor-decoding the trailing "-----BEGIN PGP SIGNATURE-----"
// block entirely, since that caller doesn't need it.
bool parseClearSignedBody(const std::string& text, std::vector<unsigned char>& outDocumentData, std::vector<unsigned char>* outSigPacketBytes)
{
    try
    {
        const std::size_t beginPos = text.find("-----BEGIN PGP SIGNED MESSAGE-----");
        if (beginPos == std::string::npos)
        {
            return false;
        }

        const std::size_t blankLf = text.find("\n\n", beginPos);
        const std::size_t blankCrLf = text.find("\r\n\r\n", beginPos);
        std::size_t bodyStart;
        if (blankCrLf != std::string::npos && (blankLf == std::string::npos || blankCrLf <= blankLf))
        {
            bodyStart = blankCrLf + 4;
        }
        else if (blankLf != std::string::npos)
        {
            bodyStart = blankLf + 2;
        }
        else
        {
            return false;
        }

        const std::size_t sigBeginPos = text.find("-----BEGIN PGP SIGNATURE-----", bodyStart);
        if (sigBeginPos == std::string::npos)
        {
            return false;
        }

        const std::string bodySection = text.substr(bodyStart, sigBeginPos - bodyStart);
        std::vector<std::string> rawLines;
        {
            std::string current;
            for (std::size_t i = 0; i < bodySection.size(); ++i)
            {
                const char c = bodySection[i];
                if (c == '\n')
                {
                    rawLines.push_back(current);
                    current.clear();
                }
                else if (c != '\r')
                {
                    current += c;
                }
            }
            if (!current.empty())
            {
                rawLines.push_back(current);
            }
        }
        if (!rawLines.empty() && rawLines[rawLines.size() - 1].empty())
        {
            rawLines.pop_back();
        }

        outDocumentData.clear();
        for (std::size_t i = 0; i < rawLines.size(); ++i)
        {
            std::string line = rawLines[i];
            if (line.size() >= 2 && line[0] == '-' && line[1] == ' ')
            {
                line = line.substr(2);
            }
            while (!line.empty() && (line[line.size() - 1] == ' ' || line[line.size() - 1] == '\t'))
            {
                line.erase(line.size() - 1);
            }
            outDocumentData.insert(outDocumentData.end(), line.begin(), line.end());
            if (i + 1 < rawLines.size())
            {
                outDocumentData.push_back('\r');
                outDocumentData.push_back('\n');
            }
        }

        if (outSigPacketBytes != nullptr)
        {
            const std::string sigSection = text.substr(sigBeginPos);
            std::string blockType;
            if (!armorDecode(sigSection, blockType, *outSigPacketBytes))
            {
                return false;
            }
        }
        return true;
    }
    catch (...)
    {
        return false;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::VerifyClearSignedString(const char* clearSignedString, const int clearSignedStringSize, bool* isValid)
{
    try
    {
        if (!impl_ || !impl_->peerKeyImported || clearSignedString == nullptr || clearSignedStringSize <= 0 || isValid == nullptr)
        {
            return INVALID_ARGUMENT;
        }

        const std::string text(clearSignedString, static_cast<std::size_t>(clearSignedStringSize));
        std::vector<unsigned char> documentData;
        std::vector<unsigned char> sigPacketBytes;
        if (!parseClearSignedBody(text, documentData, &sigPacketBytes))
        {
            return INVALID_DATA;
        }

        PgpKeyAlgorithm verifyAlgorithm;
        CryptoPP::RSA::PublicKey verifyRsaKey;
        unsigned char verifyEd25519Key[32];
        selectPeerVerificationKeyMaterial(sigPacketBytes, impl_->peerMasterAlgorithm, impl_->peerMasterPublicKey, impl_->peerEd25519PublicKey, impl_->peerMasterKeyId, impl_->peerSubkeys,
                                           verifyAlgorithm, verifyRsaKey, verifyEd25519Key);

        bool verified = false;
        const auto* ecdsa = selectPeerEcdsaKey(sigPacketBytes, impl_->peerSubkeys, impl_->peerEcdsaKey.get());
        const bool technicalOk = ecdsa ? verifyEcdsaDocument(*ecdsa, documentData, sigPacketBytes, &verified) :
            ((verifyAlgorithm == PGP_KEY_ALGORITHM_RSA) ?
                verifySignaturePacket(verifyRsaKey, documentData, sigPacketBytes, &verified) :
                verifyEd25519SignaturePacket(verifyEd25519Key, documentData, sigPacketBytes, &verified));
        if (!technicalOk)
        {
            return INVALID_DATA;
        }

        *isValid = verified;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::ExtractClearSignedText(const char* clearSignedString, const int clearSignedStringSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const
{
    try
    {
        if (clearSignedString == nullptr || clearSignedStringSize <= 0 || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }

        const std::string text(clearSignedString, static_cast<std::size_t>(clearSignedStringSize));
        std::vector<unsigned char> documentData;
        if (!parseClearSignedBody(text, documentData, nullptr))
        {
            return INVALID_DATA;
        }

        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(documentData.size()))
        {
            *outputBufferSize = static_cast<int>(documentData.size());
            return BUFFER_TOO_SMALL;
        }
        if (!documentData.empty())
        {
            std::memcpy(outputBuffer, documentData.data(), documentData.size());
        }
        *outputBufferSize = static_cast<int>(documentData.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::EncryptFile(const char* inputFilePath, const char* outputFilePath, ProgressCallback onProgress, void* progressUserData)
{
    return encryptFile(inputFilePath, outputFilePath, true, onProgress, progressUserData);
}

int CPgpEngine::EncryptFiles(const char* const* inputPaths, const char* const* outputPaths, int fileCount,
                             int* completedCount, ProgressCallback onProgress, void* progressUserData)
{
    if (completedCount == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *completedCount = 0;
    if (fileCount < 0 || (fileCount > 0 && (inputPaths == nullptr || outputPaths == nullptr)))
    {
        return INVALID_ARGUMENT;
    }
    for (int index = 0; index < fileCount; ++index)
    {
        const int status = encryptFile(inputPaths[index], outputPaths[index], false, onProgress, progressUserData);
        if (status != NO_ERROR)
        {
            return status;
        }
        ++*completedCount;
    }
    return NO_ERROR;
}

int CPgpEngine::EncryptFolder(const char* inputDirectory, const char* outputDirectory, bool recursive,
                              int* completedCount, ProgressCallback onProgress, void* progressUserData)
{
    if (completedCount == nullptr)
    {
        return INVALID_ARGUMENT;
    }
    *completedCount = 0;
    try
    {
        namespace fs = std::filesystem;
        std::wstring wideInput;
        std::wstring wideOutput;
        if (!impl_ || !impl_->peerKeyImported ||
            !convertUtf8PathToWide(inputDirectory, wideInput) || !convertUtf8PathToWide(outputDirectory, wideOutput))
        {
            return INVALID_ARGUMENT;
        }
        const fs::path source = fs::canonical(wideInput);
        const fs::path destination = fs::weakly_canonical(fs::absolute(wideOutput));
        if (!fs::is_directory(source))
        {
            return INVALID_ARGUMENT;
        }
        for (fs::path ancestor = destination;; ancestor = ancestor.parent_path())
        {
            if (fs::exists(ancestor) && fs::equivalent(source, ancestor))
            {
                return INVALID_ARGUMENT;
            }
            if (ancestor == ancestor.root_path())
            {
                break;
            }
        }

        std::vector<fs::path> files;
        for (auto it = fs::recursive_directory_iterator(source); it != fs::recursive_directory_iterator(); ++it)
        {
            const DWORD attributes = GetFileAttributesW(it->path().c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES)
            {
                return FILE_IO_ERROR;
            }
            if (!recursive || (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
            {
                it.disable_recursion_pending();
            }
            if (!(attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) && std::filesystem::is_regular_file(it->path()))
            {
                files.push_back(it->path());
            }
        }
        std::sort(files.begin(), files.end());
        fs::create_directories(destination);
        for (const auto& file : files)
        {
            fs::path output = destination / file.lexically_relative(source);
            output += L".pgp";
            fs::create_directories(output.parent_path());
            const auto inputUtf8 = pathToUtf8(file);
            const auto outputUtf8 = pathToUtf8(output);
            const int status = encryptFile(inputUtf8.c_str(), outputUtf8.c_str(),
                                           false, onProgress, progressUserData);
            if (status != NO_ERROR)
            {
                return status;
            }
            ++*completedCount;
        }
        return NO_ERROR;
    }
    catch (const std::filesystem::filesystem_error&)
    {
        return FILE_IO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}

int CPgpEngine::encryptFile(const char* inputFilePath, const char* outputFilePath, bool overwrite,
                           ProgressCallback onProgress, void* progressUserData)
{
    try
    {
        if (!impl_ || !impl_->peerKeyImported || !impl_->peerCanEncrypt || inputFilePath == nullptr || outputFilePath == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<PgpEncryptionRecipient> recipients;
        {
            PgpEncryptionRecipient primary;
            primary.algorithm = impl_->peerSubkeyAlgorithm;
            primary.ecdhKey = impl_->peerPrimeEcdhKey;
            if (primary.algorithm == PGP_KEY_ALGORITHM_RSA)
            {
                primary.rsaPublicKey = impl_->peerSubkeyPublicKey;
                std::memcpy(primary.rsaKeyId, impl_->peerSubkeyKeyId, 8);
                std::memcpy(primary.rsaFingerprint, impl_->peerSubkeyFingerprint, 20);
            }
            else
            {
                std::memcpy(primary.x25519PublicKey, impl_->peerX25519PublicKey, 32);
                std::memcpy(primary.x25519KeyId, impl_->peerSubkeyKeyId, 8);
                std::memcpy(primary.x25519Fingerprint, impl_->peerSubkeyFingerprint, 20);
            }
            recipients.push_back(primary);
        }
        recipients.insert(recipients.end(), impl_->peerAdsks.begin(), impl_->peerAdsks.end());
        for (std::size_t i = 0; i < impl_->additionalRecipients.size(); ++i)
        {
            recipients.push_back(impl_->additionalRecipients[i]);
        }

        std::wstring wideInputPath;
        std::wstring wideOutputPath;
        if (!convertUtf8PathToWide(inputFilePath, wideInputPath) || !convertUtf8PathToWide(outputFilePath, wideOutputPath))
        {
            return INVALID_ARGUMENT;
        }

        const HANDLE rawInputHandle = CreateFileW(wideInputPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rawInputHandle == INVALID_HANDLE_VALUE)
        {
            return FILE_IO_ERROR;
        }
        std::unique_ptr<void, decltype(&CloseHandle)> inputHandle(rawInputHandle, &CloseHandle);

        LARGE_INTEGER inputFileSize;
        inputFileSize.QuadPart = 0;
        if (!GetFileSizeEx(rawInputHandle, &inputFileSize) || inputFileSize.QuadPart < 0)
        {
            return FILE_IO_ERROR;
        }
        const unsigned long long fileSize = static_cast<unsigned long long>(inputFileSize.QuadPart);

        const HANDLE rawOutputHandle = CreateFileW(wideOutputPath.c_str(), GENERIC_WRITE, 0, nullptr,
                                                   overwrite ? CREATE_ALWAYS : CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rawOutputHandle == INVALID_HANDLE_VALUE)
        {
            return FILE_IO_ERROR;
        }
        std::unique_ptr<void, decltype(&CloseHandle)> outputHandle(rawOutputHandle, &CloseHandle);

        const int status = encryptFileStreaming(recipients, static_cast<unsigned char>(impl_->symmetricCipherPreference), rawInputHandle, fileSize, rawOutputHandle, onProgress, progressUserData, impl_->dataFormat);
        if (status != NO_ERROR)
        {
            outputHandle.reset();
            DeleteFileW(wideOutputPath.c_str());
        }
        return status;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::EncryptFileCompressed(const char* inputFilePath, const char* outputFilePath, const PgpFileCompressionAlgorithm compressionAlgorithm, ProgressCallback onProgress, void* progressUserData)
{
    try
    {
        if (!impl_ || !impl_->peerKeyImported || !impl_->peerCanEncrypt || inputFilePath == nullptr || outputFilePath == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (compressionAlgorithm != PGP_FILE_COMPRESSION_ALGORITHM_ZIP && compressionAlgorithm != PGP_FILE_COMPRESSION_ALGORITHM_ZLIB)
        {
            return INVALID_ARGUMENT;
        }
        std::vector<PgpEncryptionRecipient> recipients;
        {
            PgpEncryptionRecipient primary;
            primary.algorithm = impl_->peerSubkeyAlgorithm;
            primary.ecdhKey = impl_->peerPrimeEcdhKey;
            if (primary.algorithm == PGP_KEY_ALGORITHM_RSA)
            {
                primary.rsaPublicKey = impl_->peerSubkeyPublicKey;
                std::memcpy(primary.rsaKeyId, impl_->peerSubkeyKeyId, 8);
                std::memcpy(primary.rsaFingerprint, impl_->peerSubkeyFingerprint, 20);
            }
            else
            {
                std::memcpy(primary.x25519PublicKey, impl_->peerX25519PublicKey, 32);
                std::memcpy(primary.x25519KeyId, impl_->peerSubkeyKeyId, 8);
                std::memcpy(primary.x25519Fingerprint, impl_->peerSubkeyFingerprint, 20);
            }
            recipients.push_back(primary);
        }
        recipients.insert(recipients.end(), impl_->peerAdsks.begin(), impl_->peerAdsks.end());
        for (std::size_t i = 0; i < impl_->additionalRecipients.size(); ++i)
        {
            recipients.push_back(impl_->additionalRecipients[i]);
        }

        std::wstring wideInputPath;
        std::wstring wideOutputPath;
        if (!convertUtf8PathToWide(inputFilePath, wideInputPath) || !convertUtf8PathToWide(outputFilePath, wideOutputPath))
        {
            return INVALID_ARGUMENT;
        }
        const std::wstring wideTempPath = wideOutputPath + L".pgpztmp";

        const HANDLE rawInputHandle = CreateFileW(wideInputPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rawInputHandle == INVALID_HANDLE_VALUE)
        {
            return FILE_IO_ERROR;
        }
        std::unique_ptr<void, decltype(&CloseHandle)> inputHandle(rawInputHandle, &CloseHandle);

        LARGE_INTEGER inputFileSize;
        inputFileSize.QuadPart = 0;
        if (!GetFileSizeEx(rawInputHandle, &inputFileSize) || inputFileSize.QuadPart < 0)
        {
            return FILE_IO_ERROR;
        }
        const unsigned long long fileSize = static_cast<unsigned long long>(inputFileSize.QuadPart);
        const unsigned char compressionAlgorithmOctet = static_cast<unsigned char>(compressionAlgorithm);

        unsigned long long compressedSize = 0;
        const int compressStatus = compressLiteralToTempFile(rawInputHandle, fileSize, compressionAlgorithmOctet, wideTempPath, onProgress, progressUserData, compressedSize);
        if (compressStatus != NO_ERROR)
        {
            DeleteFileW(wideTempPath.c_str());
            return compressStatus;
        }

        const HANDLE rawOutputHandle = CreateFileW(wideOutputPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rawOutputHandle == INVALID_HANDLE_VALUE)
        {
            DeleteFileW(wideTempPath.c_str());
            return FILE_IO_ERROR;
        }
        std::unique_ptr<void, decltype(&CloseHandle)> outputHandle(rawOutputHandle, &CloseHandle);

        const int status = encryptFileStreamingCompressed(recipients, static_cast<unsigned char>(impl_->symmetricCipherPreference), wideTempPath, compressedSize, compressionAlgorithmOctet, rawOutputHandle, onProgress, progressUserData, impl_->dataFormat);
        DeleteFileW(wideTempPath.c_str());
        if (status != NO_ERROR)
        {
            outputHandle.reset();
            DeleteFileW(wideOutputPath.c_str());
        }
        return status;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::DecryptFile(const char* password, const int passwordSize, const char* inputFilePath, const char* outputFilePath, ProgressCallback onProgress, void* progressUserData)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0 || inputFilePath == nullptr || outputFilePath == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        std::wstring wideInputPath;
        std::wstring wideOutputPath;
        if (!convertUtf8PathToWide(inputFilePath, wideInputPath) || !convertUtf8PathToWide(outputFilePath, wideOutputPath))
        {
            return INVALID_ARGUMENT;
        }
        const std::wstring wideTempPath = wideOutputPath + L".pgptmp";

        const HANDLE rawInputHandle = CreateFileW(wideInputPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rawInputHandle == INVALID_HANDLE_VALUE)
        {
            return FILE_IO_ERROR;
        }
        std::unique_ptr<void, decltype(&CloseHandle)> inputHandle(rawInputHandle, &CloseHandle);

        DecryptFileHeader header;
        if (impl_->ownPrimeMaster)
        {
            for (const auto& subkey : impl_->ownSubkeys)
            {
                if (subkey.primeKey && subkey.primeKey->ecdh)
                {
                    LARGE_INTEGER beginning{};
                    if (!SetFilePointerEx(rawInputHandle, beginning, nullptr, FILE_BEGIN))
                    {
                        return FILE_IO_ERROR;
                    }
                    header = parseEncryptedFileHeader(rawInputHandle, impl_->keyAlgorithm, subkey.rsaPrivateKey,
                        subkey.x25519PrivateKey, subkey.fingerprint, subkey.keyId, subkey.primeKey.get());
                    if (header.ok)
                    {
                        break;
                    }
                }
            }
        }
        else
        {
            header = parseEncryptedFileHeader(rawInputHandle, impl_->keyAlgorithm, impl_->ownSubkeyPrivateKey,
                impl_->ownX25519PrivateKey, impl_->ownSubkeyFingerprint, impl_->ownSubkeyKeyId);
        }
        if (!header.ok)
        {
            return INVALID_DATA;
        }

        const HANDLE rawTempHandle = CreateFileW(wideTempPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rawTempHandle == INVALID_HANDLE_VALUE)
        {
            return FILE_IO_ERROR;
        }
        std::unique_ptr<void, decltype(&CloseHandle)> tempHandle(rawTempHandle, &CloseHandle);

        const int status = decryptSeipBodyStreaming(rawInputHandle, header.leftoverCipher, header.encLength,
                                                     header.seipPartial, header.seipChunkRemaining, header.seipFinalChunk,
                                                     header.cipherAlgorithm, header.sessionKey.data(), header.sessionKey.size(),
                                                     rawTempHandle, onProgress, progressUserData, header.ocbHeader);
        tempHandle.reset();
        if (status != NO_ERROR)
        {
            DeleteFileW(wideTempPath.c_str());
            return status;
        }

        DeleteFileW(wideOutputPath.c_str());
        if (!MoveFileExW(wideTempPath.c_str(), wideOutputPath.c_str(), MOVEFILE_REPLACE_EXISTING))
        {
            DeleteFileW(wideTempPath.c_str());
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

int CPgpEngine::SignFile(const char* password, const int passwordSize, const char* inputFilePath, const char* signatureFilePath, ProgressCallback onProgress, void* progressUserData)
{
    try
    {
        if (!impl_ || !impl_->ownKeyGenerated || password == nullptr || passwordSize <= 0 || inputFilePath == nullptr || signatureFilePath == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        if (!checkPasswordHash(impl_->passwordCheckHash, password, passwordSize))
        {
            return INVALID_ARGUMENT;
        }

        std::wstring wideInputPath;
        std::wstring wideSignaturePath;
        if (!convertUtf8PathToWide(inputFilePath, wideInputPath) || !convertUtf8PathToWide(signatureFilePath, wideSignaturePath))
        {
            return INVALID_ARGUMENT;
        }

        const HANDLE rawInputHandle = CreateFileW(wideInputPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rawInputHandle == INVALID_HANDLE_VALUE)
        {
            return FILE_IO_ERROR;
        }
        std::unique_ptr<void, decltype(&CloseHandle)> inputHandle(rawInputHandle, &CloseHandle);

        LARGE_INTEGER inputFileSize;
        inputFileSize.QuadPart = 0;
        if (!GetFileSizeEx(rawInputHandle, &inputFileSize) || inputFileSize.QuadPart < 0)
        {
            return FILE_IO_ERROR;
        }
        const unsigned long long fileSize = static_cast<unsigned long long>(inputFileSize.QuadPart);

        std::vector<unsigned char> signaturePacket;
        int status = NO_ERROR;
        if (impl_->ownPrimeMaster)
        {
            unsigned char keyId[8];
            std::memcpy(keyId, impl_->ownMasterKeyId, sizeof(keyId));
            const auto* prime = selectPrimeSigningKey(impl_->ownSubkeys, impl_->ownPrimeMaster.get(), keyId);
            status = signPrimePacket(*prime, 0, {}, keyId, [&](auto& accumulator, auto& digest) -> int
            {
                std::vector<unsigned char> buffer(PGP_FILE_CHUNK_SIZE);
                unsigned long long consumed = 0;
                while (consumed < fileSize)
                {
                    const auto size = static_cast<DWORD>(std::min<unsigned long long>(fileSize - consumed, buffer.size()));
                    if (!readFileExact(rawInputHandle, buffer.data(), size))
                    {
                        return FILE_IO_ERROR;
                    }
                    accumulator.Update(buffer.data(), size);
                    digest.Update(buffer.data(), size);
                    consumed += size;
                    if (onProgress && !onProgress(consumed, fileSize, 100.0 * static_cast<double>(consumed) / static_cast<double>(fileSize), progressUserData))
                    {
                        return OPERATION_CANCELLED;
                    }
                }
                return NO_ERROR;
            }, signaturePacket);
        }
        else
        {
            status = impl_->keyAlgorithm == PGP_KEY_ALGORITHM_RSA
                ? signFileStreaming(impl_->ownMasterPrivateKey, rawInputHandle, fileSize, impl_->ownMasterKeyId, onProgress, progressUserData, signaturePacket)
                : signEd25519FileStreaming(impl_->ownEd25519PrivateKey, rawInputHandle, fileSize, impl_->ownMasterKeyId, onProgress, progressUserData, signaturePacket);
        }
        if (status != NO_ERROR)
        {
            return status;
        }

        const HANDLE rawSigHandle = CreateFileW(wideSignaturePath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rawSigHandle == INVALID_HANDLE_VALUE)
        {
            return FILE_IO_ERROR;
        }
        std::unique_ptr<void, decltype(&CloseHandle)> sigHandle(rawSigHandle, &CloseHandle);
        if (!writeFileExact(rawSigHandle, signaturePacket.data(), static_cast<DWORD>(signaturePacket.size())))
        {
            sigHandle.reset();
            DeleteFileW(wideSignaturePath.c_str());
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

int CPgpEngine::VerifyFile(const char* inputFilePath, const char* signatureFilePath, bool* isValid, ProgressCallback onProgress, void* progressUserData)
{
    try
    {
        if (!impl_ || !impl_->peerKeyImported || inputFilePath == nullptr || signatureFilePath == nullptr || isValid == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        std::wstring wideInputPath;
        std::wstring wideSignaturePath;
        if (!convertUtf8PathToWide(inputFilePath, wideInputPath) || !convertUtf8PathToWide(signatureFilePath, wideSignaturePath))
        {
            return INVALID_ARGUMENT;
        }

        std::vector<unsigned char> signaturePacketBytes;
        {
            const HANDLE rawSigHandle = CreateFileW(wideSignaturePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (rawSigHandle == INVALID_HANDLE_VALUE)
            {
                return FILE_IO_ERROR;
            }
            std::unique_ptr<void, decltype(&CloseHandle)> sigHandle(rawSigHandle, &CloseHandle);

            LARGE_INTEGER sigSize;
            sigSize.QuadPart = 0;
            if (!GetFileSizeEx(rawSigHandle, &sigSize) || sigSize.QuadPart < 0 || sigSize.QuadPart > 65536)
            {
                return FILE_IO_ERROR;
            }
            signaturePacketBytes.resize(static_cast<std::size_t>(sigSize.QuadPart));
            if (!signaturePacketBytes.empty() && !readFileExact(rawSigHandle, &signaturePacketBytes[0], static_cast<DWORD>(signaturePacketBytes.size())))
            {
                return FILE_IO_ERROR;
            }
        }

        const HANDLE rawInputHandle = CreateFileW(wideInputPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rawInputHandle == INVALID_HANDLE_VALUE)
        {
            return FILE_IO_ERROR;
        }
        std::unique_ptr<void, decltype(&CloseHandle)> inputHandle(rawInputHandle, &CloseHandle);

        LARGE_INTEGER inputFileSize;
        inputFileSize.QuadPart = 0;
        if (!GetFileSizeEx(rawInputHandle, &inputFileSize) || inputFileSize.QuadPart < 0)
        {
            return FILE_IO_ERROR;
        }
        const unsigned long long fileSize = static_cast<unsigned long long>(inputFileSize.QuadPart);

        if (const auto* ecdsa = selectPeerEcdsaKey(signaturePacketBytes, impl_->peerSubkeys, impl_->peerEcdsaKey.get()))
        {
            return verifyEcdsaPacket(*ecdsa, signaturePacketBytes, [&](CryptoPP::PK_MessageAccumulator& accumulator) -> int
            {
                std::vector<unsigned char> buffer(PGP_FILE_CHUNK_SIZE);
                unsigned long long consumed = 0;
                while (consumed < fileSize)
                {
                    const auto size = static_cast<DWORD>(std::min<unsigned long long>(fileSize - consumed, buffer.size()));
                    if (!readFileExact(rawInputHandle, buffer.data(), size))
                    {
                        return FILE_IO_ERROR;
                    }
                    accumulator.Update(buffer.data(), size);
                    consumed += size;
                    if (onProgress && !onProgress(consumed, fileSize, 100.0 * static_cast<double>(consumed) / static_cast<double>(fileSize), progressUserData))
                    {
                        return OPERATION_CANCELLED;
                    }
                }
                return NO_ERROR;
            }, isValid);
        }
        return impl_->peerMasterAlgorithm == PGP_KEY_ALGORITHM_RSA
            ? verifyFileStreaming(impl_->peerMasterPublicKey, rawInputHandle, fileSize, signaturePacketBytes, isValid, onProgress, progressUserData)
            : verifyEd25519FileStreaming(impl_->peerEd25519PublicKey, rawInputHandle, fileSize, signaturePacketBytes, isValid, onProgress, progressUserData);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::IsPublicKeyEncrypted(const unsigned char* inputBuffer, const int inputBufferSize, bool* isPublicKeyEncrypted) const
{
    try
    {
        if (inputBuffer == nullptr || inputBufferSize <= 0 || isPublicKeyEncrypted == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        PgpInspectedMessage inspected;
        if (!inspectMessageBuffer(inputBuffer, inputBufferSize, inspected))
        {
            return INVALID_DATA;
        }
        *isPublicKeyEncrypted = inspected.hasPkesk;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::IsPasswordEncrypted(const unsigned char* inputBuffer, const int inputBufferSize, bool* isPasswordEncrypted) const
{
    try
    {
        if (inputBuffer == nullptr || inputBufferSize <= 0 || isPasswordEncrypted == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        PgpInspectedMessage inspected;
        if (!inspectMessageBuffer(inputBuffer, inputBufferSize, inspected))
        {
            return INVALID_DATA;
        }
        *isPasswordEncrypted = inspected.hasSkesk;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::IsIntegrityProtected(const unsigned char* inputBuffer, const int inputBufferSize, bool* isIntegrityProtected) const
{
    try
    {
        if (inputBuffer == nullptr || inputBufferSize <= 0 || isIntegrityProtected == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        PgpInspectedMessage inspected;
        if (!inspectMessageBuffer(inputBuffer, inputBufferSize, inspected))
        {
            return INVALID_DATA;
        }
        *isIntegrityProtected = inspected.hasIntegrityProtectedData;
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::GetCompression(const unsigned char* inputBuffer, const int inputBufferSize, int* compressionAlgorithm) const
{
    try
    {
        if (inputBuffer == nullptr || inputBufferSize <= 0 || compressionAlgorithm == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        PgpInspectedMessage inspected;
        if (!inspectMessageBuffer(inputBuffer, inputBufferSize, inspected))
        {
            return INVALID_DATA;
        }
        if (inspected.hasCompressedData)
        {
            *compressionAlgorithm = static_cast<int>(inspected.compressionAlgorithm);
        }
        else if (inspected.hasIntegrityProtectedData || inspected.hasUnprotectedEncryptedData)
        {
            // Encrypted, and no Compressed Data packet visible OUTSIDE the ciphertext -- which is
            // exactly the case where nobody can answer the question without the decryption key,
            // so say so instead of reporting a confident "not compressed".
            *compressionAlgorithm = PGP_COMPRESSION_UNKNOWN_NEEDS_DECRYPTION;
        }
        else
        {
            *compressionAlgorithm = PGP_COMPRESSION_NOT_PRESENT;
        }
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::ListEncryptionKeyIds(const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize, int* keyIdCount) const
{
    try
    {
        if (inputBuffer == nullptr || inputBufferSize <= 0 || outputBufferSize == nullptr || keyIdCount == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        PgpInspectedMessage inspected;
        if (!inspectMessageBuffer(inputBuffer, inputBufferSize, inspected))
        {
            return INVALID_DATA;
        }

        std::string records;
        for (std::size_t i = 0; i < inspected.recipientKeyIds.size(); ++i)
        {
            records += formatInspectionKeyIdHex(true, &inspected.recipientKeyIds[i][0]);
            records.push_back('\0');
        }
        *keyIdCount = static_cast<int>(inspected.recipientKeyIds.size());
        return writeInspectionRecords(records, outputBufferCapacity, outputBuffer, outputBufferSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::ListSigningKeyIds(const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize, int* keyIdCount) const
{
    try
    {
        if (inputBuffer == nullptr || inputBufferSize <= 0 || outputBufferSize == nullptr || keyIdCount == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        PgpInspectedMessage inspected;
        if (!inspectMessageBuffer(inputBuffer, inputBufferSize, inspected))
        {
            return INVALID_DATA;
        }

        std::string records;
        for (std::size_t i = 0; i < inspected.signatures.size(); ++i)
        {
            records += formatInspectionKeyIdHex(inspected.signatures[i].haveIssuerKeyId, inspected.signatures[i].issuerKeyId);
            records.push_back('\0');
        }
        *keyIdCount = static_cast<int>(inspected.signatures.size());
        return writeInspectionRecords(records, outputBufferCapacity, outputBuffer, outputBufferSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

int CPgpEngine::ListSignatures(const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize, int* signatureCount) const
{
    try
    {
        if (inputBuffer == nullptr || inputBufferSize <= 0 || outputBufferSize == nullptr || signatureCount == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        PgpInspectedMessage inspected;
        if (!inspectMessageBuffer(inputBuffer, inputBufferSize, inspected))
        {
            return INVALID_DATA;
        }

        std::string records;
        for (std::size_t i = 0; i < inspected.signatures.size(); ++i)
        {
            records += formatInspectionKeyIdHex(inspected.signatures[i].haveIssuerKeyId, inspected.signatures[i].issuerKeyId);
            records.push_back(':');
            records += formatInspectionOctetHex(inspected.signatures[i].signatureType);
            records.push_back(':');
            records += formatInspectionOctetHex(inspected.signatures[i].hashAlgorithm);
            records.push_back('\0');
        }
        *signatureCount = static_cast<int>(inspected.signatures.size());
        return writeInspectionRecords(records, outputBufferCapacity, outputBuffer, outputBufferSize);
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

// Human-readable, gpg-`--list-packets`-style text dump of everything the other Is*/List* methods
// above already extract via the SAME inspectMessageBuffer/PgpInspectedMessage call, just surfaced
// together in one report instead of split across 7 narrow boolean/count queries. Envelope-only,
// same as every other inspection method here -- packets nested inside an encrypted (SEIP/AEAD)
// container are NOT visible without decrypting first (matching real gpg's own --list-packets
// behavior when run without a usable secret key/passphrase); this method does not decrypt.
int CPgpEngine::ListPackets(const unsigned char* inputBuffer, const int inputBufferSize, const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const
{
    try
    {
        if (inputBuffer == nullptr || inputBufferSize <= 0 || outputBufferSize == nullptr)
        {
            return INVALID_ARGUMENT;
        }
        PgpInspectedMessage inspected;
        if (!inspectMessageBuffer(inputBuffer, inputBufferSize, inspected))
        {
            return INVALID_DATA;
        }

        std::string report;
        report += "PKESK (public-key encrypted session key) packets: " + std::to_string(inspected.recipientKeyIds.size()) + "\n";
        for (std::size_t i = 0; i < inspected.recipientKeyIds.size(); ++i)
        {
            unsigned char keyId[8];
            std::memcpy(keyId, inspected.recipientKeyIds[i].data(), 8);
            report += "  recipient keyid=" + formatInspectionKeyIdHex(true, keyId) + "\n";
        }
        report += std::string("SKESK (symmetric-key encrypted session key): ") + (inspected.hasSkesk ? "present" : "absent") + "\n";
        report += std::string("Integrity-protected encrypted data (SEIP/AEAD): ") + (inspected.hasIntegrityProtectedData ? "present" : "absent") + "\n";
        report += std::string("Unprotected encrypted data (SED, obsolete): ") + (inspected.hasUnprotectedEncryptedData ? "present" : "absent") + "\n";
        if (inspected.hasCompressedData)
        {
            report += "Compressed Data: algo=" + std::to_string(static_cast<int>(inspected.compressionAlgorithm)) + "\n";
        }
        else if (inspected.hasIntegrityProtectedData || inspected.hasUnprotectedEncryptedData)
        {
            // Same three-way distinction GetCompression already makes -- encrypted with no
            // Compressed Data packet visible OUTSIDE the ciphertext is "unknown", not "absent".
            report += "Compressed Data: unknown (needs decryption)\n";
        }
        else
        {
            report += "Compressed Data: absent\n";
        }
        report += "Signatures visible without decryption: " + std::to_string(inspected.signatures.size()) + "\n";
        for (std::size_t i = 0; i < inspected.signatures.size(); ++i)
        {
            const PgpInspectedSignature& sig = inspected.signatures[i];
            report += "  sigType=0x" + formatInspectionOctetHex(sig.signatureType) +
                      " hashAlgo=" + std::to_string(static_cast<int>(sig.hashAlgorithm)) +
                      " issuerKeyid=" + formatInspectionKeyIdHex(sig.haveIssuerKeyId, sig.issuerKeyId) + "\n";
        }
        if ((inspected.hasIntegrityProtectedData || inspected.hasUnprotectedEncryptedData) && inspected.signatures.empty())
        {
            report += "(note: any One-Pass-Signature/Signature packets embedded inside the encrypted "
                      "container above are not visible without decrypting -- this method inspects the "
                      "outer envelope only)\n";
        }

        if (outputBuffer == nullptr || outputBufferCapacity < static_cast<int>(report.size()))
        {
            *outputBufferSize = static_cast<int>(report.size());
            return BUFFER_TOO_SMALL;
        }
        std::memcpy(outputBuffer, report.data(), report.size());
        *outputBufferSize = static_cast<int>(report.size());
        return NO_ERROR;
    }
    catch (...)
    {
        return UNEXPECTED_ERROR;
    }
}
// -----------------------------------------------------------------------------

} // namespace CryptoApiNS
