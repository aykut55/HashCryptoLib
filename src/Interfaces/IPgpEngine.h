#ifndef CRYPTOAPI_IPGP_ENGINE_H
#define CRYPTOAPI_IPGP_ENGINE_H

#include "Definitions/Definitions.h"

namespace CryptoApiNS
{

// Which public-key algorithm family GenerateKeyPair() below uses for an instance's own identity.
// Moved here (rather than living in Pgp/PgpEngine.h, where it originated) for the same reason
// ProviderTypes.h is split out from CryptoApi.h: CPgpEngine's own header needs to include this
// interface header to derive from IPgpEngine, so the enum types GetKeyAlgorithm/
// EncryptFileCompressed return/accept cannot themselves live in PgpEngine.h without creating a
// circular include. See PgpEngine.h's own (now-removed) copy of this comment for the full RSA vs.
// Ed25519/X25519 identity-shape explanation -- not repeated here to avoid drift between the two.
enum PgpKeyAlgorithm
{
    PGP_KEY_ALGORITHM_RSA           = 0,
    PGP_KEY_ALGORITHM_ED25519_X25519 = 1,
    PGP_KEY_ALGORITHM_PRIME_EC      = 2
};

enum class PgpEccCurve
{
    Curve25519,
    NistP256,
    NistP384,
    NistP521,
    BrainpoolP256,
    BrainpoolP384,
    BrainpoolP512
};

// Which RFC 4880 Compressed Data packet (tag 8, section 5.6) encoding EncryptFileCompressed uses --
// values match the OpenPGP compression algorithm registry (section 9.3) directly. Named
// PgpFileCompressionAlgorithm rather than PgpCompressionAlgorithm to avoid colliding with
// IPgpEngineWrapper.h's own like-named (but NONE/ZIP/ZLIB/BZIP2, gpg "--compress-algo") enum -- the
// two are unrelated types in the same namespace, and both headers are commonly included together.
enum PgpFileCompressionAlgorithm
{
    PGP_FILE_COMPRESSION_ALGORITHM_ZIP  = 1,
    PGP_FILE_COMPRESSION_ALGORITHM_ZLIB = 2
};

// OpenPGP symmetric-key algorithm identifiers.
enum PgpSymmetricAlgorithm
{
    PGP_SYMMETRIC_IDEA = 1,
    PGP_SYMMETRIC_TRIPLEDES = 2,
    PGP_SYMMETRIC_CAST5 = 3,
    PGP_SYMMETRIC_BLOWFISH = 4,
    PGP_SYMMETRIC_AES128 = 7,
    PGP_SYMMETRIC_AES192 = 8,
    PGP_SYMMETRIC_AES256 = 9,
    PGP_SYMMETRIC_TWOFISH = 10,
    PGP_SYMMETRIC_CAMELLIA128 = 11,
    PGP_SYMMETRIC_CAMELLIA192 = 12,
    PGP_SYMMETRIC_CAMELLIA256 = 13
};

enum PgpS2kHashAlgorithm
{
    PGP_S2K_HASH_SHA256 = 8,
    PGP_S2K_HASH_SHA384 = 9,
    PGP_S2K_HASH_SHA512 = 10,
    PGP_S2K_HASH_SHA224 = 11
};

enum PgpRevocationTarget
{
    PGP_REVOCATION_USER_ID,
    PGP_REVOCATION_SUBKEY
};

// The two negative sentinel values GetCompression() writes into its compressionAlgorithm
// out-parameter when there is no Compressed Data packet octet to report. See CPgpEngine's own
// GetCompression doc comment (Pgp/PgpEngine.h) for the full "not present" vs. "unknown, needs
// decryption" distinction.
enum PgpCompressionInspectionResult
{
    PGP_COMPRESSION_NOT_PRESENT              = -1,
    PGP_COMPRESSION_UNKNOWN_NEEDS_DECRYPTION = -2
};

// Fixed per-record byte sizes (NUL terminator included) of the packed, fixed-stride records the
// three List* inspection methods below write into the caller's output buffer. See CPgpEngine's own
// doc comment (Pgp/PgpEngine.h) for the exact record layout.
enum PgpInspectionRecordSize
{
    PGP_INSPECTION_KEY_ID_RECORD_SIZE    = 17,
    PGP_INSPECTION_SIGNATURE_RECORD_SIZE = 23
};

// Pure-virtual mirror of CPgpEngine's instance methods (see Pgp/PgpEngine.h for the full
// documentation of each method -- not repeated here to avoid drift between the two). Exists so a
// CPgpEngine instance created inside a DLL (via CreatePgpEngine(), see CryptoApiFactory.h) can be
// used by a caller that only dynamically loaded that DLL (LoadLibrary/GetProcAddress, see
// DllLoader/CryptoApiDllLoader.h) instead of linking against it at compile time -- same reasoning
// as ICryptoApi. CPgpEngine's constructors (default/rsaKeyBits/keyAlgorithm) are intentionally NOT
// part of this interface -- construction only ever happens on the CPgpEngine side (inside
// CreatePgpEngine(), which always default-constructs -- see that function's own comment for why the
// two non-default constructors are unreachable through the DLL boundary, same limitation
// CreateCryptoApi() already has for CCryptoApi's many constructor overloads).
class IPgpEngine
{
public:
    virtual ~IPgpEngine();
             IPgpEngine();

    virtual PgpKeyAlgorithm GetKeyAlgorithm(void) const = 0;

    virtual int GenerateKeyPair( const char* userId, const int userIdSize,
                                const char* password, const int passwordSize) = 0;

    virtual int GenerateKeyPair( const char* userId, const int userIdSize,
                                const char* password, const int passwordSize,
                                const unsigned int expirationSeconds) = 0;

    virtual unsigned int GetKeyExpirationSeconds(void) const = 0;

    virtual int GetPublicKeyArmoredSize(void) const = 0;
    virtual int GetSecretKeyArmoredSize(void) const = 0;

    virtual int ExportPublicKeyArmored(const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) = 0;
    virtual int ExportSecretKeyArmored(const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) = 0;

    virtual int GetKeyId(char* outputBuffer, const int outputBufferCapacity) const = 0;

    // Full RFC 4880 v4 fingerprint (40 hex chars, no separators) of this instance's own master key
    // -- GetKeyId above returns only the low 16 hex chars (8 bytes) of this same fingerprint.
    // outputBufferCapacity must be >= 41. Empty string before GenerateKeyPair succeeds, same
    // convention as GetKeyId.
    virtual int GetKeyFingerprint(char* outputBuffer, const int outputBufferCapacity) const = 0;

    virtual int RevokeKeyArmored( const char* password, const int passwordSize,
                                 const unsigned char reasonCode, const char* reasonText, const int reasonTextSize,
                                 const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) = 0;

    // Reads back the Reason for Revocation (RFC 4880 5.2.3.23) out of a STANDALONE armored
    // revocation certificate -- i.e. exactly the "-----BEGIN PGP PUBLIC KEY BLOCK-----" text
    // RevokeKeyArmored above produces (this engine's own, or one received from a peer who
    // pre-generated theirs) -- not an already-embedded revocation inside a full exported key
    // block. No password needed: the reason is public, unencrypted signature-subpacket data, not
    // secret-key material. *reasonCode is set to 0 ("no reason specified", same as gpg's own
    // default) and reasonTextOutputBuffer to an empty string when the certificate is well-formed
    // but simply carries no Reason for Revocation subpacket at all (legal per RFC 4880 -- the
    // subpacket is optional) -- INVALID_DATA is reserved for input that isn't a parseable
    // revocation signature at all.
    virtual int GetRevocationReason( const char* revocationCertArmored, const int revocationCertArmoredSize,
                                    unsigned char* reasonCode,
                                    const int reasonTextOutputBufferCapacity, char* reasonTextOutputBuffer, int* reasonTextOutputBufferSize) const = 0;

    // -- Own-identity UID management (multi-UID support, gpg --edit-key adduid/deluid/primary parity) --
    virtual int AddUserId(const char* password, const int passwordSize, const char* userId, const int userIdSize, const bool makePrimary) = 0;

    // deluid equivalent: revokes (does not delete) the UID at userIdIndex -- matches real gpg's own
    // current behavior of layering a 0x30 revocation signature over the existing self-cert rather
    // than removing the UID packet, since hard-deleting a UID breaks third-party certifications on it.
    virtual int RevokeUserId(const char* password, const int passwordSize, const int userIdIndex, const unsigned char reasonCode, const char* reasonText, const int reasonTextSize) = 0;

    virtual int SetPrimaryUserId(const char* password, const int passwordSize, const int userIdIndex) = 0;

    virtual int GetUserIdCount(void) const = 0;
    virtual int GetUserId(const int userIdIndex, char* outputBuffer, const int outputBufferCapacity, int* outputBufferSize) const = 0;
    virtual int GetUserIdIsPrimary(const int userIdIndex, bool* isPrimary) const = 0;
    virtual int GetUserIdIsRevoked(const int userIdIndex, bool* isRevoked) const = 0;

    // -- Own-identity subkey management (multi-subkey support, gpg --edit-key addkey/expire parity) --
    // No algorithm parameter -- a new subkey always matches this instance's own fixed key-algorithm
    // family (see GetKeyAlgorithm above). keyFlags follows RFC 4880 5.2.3.21: 0x02 sign, 0x0C
    // encrypt, 0x20 authenticate. On an Ed25519/X25519-family instance, 0x0C produces an additional
    // X25519 (ECDH, encrypt) subkey and 0x02 a genuine Ed25519 (EdDSA, sign) subkey, both actually
    // usable (SignBuffer/ClearSignString/EncryptAndSignBuffer prefer the newest non-revoked
    // sign-capable subkey over the master key once one exists) -- any other flags value (e.g. 0x20
    // authenticate) still returns NOT_IMPLEMENTED, since that would need a third subkey code path
    // this engine does not yet have.
    virtual int AddSubkey(const char* password, const int passwordSize, const unsigned char keyFlags, const unsigned int expirationSeconds) = 0;

    virtual int RevokeSubkey(const char* password, const int passwordSize, const int subkeyIndex, const unsigned char reasonCode, const char* reasonText, const int reasonTextSize) = 0;

    // subkeyIndex == -1 targets the primary key itself; otherwise an index into the own-subkey list.
    virtual int SetKeyExpiration(const char* password, const int passwordSize, const int subkeyIndex, const unsigned int expirationSeconds) = 0;

    virtual int GetSubkeyCount(void) const = 0;
    virtual int GetSubkeyKeyId(const int subkeyIndex, char* outputBuffer, const int outputBufferCapacity) const = 0;
    virtual int GetSubkeyFingerprint(const int subkeyIndex, char* outputBuffer, const int outputBufferCapacity) const = 0;
    virtual int GetSubkeyIsRevoked(const int subkeyIndex, bool* isRevoked) const = 0;
    virtual int GetSubkeyExpirationSeconds(const int subkeyIndex, unsigned int* expirationSeconds) const = 0;

    // passwd equivalent -- re-encrypts the own master key and every own subkey's secret material
    // under newPassword; oldPassword must match the identity's current password.
    virtual int ChangePassword(const char* oldPassword, const int oldPasswordSize, const char* newPassword, const int newPasswordSize) = 0;

    virtual int ImportPeerPublicKey(const unsigned char* keyBlockBuffer, const int keyBlockBufferSize) = 0;

    // Peer-identity enumeration -- mirrors the own-identity getters above, populated by
    // ImportPeerPublicKey once its parser collects every UID/subkey packet (not just the first of
    // each) from the imported public key block.
    virtual int GetPeerUserIdCount(void) const = 0;
    virtual int GetPeerUserId(const int userIdIndex, char* outputBuffer, const int outputBufferCapacity, int* outputBufferSize) const = 0;
    virtual int GetPeerSubkeyCount(void) const = 0;
    virtual int GetPeerSubkeyKeyId(const int subkeyIndex, char* outputBuffer, const int outputBufferCapacity) const = 0;

    virtual int GetPeerKeyId(char* outputBuffer, const int outputBufferCapacity) const = 0;

    virtual int ImportAdditionalRecipientPublicKey(const unsigned char* keyBlockBuffer, const int keyBlockBufferSize) = 0;

    // Selects the message cipher for buffer and file encryption, including signed messages.
    // Defaults to AES-256. IDEA, TripleDES and CAST5 are accepted only while reading messages.
    // Decryption selects the cipher identified in the message. Secret-key S2K remains AES-only.
    virtual int SetSymmetricCipherPreference(const PgpSymmetricAlgorithm algorithm) = 0;
    virtual PgpSymmetricAlgorithm GetSymmetricCipherPreference(void) const = 0;

    virtual int EncryptBuffer( const unsigned char* inputBuffer, const int inputBufferSize,
                              const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize) = 0;

    virtual int EncryptStringArmored( const char* inputString, const int inputStringSize,
                                     const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) = 0;

    // Combined sign+encrypt -- real gpg's own default "--sign --encrypt" wire format (One-Pass-
    // Signature + Literal Data + Signature, all inside the SAME compressed+encrypted container),
    // NOT the same as calling EncryptBuffer/SignBuffer separately (two independent messages).
    // Requires both an own identity (signing) and an imported peer key (encryption recipient).
    virtual int EncryptAndSignBuffer( const char* password, const int passwordSize,
                                     const unsigned char* inputBuffer, const int inputBufferSize,
                                     const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize) = 0;

    virtual int EncryptAndSignStringArmored( const char* password, const int passwordSize,
                                            const char* inputString, const int inputStringSize,
                                            const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) = 0;

    virtual int DecryptBuffer( const char* password, const int passwordSize,
                              const unsigned char* inputBuffer, const int inputBufferSize,
                              const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize) = 0;

    virtual int DecryptStringArmored( const char* password, const int passwordSize,
                                    const char* inputString, const int inputStringSize,
                                    const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize) = 0;

    // Counterpart to EncryptAndSignBuffer/EncryptAndSignStringArmored above -- decrypts AND
    // requires/verifies an embedded (one-pass) signature. Returns INVALID_DATA if the decrypted
    // content carries no signature at all (a plain encrypted-only message is a structural mismatch
    // for this method -- use DecryptBuffer/DecryptStringArmored instead). isSignatureValid is only
    // meaningful when the return value is NO_ERROR.
    virtual int DecryptAndVerifyBuffer( const char* password, const int passwordSize,
                                       const unsigned char* inputBuffer, const int inputBufferSize,
                                       const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize,
                                       bool* isSignatureValid) = 0;

    virtual int DecryptAndVerifyStringArmored( const char* password, const int passwordSize,
                                              const char* inputString, const int inputStringSize,
                                              const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize,
                                              bool* isSignatureValid) = 0;

    virtual int SignBuffer( const char* password, const int passwordSize,
                           const unsigned char* inputBuffer, const int inputBufferSize,
                           const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize) = 0;

    virtual int VerifyBuffer( const unsigned char* inputBuffer, const int inputBufferSize,
                             const unsigned char* signatureBuffer, const int signatureBufferSize, bool* isValid) = 0;

    virtual int ClearSignString( const char* password, const int passwordSize,
                                const char* inputString, const int inputStringSize,
                                const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) = 0;

    virtual int VerifyClearSignedString(const char* clearSignedString, const int clearSignedStringSize, bool* isValid) = 0;

    // Ergonomic companion to VerifyClearSignedString -- returns the same canonical signed-body
    // text that method hashes (dash-unescaped, trailing whitespace stripped, CRLF-joined), without
    // needing a peer key imported or checking any signature at all. For a caller that only wants
    // the original message back, not an authenticity check.
    virtual int ExtractClearSignedText( const char* clearSignedString, const int clearSignedStringSize,
                                       const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const = 0;

    virtual int EncryptFile( const char* inputFilePath, const char* outputFilePath,
                            ProgressCallback onProgress, void* progressUserData) = 0;

    virtual int EncryptFileCompressed( const char* inputFilePath, const char* outputFilePath,
                                      const PgpFileCompressionAlgorithm compressionAlgorithm,
                                      ProgressCallback onProgress, void* progressUserData) = 0;

    virtual int DecryptFile( const char* password, const int passwordSize,
                            const char* inputFilePath, const char* outputFilePath,
                            ProgressCallback onProgress, void* progressUserData) = 0;

    virtual int SignFile( const char* password, const int passwordSize,
                        const char* inputFilePath, const char* signatureFilePath,
                        ProgressCallback onProgress, void* progressUserData) = 0;

    virtual int VerifyFile( const char* inputFilePath, const char* signatureFilePath,
                          bool* isValid, ProgressCallback onProgress, void* progressUserData) = 0;

    virtual int IsPublicKeyEncrypted( const unsigned char* inputBuffer, const int inputBufferSize,
                                     bool* isPublicKeyEncrypted) const = 0;

    virtual int IsPasswordEncrypted( const unsigned char* inputBuffer, const int inputBufferSize,
                                    bool* isPasswordEncrypted) const = 0;

    virtual int IsIntegrityProtected( const unsigned char* inputBuffer, const int inputBufferSize,
                                     bool* isIntegrityProtected) const = 0;

    virtual int GetCompression( const unsigned char* inputBuffer, const int inputBufferSize,
                               int* compressionAlgorithm) const = 0;

    virtual int ListEncryptionKeyIds( const unsigned char* inputBuffer, const int inputBufferSize,
                                     const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize,
                                     int* keyIdCount) const = 0;

    virtual int ListSigningKeyIds( const unsigned char* inputBuffer, const int inputBufferSize,
                                  const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize,
                                  int* keyIdCount) const = 0;

    virtual int ListSignatures( const unsigned char* inputBuffer, const int inputBufferSize,
                               const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize,
                               int* signatureCount) const = 0;

    // Human-readable, gpg-`--list-packets`-style text dump combining everything the Is*/List*
    // methods above already extract into one report. Envelope-only, same limitation as those
    // methods -- packets inside an encrypted (SEIP/AEAD) container are not visible without
    // decrypting first.
    virtual int ListPackets( const unsigned char* inputBuffer, const int inputBufferSize,
                            const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const = 0;

    // Encrypt explicit input/output pairs in order. Stops on the first error or cancellation.
    // Completed outputs remain available, and existing destinations are never overwritten.
    virtual int EncryptFiles(const char* const* inputPaths, const char* const* outputPaths, int fileCount,
                             int* completedCount, ProgressCallback onProgress, void* progressUserData) = 0;

    // Encrypt regular files into a separate directory tree, appending .pgp to each name.
    // Progress follows EncryptFile and restarts for each file.
    virtual int EncryptFolder(const char* inputDirectory, const char* outputDirectory, bool recursive,
                              int* completedCount, ProgressCallback onProgress, void* progressUserData) = 0;

    // Sets the iterated-and-salted S2K byte count for new secret material from GenerateKeyPair,
    // AddSubkey, and ChangePassword. Valid requests are 1024 to 65011712, rounded up to the next
    // encodable value. The default is 65536. Existing secret packets keep their original count.
    virtual int SetS2kCount(unsigned int byteCount) = 0;
    virtual unsigned int GetS2kCount(void) const = 0;

    // These settings protect newly generated or reprotected secret packets. Message encryption
    // has a separate cipher preference. Defaults: SHA-256 and AES-256.
    virtual int SetS2kHash(PgpS2kHashAlgorithm algorithm) = 0;
    virtual PgpS2kHashAlgorithm GetS2kHash(void) const = 0;
    virtual int SetS2kCipher(PgpSymmetricAlgorithm algorithm) = 0;
    virtual PgpSymmetricAlgorithm GetS2kCipher(void) const = 0;

    // Read-only HKP/HKPS lookup using a server origin and a UTF-8 query. The result is the
    // length-delimited machine-readable index; HTTP 404 is represented by "info:1:0\n".
    // A capacity retry issues another request.
    virtual int SearchKeys(const char* keyserverUrl, int keyserverUrlSize, const char* query, int querySize,
                           int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const = 0;

    // Downloads one armored public key by exact 40-hex primary fingerprint. HTTP 404 sets
    // found=false. A found block matches the fingerprint and is returned without importing it.
    virtual int ReceiveKey(const char* keyserverUrl, int keyserverUrlSize, const char* fingerprint,
                           int fingerprintSize, bool* found, int outputBufferCapacity,
                           char* outputBuffer, int* outputBufferSize) const = 0;

    // Publishes this instance's own public key. Call only with the intended keyserver.
    virtual int SendKey(const char* keyserverUrl, int keyserverUrlSize) const = 0;

    // Refreshes the primary imported peer by its existing fingerprint. A missing key leaves
    // updated=false. Self-signatures must use a signature profile supported by the native engine.
    virtual int RefreshPeerKey(const char* keyserverUrl, int keyserverUrlSize, bool* updated) = 0;

    // Saves the active RSA or Ed25519/X25519 identity in a password-protected OpenPGP file named by its
    // fingerprint. The directory is created if needed. Existing files are kept.
    virtual int SaveOwnIdentity(const char* directory) const = 0;
    // Lists stored primary fingerprints, one per line without a NUL terminator.
    virtual int ListOwnIdentities(const char* directory, int capacity, char* output, int* outputSize) const = 0;
    // Loads a native identity by its 40-hex fingerprint. Failure keeps the active key.
    virtual int LoadOwnIdentity(const char* directory, const char* fingerprint, int fingerprintSize,
                                const char* password, int passwordSize) = 0;
    // Finds stored identities by exact 16-hex primary Key ID or a UID substring.
    // ASCII letters compare case-insensitively. Output is a sorted list of full fingerprints.
    virtual int FindOwnIdentities(const char* directory, const char* query, int querySize, bool byKeyId,
                                  int capacity, char* output, int* outputSize) const = 0;

    // Reads a v4 revocation signature attached to a UID or subkey in a public key block
    // (binary or armored). Both indices are zero-based in packet order. Metadata inspection
    // only: callers must verify signatures separately before trusting the result.
    // If the target exists but the requested revocation does not, found is false, code is
    // zero and text size is zero. A found revocation's text size includes its NUL terminator.
    virtual int GetKeyBlockRevocationReason(const unsigned char* keyBlock, int keyBlockSize, PgpRevocationTarget target,
                                            int targetIndex, int revocationIndex, bool* found, unsigned char* reasonCode,
                                            int reasonTextCapacity, char* reasonText, int* reasonTextSize) const = 0;

    // Imports a v4 OpenPGP public key from a GnuPG KBX file by its 40-hex primary fingerprint.
    // Paths are UTF-8. Files up to 64 MiB are supported. A missing key returns NO_ERROR with found=false.
    // No trust settings are imported.
    virtual int ImportPeerPublicKeyFromKbx(const char* filePath, const char* fingerprint, int fingerprintSize, bool* found) = 0;

    // Copies a JPEG image attribute by zero-based index from a public key block.
    // Use capacity zero to query size. This operation reads packet data without trusting the image.
    virtual int GetKeyBlockJpegPhoto(const unsigned char* keyBlock, int keyBlockSize, int photoIndex,
                             int capacity, unsigned char* output, int* outputSize) const = 0;

    // Produces an RSA/SHA-256 version 3 detached binary signature for legacy readers.
    virtual int SignBufferV3(const char* password, int passwordSize, const unsigned char* inputBuffer, int inputBufferSize,
                     int capacity, unsigned char* output, int* outputSize) = 0;

    virtual int AddPhotoId(const unsigned char* jpeg, int jpegSize, const char* password, int passwordSize) = 0;

    // Authorizes the primary RSA or Ed25519 key in a verified public key block to revoke this identity.
    virtual int AddDesignatedRevoker(const unsigned char* keyBlock, int keyBlockSize, const char* password, int passwordSize) = 0;

    // Signs a revocation for a key whose verified direct-key signature designates the active identity.
    virtual int GenerateDesignatedRevocation(const unsigned char* keyBlock, int keyBlockSize, const char* password,
                                     int passwordSize, int capacity, char* output, int* outputSize) = 0;

    // Attaches an authenticated external encryption subkey selected by full v4 fingerprint.
    virtual int AddAdditionalDecryptionSubkey(const unsigned char* keyBlock, int keyBlockSize, const char* fingerprint,
                                      int fingerprintSize, const char* password, int passwordSize) = 0;

    virtual int GenerateKeyPairForCurve(PgpEccCurve curve, const char* userId, int userIdSize, const char* password,
                                int passwordSize, unsigned int expirationSeconds) = 0;

    // Opt in to LibrePGP AES-OCB for message and file encryption.
    // The default remains SEIP v1.
    virtual int SetAeadEnabled(bool enabled) = 0;
    // Select RFC 9580 SEIPD v2 with AES-OCB and v6 PKESK packets.
    virtual int SetSeipdV2Enabled(bool enabled) = 0;

protected:

private:

};

} // namespace CryptoApiNS

#endif
