#ifndef CRYPTOAPI_IPGP_ENGINE_WRAPPER_H
#define CRYPTOAPI_IPGP_ENGINE_WRAPPER_H

#include "Interfaces/IPgpEngine.h"

namespace CryptoApiNS
{

// Selects which RFC 4880 5.2.3.9 compression algorithm (or none) real gpg's own "--compress-algo"
// option applies, for the EncryptBuffer/EncryptStringArmored/EncryptBufferMultiRecipient/
// EncryptStringArmoredMultiRecipient overloads below that accept one. Moved here (rather than
// living in Pgp/PgpEngineWrapper.h, where it originated) for the same reason IPgpEngine.h holds
// PgpKeyAlgorithm/PgpFileCompressionAlgorithm/etc.: CPgpEngineWrapper's own header needs to include
// this interface header to derive from IPgpEngineWrapper, so this enum type cannot live in
// PgpEngineWrapper.h without creating a circular include. See CPgpEngineWrapper's own EncryptBuffer
// overload doc comment (Pgp/PgpEngineWrapper.h) for the exact numeric-value-to-algorithm mapping --
// not repeated here to avoid drift between the two.
enum PgpCompressionAlgorithm
{
    PGP_COMPRESSION_ALGORITHM_NONE  = 0,
    PGP_COMPRESSION_ALGORITHM_ZIP   = 1,
    PGP_COMPRESSION_ALGORITHM_ZLIB  = 2,
    PGP_COMPRESSION_ALGORITHM_BZIP2 = 3
};

enum PgpOwnerTrust
{
    PGP_OWNERTRUST_UNKNOWN = 0,
    PGP_OWNERTRUST_EXPIRED = 1,
    PGP_OWNERTRUST_UNDEFINED = 2,
    PGP_OWNERTRUST_NEVER = 3,
    PGP_OWNERTRUST_MARGINAL = 4,
    PGP_OWNERTRUST_FULL = 5,
    PGP_OWNERTRUST_ULTIMATE = 6
};

enum class PgpTrustModel
{
    Default,
    Auto,
    Pgp,
    Classic,
    Tofu,
    TofuPgp,
    Direct,
    Always
};

enum class PgpTofuPolicy
{
    Auto,
    Good,
    Unknown,
    Bad,
    Ask
};

// Pure-virtual mirror of CPgpEngineWrapper's instance methods (see Pgp/PgpEngineWrapper.h for the
// full documentation of each method -- not repeated here to avoid drift between the two). Exists so
// a CPgpEngineWrapper instance created inside a DLL (via CreatePgpEngineWrapper(), see
// CryptoApiFactory.h) can be used by a caller that only dynamically loaded that DLL instead of
// linking against it at compile time -- same reasoning as ICryptoApi/IPgpEngine.
// CPgpEngineWrapper's constructors (default/rsaKeyBits) are intentionally NOT part of this
// interface -- construction only ever happens on the CPgpEngineWrapper side (inside
// CreatePgpEngineWrapper(), which always default-constructs, same limitation CreatePgpEngine() has
// for CPgpEngine's own non-default constructors).
class IPgpEngineWrapper
{
public:
    virtual ~IPgpEngineWrapper();
             IPgpEngineWrapper();

    virtual bool IsGnuPgAvailable(void) const = 0;

    // Switches this instance from its auto-generated temporary --homedir to a caller-supplied
    // persistent one. Must be called before any other operation (GenerateKeyPair/LoadOwnIdentity/
    // etc.) if used at all. Creates homeDir if it does not already exist. Unlike the default temp
    // homedir, a caller-supplied one is NOT removed by the destructor -- it is meant to survive
    // process exit so a LATER, separate process can reconnect to the same identity via
    // LoadOwnIdentity below. Returns UNEXPECTED_ERROR if homeDir cannot be created/accessed.
    virtual int SetHomeDir(const char* homeDir, const int homeDirSize) = 0;

    // Scans the keyring under this instance's current --homedir for an existing secret key and, if
    // exactly one is found, adopts it as this instance's own identity -- the same state
    // GenerateKeyPair sets right after it succeeds. This is what lets a fresh process (a later,
    // separate CLI invocation pointed at the same SetHomeDir directory) reconnect to an identity an
    // earlier process generated, without regenerating it. Returns INVALID_DATA if zero or more than
    // one secret key is present (ambiguous; only a single identity per homedir is supported).
    virtual int LoadOwnIdentity(void) = 0;

    // Overrides the symmetric cipher gpg picks for subsequent Encrypt*/EncryptBufferSymmetric calls
    // (real gpg's own "--personal-cipher-preferences", e.g. "AES256"/"AES192"/"3DES" -- any name
    // gpg's own --version reports as a supported cipher; this method does not validate the name
    // itself, gpg does at encrypt time). Passing an empty string reverts to gpg's own default
    // (nothing added to the command line, byte-for-byte identical to before this method existed).
    virtual int SetCipherPreference(const char* cipherName, const int cipherNameSize) = 0;

    virtual int GenerateKeyPair( const char* userId, const int userIdSize,
                                const char* password, const int passwordSize) = 0;

    virtual int GenerateKeyPair( const char* userId, const int userIdSize,
                                const char* password, const int passwordSize,
                                const unsigned int expirationSeconds) = 0;

    virtual int GenerateKeyPairEcc( const char* userId, const int userIdSize,
                                   const char* password, const int passwordSize) = 0;

    virtual int GenerateKeyPairEcc( const char* userId, const int userIdSize,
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
    // outputBufferCapacity must be >= 41. Empty string before GenerateKeyPair/GenerateKeyPairEcc/
    // LoadOwnIdentity succeeds, same convention as GetKeyId.
    virtual int GetKeyFingerprint(char* outputBuffer, const int outputBufferCapacity) const = 0;

    virtual int RevokeKeyArmored( const char* password, const int passwordSize,
                                 const unsigned char reasonCode, const char* reasonText, const int reasonTextSize,
                                 const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) = 0;

    // -- Own-identity UID/subkey management (multi-UID/multi-subkey support -- gpg --edit-key
    // adduid/deluid/addkey/expire/primary/passwd parity), delegated to real gpg's own --quick-*
    // one-shot commands (no interactive --edit-key menu scripting needed for these). GenerateKeyPair/
    // GenerateKeyPairEcc/LoadOwnIdentity must have succeeded first; password must match the
    // identity's current passphrase. See Pgp/PgpEngineWrapper.h for full per-method documentation.
    virtual int AddUserId(const char* password, const int passwordSize, const char* newUserId, const int newUserIdSize, const bool makePrimary) = 0;

    // deluid equivalent: revokes (gpg --quick-revoke-uid), never hard-deletes -- same reasoning as
    // CPgpEngine's own RevokeUserId (see IPgpEngine.h).
    virtual int RevokeUserId(const char* password, const int passwordSize, const char* userId, const int userIdSize) = 0;

    virtual int SetPrimaryUserId(const char* password, const int passwordSize, const char* userId, const int userIdSize) = 0;

    // usageSpec is gpg's own --quick-add-key usage string (e.g. "encrypt", "sign", "auth", or a
    // comma-separated combination); the new subkey always reuses the primary key's own algorithm
    // (gpg's "default" keyword), matching the native CPgpEngine::AddSubkey's no-algorithm-parameter
    // design. expirationSeconds == 0 means never-expire.
    virtual int AddSubkey(const char* password, const int passwordSize, const char* usageSpec, const int usageSpecSize, const unsigned int expirationSeconds) = 0;

    // subkeyFingerprint == nullptr/0-length targets the primary key itself; otherwise the full
    // 40-hex fingerprint of one specific own subkey (see GetKeyFingerprint's own doc comment for
    // the format) -- matches the native CPgpEngine::SetKeyExpiration's subkeyIndex==-1 convention.
    virtual int SetKeyExpiration(const char* password, const int passwordSize, const unsigned int expirationSeconds, const char* subkeyFingerprint, const int subkeyFingerprintSize) = 0;

    // passwd equivalent -- re-encrypts every secret-key packet in this identity under newPassword;
    // oldPassword must match the identity's current passphrase.
    virtual int ChangePassword(const char* oldPassword, const int oldPasswordSize, const char* newPassword, const int newPasswordSize) = 0;

    // disable/enable equivalent -- flips this identity's own public-keyring "disabled" flag (a
    // local gpg-keyring attribute; does not touch the secret key, and has no native CPgpEngine
    // analogue -- that engine has no persisted keyring to disable a key within).
    virtual int SetKeyDisabled(const bool disabled) = 0;
    virtual int GetKeyDisabled(bool* isDisabled) const = 0;

    virtual int ImportPeerPublicKey(const unsigned char* keyBlockBuffer, const int keyBlockBufferSize) = 0;

    virtual int GetPeerKeyId(char* outputBuffer, const int outputBufferCapacity) const = 0;

    virtual int GetImportedPeerKeyCount(void) const = 0;

    virtual int GetImportedPeerKeyId(const int peerIndex, char* outputBuffer, const int outputBufferCapacity) const = 0;

    virtual int GetKeyringListing(const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const = 0;

    virtual int GetKeyringKeyCount(void) const = 0;

    virtual int GetKeyringKeyId(const int keyIndex, char* outputBuffer, const int outputBufferCapacity) const = 0;

    virtual int DeletePeerPublicKey(const char* keyId, const int keyIdSize) = 0;

    virtual int DeleteOwnIdentity(void) = 0;

    // Keyserver network operations (real gpg/dirmngr HKP/HKPS) -- genuine network calls, treat
    // failures the same way as the existing RFC3161 timestamp tests (tolerate no network).
    virtual int SendKey(const char* keyserverUrl, const int keyserverUrlSize) = 0;

    virtual int ReceiveKey(const char* keyserverUrl, const int keyserverUrlSize, const char* keyId, const int keyIdSize) = 0;

    virtual int RefreshKeys(const char* keyserverUrl, const int keyserverUrlSize) = 0;

    virtual int EncryptBuffer( const unsigned char* inputBuffer, const int inputBufferSize,
                              const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize) = 0;

    virtual int EncryptBuffer( const unsigned char* inputBuffer, const int inputBufferSize,
                              const PgpCompressionAlgorithm compressionAlgorithm,
                              const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize) = 0;

    virtual int EncryptStringArmored( const char* inputString, const int inputStringSize,
                                     const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) = 0;

    virtual int EncryptStringArmored( const char* inputString, const int inputStringSize,
                                     const PgpCompressionAlgorithm compressionAlgorithm,
                                     const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) = 0;

    virtual int EncryptBufferSymmetric( const char* passphrase, const int passphraseSize,
                                       const unsigned char* inputBuffer, const int inputBufferSize,
                                       const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize) = 0;

    virtual int EncryptStringArmoredSymmetric( const char* passphrase, const int passphraseSize,
                                              const char* inputString, const int inputStringSize,
                                              const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) = 0;

    virtual int EncryptBufferMultiRecipient( const unsigned char* inputBuffer, const int inputBufferSize,
                                            const char* const* recipientKeyIds, const int recipientCount,
                                            const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize) = 0;

    virtual int EncryptBufferMultiRecipient( const unsigned char* inputBuffer, const int inputBufferSize,
                                            const char* const* recipientKeyIds, const int recipientCount,
                                            const PgpCompressionAlgorithm compressionAlgorithm,
                                            const int outputBufferCapacity, unsigned char* outputBuffer, int* outputBufferSize) = 0;

    virtual int EncryptStringArmoredMultiRecipient( const char* inputString, const int inputStringSize,
                                                   const char* const* recipientKeyIds, const int recipientCount,
                                                   const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) = 0;

    virtual int EncryptStringArmoredMultiRecipient( const char* inputString, const int inputStringSize,
                                                   const char* const* recipientKeyIds, const int recipientCount,
                                                   const PgpCompressionAlgorithm compressionAlgorithm,
                                                   const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) = 0;

    // Combined "gpg --sign --encrypt" in ONE gpg invocation -- real gpg's own default sign+encrypt
    // wire format (a One-Pass-Signature packet, then the data, then a Signature packet, all inside
    // the SAME compressed+encrypted container), NOT the result of calling EncryptBuffer/SignBuffer
    // separately (which produces two independent messages instead). Requires this instance's own
    // identity (GenerateKeyPair*/LoadOwnIdentity) for signing and an imported peer key (
    // ImportPeerPublicKey) as the encryption recipient, same preconditions as EncryptBuffer/
    // SignBuffer individually.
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

    virtual int EncryptFile( const char* inputFilePath, const char* outputFilePath,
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

    // Real gpg's own unparsed "gpg --list-packets" text, verbatim -- the same text the Is*/List*
    // methods above already derive their narrow booleans/counts from, surfaced as the full
    // human-readable dump instead. Read-only/envelope-only, same as those methods.
    virtual int GetPacketListing( const unsigned char* inputBuffer, const int inputBufferSize,
                                 const int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const = 0;

    // Search an HKP(S) server without importing keys. Returns GnuPG's machine-readable
    // info/pub/uid records (including info:1:0 for a successful empty response).
    // Output is length-delimited. A capacity retry issues another search request.
    virtual int SearchKeys(const char* keyserverUrl, int keyserverUrlSize, const char* query, int querySize,
                           int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const = 0;

    // GnuPG ownertrust in the current home directory, addressed by a full 40-hex fingerprint.
    // An absent entry reads as UNKNOWN. Set accepts UNDEFINED through ULTIMATE and preserves
    // trustdb flags such as the disabled bit.
    virtual int GetOwnerTrust(const char* fingerprint, int fingerprintSize, PgpOwnerTrust* trust) const = 0;
    virtual int SetOwnerTrust(const char* fingerprint, int fingerprintSize, PgpOwnerTrust trust) = 0;

    // Lists primary secret-key fingerprints, one per line, using length-delimited output.
    // A successful empty keyring returns zero bytes. Subkey fingerprints are excluded.
    virtual int ListOwnIdentities(int outputBufferCapacity, char* outputBuffer, int* outputBufferSize) const = 0;

    // Selects the primary secret key with this exact 40-hex fingerprint in the current home.
    // On failure the previous selection remains active. Secret key export still requires generation.
    virtual int LoadOwnIdentity(const char* fingerprint, int fingerprintSize) = 0;

    // Certifies useful user IDs on the verified primary fingerprint using the active identity.
    // Local certifications stay in the GnuPG keyring during ordinary public-key export.
    virtual int CertifyPublicKey(const char* fingerprint, int fingerprintSize, bool localOnly,
                                 const char* password, int passwordSize) = 0;
    // Revokes certifications issued by the active identity on this primary fingerprint.
    virtual int RevokePublicKeyCertification(const char* fingerprint, int fingerprintSize,
                                 const char* password, int passwordSize) = 0;

    // Per instance. Default keeps legacy encryption behavior and uses GnuPG defaults for inspection.
    virtual int SetTrustModel(PgpTrustModel model) = 0;
    virtual PgpTrustModel GetTrustModel(void) const = 0;
    // Sets the policy for all TOFU bindings of a local primary fingerprint.
    virtual int SetTofuPolicy(const char* fingerprint, int fingerprintSize, PgpTofuPolicy policy) = 0;
    // Recalculates the GnuPG Web of Trust in the current home.
    virtual int CheckTrustDatabase(void) = 0;
    // GnuPG colon records include key/UID validity and available TOFU data.
    // When requested, sig/rev records include GnuPG certification check results.
    // Output length excludes a NUL terminator.
    virtual int GetKeyTrustRecords(const char* fingerprint, int fingerprintSize, bool checkCertifications,
                           int capacity, char* output, int* outputSize) const = 0;

    virtual int GenerateKeyPairForCurve(PgpEccCurve curve, const char* userId, int userIdSize,
                                const char* password, int passwordSize, unsigned int expirationSeconds) = 0;

    // Generates an RSA identity with an explicitly designated public revoker.
    virtual int GenerateKeyPairWithRevoker(const char* userId, int userIdSize, const char* password, int passwordSize,
                                   unsigned int expirationSeconds, const char* revokerFingerprint, int fingerprintSize) = 0;

    // Adds the specified external encryption subkey to the active key as an additional decryption recipient.
    virtual int AddAdditionalDecryptionSubkey(const char* subkeyFingerprint, int fingerprintSize,
                                      const char* password, int passwordSize) = 0;

    // Adds a signed JPEG photo ID to the active identity using a UTF-8 file path.
    virtual int AddPhotoId(const char* jpegPath, const char* password, int passwordSize) = 0;

    // Produces an armored revocation certificate using the active designated revoker.
    virtual int GenerateDesignatedRevocation(const char* fingerprint, int fingerprintSize, const char* password, int passwordSize,
                                     int capacity, char* output, int* outputSize) = 0;

protected:

private:

};

} // namespace CryptoApiNS

#endif
