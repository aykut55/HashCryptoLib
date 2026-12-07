#include "CryptoProviderRegistry.h"

#include "Providers/MicrosoftProvider/MicrosoftProviderFactory.h"
#ifndef CRYPTOAPI_EXCLUDE_CRYPTOPP
#include "Providers/CryptoPPProvider/CryptoPPProviderFactory.h"
#endif
#ifndef CRYPTOAPI_EXCLUDE_BOTAN
#include "Providers/BotanProvider/BotanProviderFactory.h"
#endif
#ifndef CRYPTOAPI_EXCLUDE_OPENSSL
#include "Providers/OpenSslProvider/OpenSslProviderFactory.h"
#endif
#ifndef CRYPTOAPI_EXCLUDE_LIBGCRYPT
#include "Providers/LibgcryptProvider/LibgcryptProviderFactory.h"
#endif

namespace CryptoApiNS
{

// CRYPTOAPI_EXCLUDE_CRYPTOPP/BOTAN/OPENSSL/LIBGCRYPT let a consumer (currently the C++Builder
// projects under projects/cppbuilder) compile this registry -- a mandatory CCryptoApi dependency --
// without pulling in a given provider's own heavy third-party headers (Botan's amalgamation
// requires C++20, CryptoPP/OpenSSL/libgcrypt have their own toolchain-specific build steps). None of
// these macros are defined by the MSVC projects, so MSVC behavior is unchanged.
std::unique_ptr<ICryptoProviderFactory> CreateProviderFactory(const ProviderKind kind)
{
    try
    {
        switch (kind)
        {
            case PROVIDER_MICROSOFT:
                return std::unique_ptr<ICryptoProviderFactory>(new CMicrosoftProviderFactory());
#ifndef CRYPTOAPI_EXCLUDE_CRYPTOPP
            case PROVIDER_CRYPTOPP:
                return std::unique_ptr<ICryptoProviderFactory>(new CCryptoPPProviderFactory());
#endif
#ifndef CRYPTOAPI_EXCLUDE_BOTAN
            case PROVIDER_BOTAN:
                return std::unique_ptr<ICryptoProviderFactory>(new CBotanProviderFactory());
#endif
#ifndef CRYPTOAPI_EXCLUDE_OPENSSL
            case PROVIDER_OPENSSL:
                return std::unique_ptr<ICryptoProviderFactory>(new COpenSslProviderFactory());
#endif
#ifndef CRYPTOAPI_EXCLUDE_LIBGCRYPT
            case PROVIDER_LIBGCRYPT:
                return std::unique_ptr<ICryptoProviderFactory>(new CLibgcryptProviderFactory());
#endif
            default:
                return nullptr;
        }
    }
    catch (...)
    {
        return nullptr;
    }
}
// -----------------------------------------------------------------------------

} // namespace CryptoApiNS
