// DLL entry point only; shared SDK implementation will live in src.
// The empty entry point needs no Windows SDK declarations.
//
// Faz B (DllBuilder-MSVC parite taramasi, 2026-12-08): DllBuilder kendi provider/Pgp/Certificates/
// Ssh/Tester .cpp'lerini DOGRUDAN derliyor (LibBuilder gibi ayri bir ara statik lib yok, bu zaten
// final .dll link hedefi), ama 3rdParty bagimlilik taraflari (OpenSSL/CryptoPP/libgcrypt/libssh2)
// hala kendi ayri .cbproj'larinda -- ILINK_LibraryPath sadece arama yolu ekler, gercek linklemeyi
// bu pragma'lar yapar (LibRunner/AppBuilder Main.cpp'deki AYNI desen).
#if defined(__BORLANDC__) && defined(_WIN64)
#pragma link "OpenSslBuilder.a"
#pragma link "CryptoPPBuilder.a"
#pragma link "libgcrypt-20-bcc64.a"
#pragma link "Libssh2Builder.a"
#endif

extern "C" int __stdcall DllEntryPoint(void*, unsigned long, void*)
{
    return 1;
}
