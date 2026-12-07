# Kurallar

## Dosya biçimi

- Her dosya değişikliğinden sonra, değiştirilen dosyanın satır sonları Windows uyumlu CRLF olacak şekilde düzenlenir; karışık LF/CRLF satır sonları bırakılmaz.

## Sınıf ve interface adlandırma

- C++ class adları `C` harfiyle başlar. Örnek: `CCryptoApi`.
- Interface adları `I` harfiyle başlar. Örnek: `ICryptoProvider`.
- Dosya adlarında class ve interface önekleri kullanılmaz. Örnek: `CCryptoApiTester` sınıfı `CryptoApiTester.h` ve `CryptoApiTester.cpp` dosyalarında tutulur.

## Metot adlandırma

- Parametresiz metotların bildirim ve tanımlarında boş `()` yerine `(void)` kullanılır. Örnek: `const char* GetVersion(void) const;`.
- Aksi belirtilmedikçe metin döndürmek için tasarlanan metotlar `const char*` döndürür.
- Döndürülen `const char*` salt okunurdur ve çağıran taraf bu belleği değiştirmez veya serbest bırakmaz.
- Yazılabilir metin çıktısı gerektiğinde çağıran tarafın sağladığı `char*` buffer ve buffer kapasitesi kullanılır.

- `public` metot adları büyük harfle başlar. Örnek: `CalculateCheckSum`.
- `protected` ve `private` metot adları küçük harfle başlar. Örnek: `calculateCheckSum`.
- Constructor ve destructor adları C++ gereği sınıf adıyla aynıdır.
- Her method implementasyonunun kapanış süslü parantezinden hemen sonra `.cpp` dosyasında toplam 80 karakterlik `// -----------------------------------------------------------------------------` ayıracı eklenir. Ayraçtan sonra sonraki methoddan önce bir boş satır bırakılır.
- `.cpp` dosyalarındaki method tanımlarında (implementasyonlarda) parametre listesi tek satırda yazılır (örnek: `int CCryptoApi::EncryptFile(const char* password, const char* inputFilePath, const char* outputFilePath, ProgressCallback onProgress, void* progressUserData)`). Bu kural yalnız `.cpp` implementasyonu içindir; `.h` dosyasındaki bildirimlerde mevcut çok satırlı/hizalı format korunur.

## Hata ve exception yönetimi

- Yazılan her method implementasyonuna otomatik olarak try/catch blokları eklenir.
- DLL sınırından exception dışarı taşırılmaz; yakalanan hatalar uygun error code değerlerine dönüştürülür.

## Metin ve buffer kodlaması

- EncryptBuffer ve DecryptBuffer ikili veri API’leridir; input/output buffer’ları byte dizisi olarak işlenir ve Unicode/ANSI dönüşümü uygulanmaz.
- Bu metotların const char* password parametresi UTF-8 metin taşır; passwordSize UTF-8 byte uzunluğudur.
- Buffer API’leri için ayrı Unicode veya ANSI overload’ları eklenmez. Metin API’lerinde encoding açıkça belirtilir.

- EncryptString ve DecryptString UTF-8 byte dizileri kullanır; uzunluklar terminatör hariç byte sayısıdır. Çıktı çağıranın bufferına yazılır ve otomatik null terminator eklenmez.
- EncryptFile ve DecryptFile dosya yolları UTF-8 olarak verilir; ANSI code page varsayılmaz.

- Output buffer kapasitesi yetmediğinde metot `BUFFER_TOO_SMALL` döndürür ve `outputBufferSize` içine gereken kapasiteyi yazar. Kapasite sorgusu için `outputBufferCapacity = 0` ve `outputBuffer = nullptr` verilir.

## Yeni class yaratma

- Her sınıf için ayrı `.h` ve `.cpp` dosyaları oluşturulur.
- Header dosyasında sınıfa özgü, benzersiz `#ifndef` / `#define` include guard kullanılır ve dosya `#endif` ile kapatılır.
- Sınıflar `CryptoApiNS` namespace'i içinde tanımlanır.
- Namespace, sınıf ve fonksiyon açılış süslü parantezleri ayrı satıra yazılır.
- Erişim bölümleri sırasıyla `public:`, `protected:` ve `private:` olur. Boş bölümler de korunur.
- `public:` altında önce `virtual` destructor (dtor), ardından constructor (ctor) bildirimi yazılır.
- Constructor adı, destructor adındaki `~` işaretinden sonraki sınıf adıyla aynı sütunda hizalanır.
- Constructor ve destructor gövdeleri `.cpp` dosyasında, aynı namespace içinde ve önce destructor gelecek şekilde tanımlanır. `virtual` yalnız header bildiriminde yazılır.
- Başlangıçta gövdeler boş bırakılır; istenmeden ek metot veya üye eklenmez.
- Namespace kapanışında `// namespace CryptoApiNS` açıklaması kullanılır.

Örnek header düzeni:

```cpp
#ifndef AYCRYPTO_CRYPTO_API_H
#define AYCRYPTO_CRYPTO_API_H

namespace CryptoApiNS
{

class CCryptoApi
{
public:
    virtual ~CCryptoApi();
             CCryptoApi();

protected:

private:

};

} // namespace CryptoApiNS

#endif
```

## Yeni MSVC projesi ekleme veya oluşturma

- Yeni proje `projects/msvc` altında oluşturulur ve `projects/msvc/All/All.sln` çözümüne eklenir.
- Proje dört yapılandırmayı destekler: `Debug|Win32`, `Release|Win32`, `Debug|x64` ve `Release|x64`.
- Her yapılandırmada projeye özel kimlik makrosu tanımlanır. Örnekler: `APP_BUILDER`, `APP_RUNNER`, `DLL_BUILDER`, `DLL_RUNNER`, `LIB_BUILDER`, `LIB_RUNNER`.
- Win32 yapılandırmalarında `ARCH_X86` ve `ARCH_WIN32`; x64 yapılandırmalarında `ARCH_X64` ve `ARCH_WIN64` tanımlanır.
- Debug yapılandırmalarında `BUILD_DEBUG`, Release yapılandırmalarında `BUILD_RELEASE` tanımlanır.
- Her yapılandırmada `MultiProcessorCompilation` varsayılanı `true` olur.
- Her yapılandırmada dil standardı C++20 (`LanguageStandard: stdcpp20`) olarak ayarlanır. Bu kural yalnız `projects/msvc` altındaki projeler içindir; `projects/cppbuilder` (Borland/C++Builder) projelerine taşınmaz (bkz. Plan.md bölüm 2.3 — Botan gibi C++20 gerektiren bağımlılıklar kendi modülünde kalır, Borland istemciye zorunluluk olarak yansımaz).
- Proje Visual Studio filtre dosyası kullanıyorsa yeni kaynak ve başlık dosyaları uygun filtrelere eklenir.

Örnek çok işlemcili derleme ve dil standardı ayarı:

```xml
<ItemDefinitionGroup>
  <ClCompile>
    <MultiProcessorCompilation>true</MultiProcessorCompilation>
    <LanguageStandard>stdcpp20</LanguageStandard>
  </ClCompile>
</ItemDefinitionGroup>
```

## C++Builder projesine gerçek SDK kodu bağlama

- `src/`'teki paylaşılan dosyalar MSVC ve C++Builder arasında kopyalanmaz, aynı dosyaya proje başına farklı `<CppCompile>`/`<ClCompile>` referansı verilir.
- Bir sağlayıcı/özellik/alt sistem C++Builder'a henüz taşınmadıysa, o kapsamın include+case/fonksiyon bloğu paylaşılan dosyada (`CryptoProviderRegistry.cpp` sağlayıcılar için, `CryptoApiFactory.h/.cpp` Pgp/Ssh/Certificates/Tester için) kendi `CRYPTOAPI_EXCLUDE_<KAPSAM>` makrosuyla (`CRYPTOAPI_EXCLUDE_BOTAN`/`_TESTER` şu an LibBuilder'da hâlâ tanımlı; `_CRYPTOPP`/`_OPENSSL`/`_LIBGCRYPT`/`_PGP`/`_SSH`/`_CERTIFICATES` artık değil) `#ifndef` ile guard'lanır; MSVC projelerinde bu makrolar hiç tanımlanmaz (davranış değişmez), C++Builder projeleri sadece desteklemediği kapsamları hariç tutan makroları tanımlar.
- `_MSC_VER`'e özgü linker pragma'ları (`#pragma comment(lib, "X.lib")`) Borland/C++Builder için çalışmaz; `#if defined(_MSC_VER) ... #elif defined(__BORLANDC__) ... #endif` ile ayrılır. Win64 (BCC64) tarafında Borland'ın kendi import kütüphaneleri `.a` uzantılıdır (MSVC'nin `.lib` adıyla aynı değildir) — `#pragma link` çağrısı gerçek dosya adını (`"X.a"`) kullanmalıdır. Bunu seçmek için **derleyicinin kendi `_WIN64` makrosunu** kullanın (`#if defined(__BORLANDC__) && defined(_WIN64)`), projenin kendi `ARCH_WIN64` define'ını DEĞİL — bu proje-define'ı IDE'nin build orkestrasyonunda güvenilir şekilde tanımlanmadığı gözlendi (CLI'da çalışıyordu, IDE'de calismiyordu).
- Yeni bir C++Builder projesi `src/` dosyası eklediğinde, o dosyanın gerektirdiği her bağımlılık (interface'in boş ctor/dtor'unu tanımlayan `.cpp` dosyası dahil) `.cbproj`'un `<ItemGroup>`'una tek tek eklenmelidir — MSVC'nin aksine C++Builder projesi eksik bir `.cpp` dosyasını sessizce atlar, sadece link aşamasında "Unresolved external" hatası verir.
- Classic BCC32 (Win32), paylaşılan `src/` kodunun kullandığı `override` (C++11) ve `<mutex>` gibi bazı özellikleri desteklemez/sağlamaz; Win64 (BCC64, Clang tabanlı) bu kısıtları taşımaz. Bir C++Builder hedefi eklerken önce Win64'te doğrulamak, Win32/classic'i ayrı bir karar noktası olarak işaretlemek tercih edilir.
- Vendored bir 3rdParty kütüphanesini (OpenSSL, Crypto++ gibi) Borland için derlemek gerektiğinde, kütüphanenin KENDİ build sistemine (Perl/Makefile/CMake/vcxproj) Borland desteği eklemeye çalışmayın — onun yerine kaynak dosya listesini (varsa `configdata.pm` gibi bir build-meta dosyasından, yoksa doğrudan MSVC `.vcxproj`'undaki `ClCompile Include` listesinden) çıkarıp bizim kanıtlanmış `.cbproj` statik-kütüphane mekanizmamıza (tlib64) verin. Vendored kaynakta gerekebilecek küçük uyumluluk yamaları (MSVC UCRT'ye özgü tip/fonksiyonlar, SIMD intrinsics target-feature uyuşmazlığı, POSIX-only API kullanımı gibi) `#if defined(__BORLANDC__)`/`#ifndef` ile korunup MSVC davranışını değiştirmeden eklenir — bkz. `projects/cppbuilder/README.md`'deki OpenSslBuilder/CryptoPPBuilder bölümleri (örnek: `3rdParty/openssl402/include/internal/e_os.h`, `3rdParty/cryptopp890/config_cpu.h`/`config_int.h`/`cpu.cpp`).
- Embarcadero'nun Clang tabanlı derleyicileri (bcc64, bcc32c) uyumluluk için `__BORLANDC__`'i TANIMLAR ama AYNI ZAMANDA `__clang__`'i de tanımlar — bir 3rdParty header'ının `#elif defined(__BORLANDC__)` dalı classic Borland/MSVC `__asm {}` blok sözdizimi veya POSIX-only API (`sigset_t`/`sigprocmask` gibi, `__MINGW32__` zaten aynı nedenle hariç tutuluyorsa) varsayıyorsa bu derleyiciler için YANLIŞ dala düşer. Çözüm: `#elif defined(__BORLANDC__) && defined(__clang__)` ile ayrı, GCC/Clang-stili kod yoluna yönlendiren bir dal ekleyin (klasik `__BORLANDC__` kontrolünden ÖNCE), ya da mevcut `__MINGW32__` muafiyetine `__BORLANDC__`'i de ekleyin — `bcc64.exe -E -dM -` ile derleyicinin gerçekte hangi makroları tanımladığını önce doğrulayın.
- Vendored bir bağımlılık KAYNAK olarak değil, önceden derlenmiş bir DLL + import kütüphanesi olarak taşınıyorsa (libgcrypt gibi), MSVC'nin `lib.exe /def:` ile ürettiği import kütüphanesi VE paketin kendi MinGW/GNU-ar formatlı `.lib`'i Borland'ın `ilink64`'ü tarafından okunamaz (`Fatal: Invalid object file '/0'`) — ikisi de format uyuşmazlığı. Çözüm: Borland'ın KENDİ `mkexp.exe` aracı (RAD Studio `bin\` altında, `-p` bayrağıyla "PE dosyası" girdi modu) DLL'in export tablosundan doğrudan `ilink64`-uyumlu bir import kütüphanesi üretir (`mkexp -p cikti.a girdi.dll`); klasik `implib.exe`/`impdef.exe` 32-bit'e özgüdür, Win64 PE DLL'lerini doğru ayrıştıramaz. Üretilen `.a` dosyası (MSVC'nin kendi import lib'iyle aynı politikayla) repoya commit edilir — bkz. `3rdParty/LIBGCRYPT_BUNDLE.md`'deki "C++Builder (Borland/BCC64) import kütüphanesi" bölümü.
- Her `#include <Windows.h>` (veya onu transitive çeken `<winsock2.h>` gibi bir header) öncesinde `#ifndef NOMINMAX #define NOMINMAX #endif` ZORUNLU, Borland/BCC64'te — tek bir dosyada bu eksikse bile gerçek `max`/`min` makroları aktif kalır ve `<fstream>`/`<filesystem>`'in transitive çektiği `<codecvt>`'teki parensiz `numeric_limits<_Elem>::max()` çağrısıyla çakışıp "too few arguments provided to function-like macro invocation" + "comparison between pointer and integer" hatası verir (Dinkumware64'ün `<codecvt>`'i, CryptoPP'nin kendi `misc.h`'ındaki `((std::numeric_limits<size_t>::max)())` gibi savunmacı parensi kullanmıyor). Hata mesajı `<codecvt>` sistem header'ını gösterdiği için YANILTICI — gerçek kök neden, o TU'nun kendi Windows.h include'unda NOMINMAX'ın unutulmuş olması; önce o dosyanın Windows.h/winsock2.h include'unu kontrol edin, sistem header'ını değil.
- MSVC projeleri her yapılandırmada `stdcpp20` kullanır (bkz. Rules.md'nin en üstü), C++Builder projeleri KULLANMAZ — bu, C++20'nin bazı dilsel kolaylıklarının (ör. `operator==` tanımlıyken `operator!=`'in otomatik türetilmesi) Borland'da MEVCUT OLMADIĞI anlamına gelir; paylaşılan bir dosyada `a != b` yazıp sadece `operator==` tanımlıysa MSVC'de sessizce derlenir ama Borland'da "invalid operands to binary expression" verir. Çözüm: çağrı yerinde `!(a == b)` kullanın (vendored `operator==`'a dokunmadan). Benzer şekilde `std::u8string`/`char8_t` (C++20) Dinkumware64'te (classic Win64 STL) HİÇ yok — `std::filesystem::path::u8string()` çağrılarını `WideCharToMultiByte`/`MultiByteToWideChar` tabanlı bir `wstring<->UTF-8 std::string` yardımcı fonksiyonuyla değiştirin (davranışsal olarak birebir eşdeğer, MSVC'de de sorunsuz çalışır — bkz. `src/Pgp/PgpEngine.cpp`'deki `pathToUtf8`, `src/Pgp/PgpEngineWrapper.cpp`'deki `utf8ToWide`/`wideToUtf8`). `std::filesystem::directory_entry::is_symlink()`/`is_regular_file()` gibi C++17 "convenience" üye fonksiyonları da Dinkumware64'te yok — serbest fonksiyon formunu (`std::filesystem::is_symlink(entry.path())`) kullanın, aynı semantik, sadece cache'lenmiş durum yerine yeniden stat ediyor.

## 3rdParty bağımlılıkları

- `3rdParty/botan3130/x64/botan_all.h`, `x64/botan_all.cpp`, `Win32/botan_all.h`, `Win32/botan_all.cpp` git'e commit edilmez (`.gitignore`). Bu dosyalar `configure.py` ile yerel üretilen build artifact'lardır; `CBotanProvider` kullanan herhangi bir proje derlenmeden önce yeniden üretilmeleri gerekir. Üretme komutları ve modül listesi (RSA için `rsa` + `eme_oaep` ikisi de zorunlu) için bkz. `3rdParty/BOTAN_AMALGAMATION.md`.
