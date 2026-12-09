# CryptoAPI — Proje rehberi ve geliştirme promptu

CryptoAPI, `HashCryptoLib` deposunda geliştirilen Windows tabanlı bir C++ kriptografi SDK’sıdır. Aynı çekirdek kaynaklar doğrudan CLI uygulaması, dinamik kütüphane ve statik kütüphane olarak kullanılır. Sağlayıcı katmanı algoritma uygulamalarını, üst seviye servisler ise OpenPGP, sertifika, CMS, zaman damgası ve SSH/SFTP gibi iş akışlarını kapsar.

## Mimari ve kaynak haritası

| Katman | Sorumluluk |
| --- | --- |
| [API ve sözleşmeler](src/Interfaces) | `ICryptoApi` ve alt sistem arayüzleri çağıranın gördüğü sözleşmeyi tanımlar. [CryptoApi.cpp](src/CryptoApi.cpp) ortak kriptografi işlemlerini yürütür. [CryptoApiFactory.cpp](src/CryptoApiFactory.cpp) API ve alt sistem nesnelerini oluşturur. |
| [Kriptografi sağlayıcıları](src/Providers) | Sağlayıcı fabrikaları ve kayıt katmanı CNG, OpenSSL, Crypto++, Botan ve libgcrypt arka uçlarına bağlanır. Hash, AEAD, MAC, imza, rastgele sayı ve anahtar işlemlerinin kapsamını sağlayıcı ve hedef bazında kontrol et. |
| [OpenPGP](src/Pgp) | `CPgpEngine` yerel motoru, `CPgpEngineWrapper` ise `gpg.exe` ile çalışan sarmalayıcıyı sağlar. Mesaj ve anahtar uyumluluğunu motor bazında doğrula. |
| [X.509, CMS ve zaman damgası](src/Certificates) | Sertifika ve depo işlemleri, zincir doğrulama, CMS imzalama ve doğrulama, RFC 3161 zaman damgası ayrı servisler üzerinden sunulur. |
| [SSH/SFTP](src/Ssh) | libssh2 tabanlı istemci bağlantıyı, sunucu anahtarı denetimini, kullanıcı doğrulamasını, komut çalıştırmayı ve dosya aktarımını kapsar. |
| [Betikler](src/Scripts) | sol2, LuaBridge 3, LuaBridge 2.10, ChaiScript ve Python bağlamaları bulunur. Doğrudan ve DLL üzerinden çalışan adaptörler birlikte değerlendirilir. |
| [CLI](src/Cli) ve [DLL yükleyicisi](src/DllLoader) | Komut ayrıştırma ortak kaynakta, komut dağıtımı uygulama girişlerinde bulunur. DLL yükleyicisi oluşturma ve yok etme girişlerini çalışma zamanında çözer. DLL sınırında nesne sahipliği ve hata davranışı mevcut sözleşmeye göre korunur. |

## Hedefler ve doğrulama

- **AppBuilder** çekirdeği doğrudan kullanır ve CLI’ı sağlar. **AppRunner** CLI’ı ayrı süreçte çalıştıran örnek ve regresyon aracıdır.
- **DllBuilder** SDK DLL’ini üretir. **DllRunner** DLL’i dinamik yükleyerek API, CLI ve betik yollarını çalıştırır.
- **LibBuilder** statik SDK’yı üretir. **LibRunner** statik bağlanan tüketiciyi temsil eder.
- **MSVC** için giriş [All.sln](projects/msvc/All/All.sln), yapılandırmalar Debug ve Release ile Win32 ve x64’tür. Derleme yardımcıları [buildScripts/msvc](buildScripts/msvc) altındadır.
- **C++Builder** için giriş [All.groupproj](projects/cppbuilder/All/All.groupproj), doğrulanan yol BCC64 Win64’tür. CLI, DLL ve statik kütüphane entegrasyonları mevcut. Botan, classic Win32 ve Win64x desteği için ilgili proje notlarına ve yapılandırmalara bak. Derleme yardımcıları [buildScripts/cppbuilder](buildScripts/cppbuilder) altındadır.

Geniş regresyon akışı AppBuilder, DllRunner ve LibRunner üzerinde `-action run-tests` çalıştırır. CLI süreç ve hedefler arası uyumluluk senaryoları için AppRunner kullanılır. HKP regresyonu [yerel fixture](projects/msvc/tests/hkp_fixture.py) ile çalışabilir. Canlı SSH/SFTP senaryoları bir test sunucusu ve kimlik bilgisi gerektirir.

## Geliştirme promptu

> Bu depodaki CryptoAPI SDK’sı üzerinde çalış. Önce verilen görevi, `git status --short` çıktısını ve ilgili kaynakları incele. Mevcut çalışma ağacındaki kullanıcı değişikliklerini koru. Görevin dokunduğu arayüzü, uygulamayı, sağlayıcıyı ve çalıştırıcı girişini bul. Eski plan ve durum notlarındaki iddiaları güncel kod, proje dosyaları ve test geçmişiyle karşılaştır.
>
> Değişikliği ortak `src/` kodunda uygun katmana yerleştir. Yeni bir bağımlılık veya sağlayıcı farkı varsa ilgili hedefin proje referanslarını ve özellik makrolarını kontrol et. Paylaşılan kodda MSVC ile BCC64 farklarını gözet. C++ adlandırma, dosya düzeni, CRLF, hata kodları, UTF-8 ve tampon kapasitesi kuralları için [geliştirme kuralları](#geliştirme-kuralları) dosyasını uygula.
>
> Kullanıcıya açık davranış değiştiğinde AppBuilder, DllRunner ve LibRunner yollarını incele. Görevle ilgiliyse CLI ve betik adaptörlerinin de aynı işlemi doğru şekilde sunduğunu doğrula. DLL sınırında bellek sahipliğini ve hata eşlemelerini koru. Kriptografi ve dosya işlemlerinde algoritma seçimini, bozuk girdi davranışını ve doğrulanmış çıktının ne zaman yazıldığını kontrol et.
>
> Görev için gereken en dar değişikliği uygula. Etkilenen hedefleri derle ve ilgili mevcut senaryoları çalıştır. Sonuçta değişen davranışı, çalıştırılan doğrulamaları ve atlanan senaryoları gerekçeleriyle bildir. Yeni bir oturumda önce kullanıcı tarafından verilen işi ele al. İş sırası belirtilmediyse güncel açık maddeleri incele ve önceliği kullanıcıyla belirle.

## Derleme ve test

Depo kökünde ilgili geliştirici komut istemcisinden çalıştır.

```bat
msbuild projects\msvc\All\All.sln /m:1 /t:Build /p:Configuration=Debug /p:Platform=x64
msbuild projects\cppbuilder\All\All.groupproj /m:1 /t:Build /p:Config=Debug /p:Platform=Win64
```

MSVC için Debug/Release ve Win32/x64 yapılandırmaları bulunur. C++Builder için doğrulanmış SDK hedefi BCC64 Win64 Debug/Release'dir. IDE'de **Windows 64-bit** hedefini seç. Statik BCC64 çıktı biçimi `.a` olur. Her iki araç zinciri için `BuildAll.bat`, `ClearAll.bat` ve `StopBuild.bat` kendi [buildScripts](buildScripts) dizininde bulunur.

- AppBuilder, DllRunner ve LibRunner üzerinde `-action run-tests` ile regresyonları çalıştır. AppRunner'da `-target appbuilder|dllrunner|librunner`, `-examples` ve `-pgp-examples` ile ayrı süreçleri dene.
- Yerel HKP için PATH üzerinde `gpg` bulunmalıdır. Ayrı terminalde `python projects/msvc/tests/hkp_fixture.py <scratch-directory>` çalıştır. Yazdırılan loopback adresini test terminalinde `CRYPTOAPI_TEST_HKP_URL` olarak ayarla ve regresyonu başlat. Test arama, gönderme, alma ve yenilemeyi iki PGP motorunda da sınar.
- Kasım 2026 MSVC kaydında üç çalıştırıcı ve dört yapılandırma ile 12 koşu sıfır hatayla tamamlandı. Koşu başına 10 SSH/SFTP senaryosu atlandı. Aralık 2026 C++Builder kaydında 18 proje, CLI örnekleri ve beş betik motoru doğrulandı. Bunlar önceki test kayıtlarıdır.

## Güncel kapsam ve açık işler

| Alan | Durum ve kalan işler |
| --- | --- |
| Çekirdek | Hash, şifreleme, MAC, imza, anahtar anlaşması, rastgelelik ve PBKDF2 desteği sağlayıcıya göre değişir. Argon2, scrypt, HKDF, PQC, seçilebilir padding ve GCM etiket boyutu açık. Otomatik IV/nonce üretimi mevcut tasarımın parçası. |
| OpenPGP | Native RSA, Curve25519, NIST ve Brainpool kimlikleri, çoklu UID ve alt anahtarlar, JPEG, yetkili iptal ve ADSK mevcut. Native motor dosya ve klasör şifreleme, imzalı veya sıkıştırılmış akışları çözme ve parola korumalı çok kimlikli depo sağlar. Depodaki mevcut kaydı yerinde güncelleme ayrı tasarım gerektirir. KBX içe aktarma v4 açık anahtarlarla sınırlı. Web of Trust, ownertrust ve TOFU GnuPG sarmalayıcısı üzerinden sunulur. Akıllı kartlar PKCS#11/HSM ile birlikte değerlendirilecek. |
| X.509, CMS ve zaman damgası | DER/PEM/PFX, CSR, Windows depoları, zincir ve CRL doğrulama, CMS SignedData ve RFC 3161 mevcut. Çok kimlikli PFX, XML/JWK/SSH/JKS/PPK gibi ek formatlar, CMS EnvelopedData, bağımsız OCSP ve otomatik enrollment açık. |
| SSH/SFTP | Sunucu anahtarı denetimi, kimlik doğrulama, tek komut ve dosya aktarımı mevcut. Canlı test bir sshd ve hesap bekliyor. Port yönlendirme, agent, SCP, interaktif kabuk ve SFTP dizin işlemleri açık. |
| Betikler | Beş motor doğrudan ve DLL üzerinden çalışır. DllRunner anahtar anlaşması demosu ikinci bağımsız API nesnesi oluşturulamazsa atlanır. |
| Mimari | Sürümlü C işlem arayüzü, genel asenkron API ve iptal, ortak batch API, sürümlü dosya zarfı, klasör manifesti, tek geçişte çoklu hash, parola saklama, kalıcı NCrypt anahtarları ve DPAPI açık tasarım konuları. |
| Genişleme | Schannel/SSPI tabanlı TLS, PKCS#11/HSM, VCL adaptörleri ve SDK referans dokümantasyonu açık veya ertelenmiş. HSM incelemesinde yazılım simülatörleri değerlendirilebilir. |

### GnuPG seçenek denetimi

30 Kasım 2026'da GnuPG 2.5.21 ile `gpg --dump-options` çıktısında 449 benzersiz seçenek sayıldı. [Sarmalayıcıda](src/Pgp/PgpEngineWrapper.cpp) 46 tam seçenek sabiti eşleşti, 403 eşleşmedi. Denetimi tekrarlarken GnuPG sürümünü kaydet, çıktıyı tekilleştir ve kaynak sabitleriyle karşılaştır. Takma adları, etkileşimli komutları, native API karşılıklarını ve uçtan uca davranışı ayrı kontrol et.

## C++Builder uyumluluk notları

- BCC64 classic Win64 hedeflenir. Classic BCC32 paylaşılan kodun kullandığı `override` ve `<mutex>` yüzünden, Win64x ise Windows SDK ve MinGW başlık çakışmaları yüzünden kapsam dışındadır. Botan, BCC64 STL'sinde gerekli C++20 başlıkları bulunmadığı için hariç tutulur.
- RAD Studio 37.0 ile Windows SDK `.7175` revizyonu `patchsdk.exe` tarafından tanınmadı. Bu kurulumda Windows SDK'nın `um` ve `shared` başlıkları `include\windows\sdk` altına kopyalandı, `stralign.h` içindeki `ua_wcschr` dönüşümüne `PUWSTR_C` cast'i eklendi ve gerektiğinde `UUID.a`, `UUID.LIB` adıyla kopyalandı.
- IDE kaydı `CppCompile Include` alanındaki değişkeni yanlış biçime çevirebildiği için bu alanda doğrudan bağıl kaynak yolu kullan. Grup hedefi bir platformda projeyi sessizce atlayabilir. Proje listesini, Build/Clean/Make girişlerini ve çıktı zaman damgasını kontrol et.
- OpenSSL `libcrypto` listesi `configdata.pm` içindeki kaynak grafiğinden, Crypto++ listesi `cryptlib.vcxproj` dosyasından elde edilir. BCC64 Crypto++ kütüphanesinde ve tüketicilerinde aynı `CRYPTOPP_DISABLE_ASM` tanımı kullanılmalıdır.
- LuaSol, LuaBridge Legacy, ChaiScript ve Python için doğrudan kullanım ve DLL-hosted builder varyantları ayrıdır. DLL varyantları `DLL_RUNNER` ile derlenir. ChaiScript `CHAISCRIPT_NO_THREADS` kullanır. Python Win64 import kütüphanesi `mkexp -p python312-bcc64.a python312.dll` ile üretilir.

## Geliştirme kuralları

### Dosya biçimi

- Her dosya değişikliğinden sonra, değiştirilen dosyanın satır sonları Windows uyumlu CRLF olacak şekilde düzenlenir; karışık LF/CRLF satır sonları bırakılmaz.

### Sınıf ve interface adlandırma

- C++ class adları `C` harfiyle başlar. Örnek: `CCryptoApi`.
- Interface adları `I` harfiyle başlar. Örnek: `ICryptoProvider`.
- Dosya adlarında class ve interface önekleri kullanılmaz. Örnek: `CCryptoApiTester` sınıfı `CryptoApiTester.h` ve `CryptoApiTester.cpp` dosyalarında tutulur.

### Metot adlandırma

- Parametresiz metotların bildirim ve tanımlarında boş `()` yerine `(void)` kullanılır. Örnek: `const char* GetVersion(void) const;`.
- Aksi belirtilmedikçe metin döndürmek için tasarlanan metotlar `const char*` döndürür.
- Döndürülen `const char*` salt okunurdur ve çağıran taraf bu belleği değiştirmez veya serbest bırakmaz.
- Yazılabilir metin çıktısı gerektiğinde çağıran tarafın sağladığı `char*` buffer ve buffer kapasitesi kullanılır.

- `public` metot adları büyük harfle başlar. Örnek: `CalculateCheckSum`.
- `protected` ve `private` metot adları küçük harfle başlar. Örnek: `calculateCheckSum`.
- Constructor ve destructor adları C++ gereği sınıf adıyla aynıdır.
- Her method implementasyonunun kapanış süslü parantezinden hemen sonra `.cpp` dosyasında toplam 80 karakterlik `// -----------------------------------------------------------------------------` ayıracı eklenir. Ayraçtan sonra sonraki methoddan önce bir boş satır bırakılır.
- `.cpp` dosyalarındaki method tanımlarında (implementasyonlarda) parametre listesi tek satırda yazılır (örnek: `int CCryptoApi::EncryptFile(const char* password, const char* inputFilePath, const char* outputFilePath, ProgressCallback onProgress, void* progressUserData)`). Bu kural yalnız `.cpp` implementasyonu içindir; `.h` dosyasındaki bildirimlerde mevcut çok satırlı/hizalı format korunur.

### Hata ve exception yönetimi

- Yazılan her method implementasyonuna otomatik olarak try/catch blokları eklenir.
- DLL sınırından exception dışarı taşırılmaz; yakalanan hatalar uygun error code değerlerine dönüştürülür.

### Metin ve buffer kodlaması

- EncryptBuffer ve DecryptBuffer ikili veri API’leridir; input/output buffer’ları byte dizisi olarak işlenir ve Unicode/ANSI dönüşümü uygulanmaz.
- Bu metotların const char* password parametresi UTF-8 metin taşır; passwordSize UTF-8 byte uzunluğudur.
- Buffer API’leri için ayrı Unicode veya ANSI overload’ları eklenmez. Metin API’lerinde encoding açıkça belirtilir.

- EncryptString ve DecryptString UTF-8 byte dizileri kullanır; uzunluklar terminatör hariç byte sayısıdır. Çıktı çağıranın bufferına yazılır ve otomatik null terminator eklenmez.
- EncryptFile ve DecryptFile dosya yolları UTF-8 olarak verilir; ANSI code page varsayılmaz.

- Output buffer kapasitesi yetmediğinde metot `BUFFER_TOO_SMALL` döndürür ve `outputBufferSize` içine gereken kapasiteyi yazar. Kapasite sorgusu için `outputBufferCapacity = 0` ve `outputBuffer = nullptr` verilir.

### Yeni class yaratma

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

### Yeni MSVC projesi ekleme veya oluşturma

- Yeni proje `projects/msvc` altında oluşturulur ve `projects/msvc/All/All.sln` çözümüne eklenir.
- Proje dört yapılandırmayı destekler: `Debug|Win32`, `Release|Win32`, `Debug|x64` ve `Release|x64`.
- Her yapılandırmada projeye özel kimlik makrosu tanımlanır. Örnekler: `APP_BUILDER`, `APP_RUNNER`, `DLL_BUILDER`, `DLL_RUNNER`, `LIB_BUILDER`, `LIB_RUNNER`.
- Win32 yapılandırmalarında `ARCH_X86` ve `ARCH_WIN32`; x64 yapılandırmalarında `ARCH_X64` ve `ARCH_WIN64` tanımlanır.
- Debug yapılandırmalarında `BUILD_DEBUG`, Release yapılandırmalarında `BUILD_RELEASE` tanımlanır.
- Her yapılandırmada `MultiProcessorCompilation` varsayılanı `true` olur.
- Her yapılandırmada dil standardı C++20 (`LanguageStandard: stdcpp20`) olarak ayarlanır. Bu kural yalnız `projects/msvc` altındaki projeler içindir; `projects/cppbuilder` (Borland/C++Builder) projelerine taşınmaz.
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

### C++Builder projesine gerçek SDK kodu bağlama

- `src/`'teki paylaşılan dosyalar MSVC ve C++Builder arasında kopyalanmaz, aynı dosyaya proje başına farklı `<CppCompile>`/`<ClCompile>` referansı verilir.
- Bir sağlayıcı/özellik/alt sistem C++Builder'a henüz taşınmadıysa, o kapsamın include+case/fonksiyon bloğu paylaşılan dosyada (`CryptoProviderRegistry.cpp` sağlayıcılar için, `CryptoApiFactory.h/.cpp` Pgp/Ssh/Certificates/Tester için) kendi `CRYPTOAPI_EXCLUDE_<KAPSAM>` makrosuyla (`CRYPTOAPI_EXCLUDE_BOTAN` şu an LibBuilder'da tanımlı; `_CRYPTOPP`/`_OPENSSL`/`_LIBGCRYPT`/`_PGP`/`_SSH`/`_CERTIFICATES` artık değil) `#ifndef` ile guard'lanır; MSVC projelerinde bu makrolar hiç tanımlanmaz (davranış değişmez), C++Builder projeleri sadece desteklemediği kapsamları hariç tutan makroları tanımlar.
- `_MSC_VER`'e özgü linker pragma'ları (`#pragma comment(lib, "X.lib")`) Borland/C++Builder için çalışmaz; `#if defined(_MSC_VER) ... #elif defined(__BORLANDC__) ... #endif` ile ayrılır. Win64 (BCC64) tarafında Borland'ın kendi import kütüphaneleri `.a` uzantılıdır (MSVC'nin `.lib` adıyla aynı değildir) — `#pragma link` çağrısı gerçek dosya adını (`"X.a"`) kullanmalıdır. Bunu seçmek için **derleyicinin kendi `_WIN64` makrosunu** kullanın (`#if defined(__BORLANDC__) && defined(_WIN64)`), projenin kendi `ARCH_WIN64` define'ını DEĞİL — bu proje-define'ı IDE'nin build orkestrasyonunda güvenilir şekilde tanımlanmadığı gözlendi (CLI'da çalışıyordu, IDE'de calismiyordu).
- Yeni bir C++Builder projesi `src/` dosyası eklediğinde, o dosyanın gerektirdiği her bağımlılık (interface'in boş ctor/dtor'unu tanımlayan `.cpp` dosyası dahil) `.cbproj`'un `<ItemGroup>`'una tek tek eklenmelidir — MSVC'nin aksine C++Builder projesi eksik bir `.cpp` dosyasını sessizce atlar, sadece link aşamasında "Unresolved external" hatası verir.
- Classic BCC32 (Win32), paylaşılan `src/` kodunun kullandığı `override` (C++11) ve `<mutex>` gibi bazı özellikleri desteklemez/sağlamaz; Win64 (BCC64, Clang tabanlı) bu kısıtları taşımaz. Bir C++Builder hedefi eklerken önce Win64'te doğrulamak, Win32/classic'i ayrı bir karar noktası olarak işaretlemek tercih edilir.
- Vendored bir 3rdParty kütüphanesini (OpenSSL, Crypto++ gibi) Borland için derlemek gerektiğinde, kütüphanenin KENDİ build sistemine (Perl/Makefile/CMake/vcxproj) Borland desteği eklemeye çalışmayın — onun yerine kaynak dosya listesini (varsa `configdata.pm` gibi bir build-meta dosyasından, yoksa doğrudan MSVC `.vcxproj`'undaki `ClCompile Include` listesinden) çıkarıp bizim kanıtlanmış `.cbproj` statik-kütüphane mekanizmamıza (tlib64) verin. Vendored kaynakta gerekebilecek küçük uyumluluk yamaları (MSVC UCRT'ye özgü tip/fonksiyonlar, SIMD intrinsics target-feature uyuşmazlığı, POSIX-only API kullanımı gibi) `#if defined(__BORLANDC__)`/`#ifndef` ile korunup MSVC davranışını değiştirmeden eklenir — bkz. C++Builder uyumluluk notları (örnek: `3rdParty/openssl402/include/internal/e_os.h`, `3rdParty/cryptopp890/config_cpu.h`/`config_int.h`/`cpu.cpp`).
- Embarcadero'nun Clang tabanlı derleyicileri (bcc64, bcc32c) uyumluluk için `__BORLANDC__`'i TANIMLAR ama AYNI ZAMANDA `__clang__`'i de tanımlar — bir 3rdParty header'ının `#elif defined(__BORLANDC__)` dalı classic Borland/MSVC `__asm {}` blok sözdizimi veya POSIX-only API (`sigset_t`/`sigprocmask` gibi, `__MINGW32__` zaten aynı nedenle hariç tutuluyorsa) varsayıyorsa bu derleyiciler için YANLIŞ dala düşer. Çözüm: `#elif defined(__BORLANDC__) && defined(__clang__)` ile ayrı, GCC/Clang-stili kod yoluna yönlendiren bir dal ekleyin (klasik `__BORLANDC__` kontrolünden ÖNCE), ya da mevcut `__MINGW32__` muafiyetine `__BORLANDC__`'i de ekleyin — `bcc64.exe -E -dM -` ile derleyicinin gerçekte hangi makroları tanımladığını önce doğrulayın.
- Vendored bir bağımlılık KAYNAK olarak değil, önceden derlenmiş bir DLL + import kütüphanesi olarak taşınıyorsa (libgcrypt gibi), MSVC'nin `lib.exe /def:` ile ürettiği import kütüphanesi VE paketin kendi MinGW/GNU-ar formatlı `.lib`'i Borland'ın `ilink64`'ü tarafından okunamaz (`Fatal: Invalid object file '/0'`) — ikisi de format uyuşmazlığı. Çözüm: Borland'ın KENDİ `mkexp.exe` aracı (RAD Studio `bin\` altında, `-p` bayrağıyla "PE dosyası" girdi modu) DLL'in export tablosundan doğrudan `ilink64`-uyumlu bir import kütüphanesi üretir (`mkexp -p cikti.a girdi.dll`); klasik `implib.exe`/`impdef.exe` 32-bit'e özgüdür, Win64 PE DLL'lerini doğru ayrıştıramaz. Üretilen `.a` dosyası (MSVC'nin kendi import lib'iyle aynı politikayla) repoya commit edilir — bkz. bağımlılık kurulumundaki "C++Builder (Borland/BCC64) import kütüphanesi" bölümü.
- Her `#include <Windows.h>` (veya onu transitive çeken `<winsock2.h>` gibi bir header) öncesinde `#ifndef NOMINMAX #define NOMINMAX #endif` ZORUNLU, Borland/BCC64'te — tek bir dosyada bu eksikse bile gerçek `max`/`min` makroları aktif kalır ve `<fstream>`/`<filesystem>`'in transitive çektiği `<codecvt>`'teki parensiz `numeric_limits<_Elem>::max()` çağrısıyla çakışıp "too few arguments provided to function-like macro invocation" + "comparison between pointer and integer" hatası verir (Dinkumware64'ün `<codecvt>`'i, CryptoPP'nin kendi `misc.h`'ındaki `((std::numeric_limits<size_t>::max)())` gibi savunmacı parensi kullanmıyor). Hata mesajı `<codecvt>` sistem header'ını gösterdiği için YANILTICI — gerçek kök neden, o TU'nun kendi Windows.h include'unda NOMINMAX'ın unutulmuş olması; önce o dosyanın Windows.h/winsock2.h include'unu kontrol edin, sistem header'ını değil.
- MSVC projeleri her yapılandırmada `stdcpp20` kullanır, C++Builder projeleri KULLANMAZ — bu, C++20'nin bazı dilsel kolaylıklarının (ör. `operator==` tanımlıyken `operator!=`'in otomatik türetilmesi) Borland'da MEVCUT OLMADIĞI anlamına gelir; paylaşılan bir dosyada `a != b` yazıp sadece `operator==` tanımlıysa MSVC'de sessizce derlenir ama Borland'da "invalid operands to binary expression" verir. Çözüm: çağrı yerinde `!(a == b)` kullanın (vendored `operator==`'a dokunmadan). Benzer şekilde `std::u8string`/`char8_t` (C++20) Dinkumware64'te (classic Win64 STL) HİÇ yok — `std::filesystem::path::u8string()` çağrılarını `WideCharToMultiByte`/`MultiByteToWideChar` tabanlı bir `wstring<->UTF-8 std::string` yardımcı fonksiyonuyla değiştirin (davranışsal olarak birebir eşdeğer, MSVC'de de sorunsuz çalışır — bkz. `src/Pgp/PgpEngine.cpp`'deki `pathToUtf8`, `src/Pgp/PgpEngineWrapper.cpp`'deki `utf8ToWide`/`wideToUtf8`). `std::filesystem::directory_entry::is_symlink()`/`is_regular_file()` gibi C++17 "convenience" üye fonksiyonları da Dinkumware64'te yok — serbest fonksiyon formunu (`std::filesystem::is_symlink(entry.path())`) kullanın, aynı semantik, sadece cache'lenmiş durum yerine yeniden stat ediyor.

### 3rdParty bağımlılıkları

- `3rdParty/botan3130/x64/botan_all.h`, `x64/botan_all.cpp`, `Win32/botan_all.h`, `Win32/botan_all.cpp` git'e commit edilmez (`.gitignore`). Bu dosyalar `configure.py` ile yerel üretilen build artifact'lardır; `CBotanProvider` kullanan herhangi bir proje derlenmeden önce yeniden üretilmeleri gerekir. Üretme komutları ve modül listesi (RSA için `rsa` + `eme_oaep` ikisi de zorunlu) için bkz. Botan amalgamation bölümü.

## Bağımlılıkları yeniden üretme

### Botan amalgamation — CryptoAPI notu

`botan3130/x64/botan_all.h`, `botan3130/x64/botan_all.cpp`, `botan3130/Win32/botan_all.h`,
`botan3130/Win32/botan_all.cpp` **git'e commit edilmiyor** (`.gitignore`'daki genel
`x64/`/`Win32/` kuralları bu klasörleri de kapsıyor). Bu dosyalar Botan'ın `configure.py`
scriptiyle **yerel olarak üretilmesi gereken** build artifact'lardır — bu repo'yu taze checkout
eden herkesin, `CBotanProvider`'ı kullanan herhangi bir MSVC projesini (AppBuilder, DllBuilder,
LibBuilder, ...) derlemeden önce bu adımı kendisi çalıştırması gerekir.

#### Neden RSA modülü önemli

`CBotanProvider`'ın RSA-OAEP-SHA256 desteği (`IAsymmetricCipher`) için amalgamation'ın `rsa` VE
`eme_oaep` modülleriyle üretilmiş olması şart. `eme_oaep`, Botan'ın modül sisteminde `rsa`'nın
`requires` listesindeki `enc_padding`'den **ayrı, kendi başına aktive edilmesi gereken bir alt
modül**dür — sadece `rsa` eklemek yeterli değildir; `enc_padding` derlenir ama concrete OAEP
implementasyonu (`BOTAN_HAS_EME_OAEP`) derlenmeden kalır ve `PK_Encryptor_EME` runtime'da
`"OAEP(SHA-256)"` algoritmasını bulamayıp `Algorithm_Not_Found` fırlatır (`GetMaxPlaintextSize`
sessizce 0 döner, `GenerateKeyPair` sonrası her şey "unsupported" gibi görünür).

#### Yeniden üretme komutları

Visual Studio Developer Command Prompt / PowerShell'de (yani `cl.exe` PATH'te),
`3rdParty/botan3130` klasöründe çalıştırın:

```bat
:: x64
python configure.py --amalgamation --minimized-build --disable-shared ^
  --enable-modules=aes,camellia,serpent,twofish,gcm,ccm,eax,siv,gcm_siv,chacha20poly1305,cbc,cfb,ofb,ctr,pbkdf2,hmac,sha2_32,sha2_32_x86,sha2_32_simd,sha2_32_avx2,system_rng,auto_rng,mode_pad,rsa,eme_oaep,md5,sha1,sha2_64,sha3,blake2,blake2s,rmd160,ecdsa,ec_group,ecc_key,pcurves_secp256r1,pcurves_secp384r1,pcurves_secp521r1,ed25519,emsa_pssr,mgf1,pem,ecdh,x25519,asn1,numbertheory,dsa,dl_group,dl_algo ^
  --cpu=x86_64
move /Y botan_all.h x64\botan_all.h
move /Y botan_all.cpp x64\botan_all.cpp
del botan_all.obj

:: Win32
python configure.py --amalgamation --minimized-build --disable-shared ^
  --enable-modules=aes,camellia,serpent,twofish,gcm,ccm,eax,siv,gcm_siv,chacha20poly1305,cbc,cfb,ofb,ctr,pbkdf2,hmac,sha2_32,sha2_32_x86,sha2_32_simd,sha2_32_avx2,system_rng,auto_rng,mode_pad,rsa,eme_oaep,md5,sha1,sha2_64,sha3,blake2,blake2s,rmd160,ecdsa,ec_group,ecc_key,pcurves_secp256r1,pcurves_secp384r1,pcurves_secp521r1,ed25519,emsa_pssr,mgf1,pem,ecdh,x25519,asn1,numbertheory,dsa,dl_group,dl_algo ^
  --cpu=x86_32
move /Y botan_all.h Win32\botan_all.h
move /Y botan_all.cpp Win32\botan_all.cpp
del botan_all.obj
```

`sha2_32_x86`/`sha2_32_simd`/`sha2_32_avx2` hızlandırma modülleri olmadan SHA-256
tamamen yazılım (donanım hızlandırmasız) çalışır — bu SDK'nın parola tabanlı tüm
şifreleme yollarının kullandığı 600.000 iterasyonluk PBKDF2'yi ~1 dakikaya kadar
yavaşlatabilir (birden fazla türetme yapan bir akışta bu dakikalarca sürebilir ve
"kilitlenmiş" gibi görünür). Botan bu modüller arasından çalışma zamanında CPUID
ile en uygununu seçer, o yüzden üçünü de sorgusuz eklemek güvenli.

`configure.py` amalgamation çıktısını her zaman çalıştırıldığı dizinin köküne yazar
(`--with-build-dir` bu davranışı değiştirmez); bu yüzden yukarıdaki `move` adımları gerekli.

#### Hash modülleri (2026-09-15)

`CBotanProvider`'ın `IHashService` desteği için `md5,sha1,sha2_64,sha3,blake2,blake2s,rmd160`
modülleri eklendi (mevcut `sha2_32` zaten SHA-224/256'yı kapsıyordu). Not: `md5` modülü Botan
tarafından "Deprecated" olarak işaretleniyor (configure.py çıktısında sarı uyarı basıyor) ama
derlemeyi engellemiyor -- sadece MD5'in kriptografik olarak kırık olduğuna dair standart bir
uyarı, kod tarafında ekstra bir işlem gerektirmiyor. `x86_32` (Win32) hedefinde `sha2_64_avx2`/
`sha2_64_x86` gibi CPU-özel hızlandırma modülleri otomatik atlanıyor (32-bit'te uygulanamaz),
tıpkı `sha2_32_avx2`'nin Win32'de atlanması gibi -- bu beklenen davranış, hata değil.

#### Signature (imza) modülleri (2026-09-15)

`CBotanProvider`'ın `ISignatureEngine` desteği (RSA-PSS-SHA256, ECDSA-P256-SHA256, Ed25519) için
`ecdsa,ec_group,ecc_key,pcurves_secp256r1,ed25519,emsa_pssr,mgf1,pem` modülleri eklendi. Yine aynı
gotcha ile karşılaşıldı:

- `rsa` modülü `sig_padding`'i (soyut dispatcher) otomatik çekiyor ama concrete PSS implementasyonu
  (`emsa_pssr`, dizin adı da bu) ayrı eklenmesi gerekiyor -- tıpkı `eme_oaep`'in `enc_padding`'den
  ayrı olması gibi.
- `ecdsa` modülü `ec_group`/`ecc_key`'i **otomatik çekmiyor**, `<requires>` listesinde varlar ama
  `--enable-modules`'e elle eklenmesi gerekiyor.
- `ec_group` kendisi de `pcurves`'e bağımlı (Botan 3.13'te EC_Group artık pcurves backend'ini
  kullanıyor) ama `pcurves`'in kendisi `--enable-modules`'e **doğrudan eklenemiyor**
  ("Module 'pcurves' is meant for internal use only" hatası) -- sadece somut eğri modülünü
  (`pcurves_secp256r1`, P-256 için) eklemek yeterli, `pcurves` ve `pcurves_impl` otomatik geliyor.
- `ed25519` modülü tek başına yeterli (sadece `sha2_64`'e bağımlı, o zaten hash çalışmasından beri
  ekli).

#### Key agreement (ECDH/X25519) modülleri (2026-09-16)

`CBotanProvider`'ın `IKeyAgreementService` desteği (ECDH-P256, X25519) için `ecdh,x25519,asn1,
numbertheory` modülleri eklendi. `ecdh`'nin kendi `<requires>` listesi `asn1,ec_group,ecc_key,
numbertheory`; `ec_group`/`ecc_key` zaten listede olduğundan yalnız `asn1`/`numbertheory` elle
eklendi (RSA/ECDSA de zaten bunlara transitively bağımlı olduğundan pratikte muhtemelen zaten
dahil oluyorlardı, ama gotcha'ya göre elle yazmak garantili yol). `x25519`'un `<requires>`
listesi boş (yalnız kendi dizini yeterli). Paylaşılan sır türetmesi Botan'ın `PK_Key_Agreement`
sınıfının `"Raw"` KDF adıyla yapılıyor -- bu, `kdf.h` içinde ayrı bir modül gerektirmeden
built-in olarak ele alınan özel bir isim (gerçek bir KDF değil, ham ECDH/X25519 çıktısını
olduğu gibi döndürür), o yüzden `--enable-modules`'e ayrı bir kdf modülü eklenmesi gerekmedi.

#### ECDSA-P384/P521 modülleri (2026-09-16)

`CBotanProvider`'ın `SIGNATURE_ECDSA_P384_SHA384`/`SIGNATURE_ECDSA_P521_SHA512` desteği için
`pcurves_secp384r1,pcurves_secp521r1` eklendi. `ecdsa`/`ec_group`/`ecc_key` zaten P-256 için
ekliydi ve bu iki eğriye de otomatik uygulanıyor -- yalnız somut eğri modüllerinin eklenmesi
yeterliydi, aynı `pcurves_secp256r1` deseni (bkz. yukarıdaki "Signature (imza) modülleri" notu:
"pcurves'in kendisi --enable-modules'e doğrudan eklenemiyor, sadece somut eğri modülünü eklemek
yeterli").

#### DSA modülleri (2026-09-16)

`CBotanProvider`'ın `SIGNATURE_DSA_SHA256_2048`/`SIGNATURE_DSA_SHA256_3072` desteği için
`dsa,dl_group,dl_algo` eklendi (`dsa`'nın kendi `<requires>` listesi: `dl_algo,dl_group,keypair,
numbertheory,sha2_32` -- `keypair`/`numbertheory`/`sha2_32` zaten `rsa`/`ecdh` üzerinden ekliydi ve
otomatik çözülüyordu, yalnız `dl_group`/`dl_algo` elle eklendi). Botan'ın kendi modül metadata'sı
DSA'yı `lifecycle -> "Deprecated"` olarak işaretliyor -- derlemeyi engellemiyor, yalnızca
configure.py çıktısında bir uyarı, `md5` modülündeki "Deprecated" uyarısıyla aynı kategori.

#### Modül listesini genişletirken

Yeni bir Botan algoritması/özelliği wire edilecekse (ör. imza şemaları, ECDH, Argon2), önce
`botan3130/src/lib/<ilgili-dizin>/info.txt` dosyasındaki `<requires>` bölümüne bakın — Botan'da
"üst" modüller (ör. `rsa`) alt implementasyon modüllerini (ör. `eme_oaep`) otomatik çekmez,
sadece soyut dispatcher'ı (`enc_padding`) çeker. Her concrete algoritma/padding/mod'un kendi
modül adını `--enable-modules` listesine açıkça eklemek gerekir; aksi halde derleme geçer ama
runtime'da `Algorithm_Not_Found`/`Lookup_Error` alınır.

#### Doğrulama

Değişiklikten sonra en az şunu derleyip çalıştırın:

```bat
msbuild projects\msvc\All\All.sln /t:AppBuilder /p:Configuration=Debug /p:Platform=x64
```

ve `CryptoApiTester::RunBotanProviderAllAlgorithmsTest` içindeki RSA satırlarının
`"round-trip via factory"` dediğini doğrulayın (`"correctly unsupported"` değil).

### libgcrypt bundle — CryptoAPI notu

x64 paketi `3rdParty/libgcryptbundle11241/` altındadır. Win32 paketi, aşağıdaki
adımlarla `3rdParty/libgcryptbundle11241/Win32/` altında hazırlanır. Win32
dosyaları Git dışında tutulur.

#### Win32 (x86)

MSVC Win32 projeleri, MSYS2 MINGW32 paketlerinden libgcrypt 1.12.2-2 ve
libgpg-error 1.60-1 kullanır. x64 paketi 1.12.4-1 olarak kalır.
Win32 DLL'leri, başlık dosyaları ve import kitaplığı yerel olarak hazırlanır.

Depo kökünde, MSVC Developer PowerShell içinde çalıştırın.

```powershell
$base = 'https://repo.msys2.org/mingw/mingw32'
$work = 'Debug/libgcrypt-win32'
$bundle = '3rdParty/libgcryptbundle11241/Win32'
$packages = @{
    'mingw-w64-i686-libgcrypt-1.12.2-2-any.pkg.tar.zst' = '87C928F2A4E3EB637F82DA60EACF7D5D374F57F03A1A66EFE7663BFDA76F0831'
    'mingw-w64-i686-libgpg-error-1.60-1-any.pkg.tar.zst' = 'FCB1EEBD273E8F63EE1FAF1CE457B0BCD52D58C5AEBF583CE4AF386B5D6B648D'
}
New-Item -ItemType Directory -Force $work,"$bundle/bin","$bundle/include","$bundle/lib" | Out-Null
foreach ($package in $packages.Keys) {
    curl.exe -fLsS -o "$work/$package" "$base/$package"
    if ($LASTEXITCODE -ne 0 -or (Get-FileHash "$work/$package").Hash -ne $packages[$package]) {
        throw "Invalid download: $package"
    }
    tar.exe -xf "$work/$package" -C $work
    if ($LASTEXITCODE -ne 0) { throw "Extraction failed: $package" }
}
Copy-Item "$work/mingw32/bin/libgcrypt-20.dll","$work/mingw32/bin/libgpg-error-0.dll" "$bundle/bin"
Copy-Item "$work/mingw32/include/gcrypt.h","$work/mingw32/include/gpg-error.h" "$bundle/include"
$exports = dumpbin.exe /exports "$bundle/bin/libgcrypt-20.dll" | ForEach-Object {
    if ($_ -match '^\s+\d+\s+[0-9a-f]+\s+[0-9a-f]{8}\s+(\S+)\s*$') { $Matches[1] }
}
if ($exports.Count -lt 100) { throw 'Invalid DLL export list' }
@('LIBRARY libgcrypt-20.dll','EXPORTS') + $exports | Set-Content -Encoding ASCII "$bundle/lib/libgcrypt-20.def"
lib.exe /nologo /machine:x86 "/def:$bundle/lib/libgcrypt-20.def" "/out:$bundle/lib/libgcrypt-20-msvc.lib"
if ($LASTEXITCODE -ne 0) { throw 'Import library creation failed' }
```

Win32 için çözüm platformu olarak `x86` seçilir. AppBuilder, DllRunner ve
LibRunner `-action run-tests` ile çalıştırıldığında Libgcrypt fabrika testlerinde
`PASSED` sonuçları görülmelidir.

#### Nereden indirilir

Wireshark, Windows build'leri için libgcrypt'i zaten derleyip paketliyor:

https://dev-libs.wireshark.org/windows/packages/libgcrypt/

Kullanılan paket: **`libgcrypt-bundle-1.12.4-1-x64-mingw-dynamic-ws.7z`** — MSYS2'nin
clang64 (UCRT tabanlı) toolchain'iyle derlenmiş, MinGW runtime bağımlılığı olmayan (yalnızca
`api-ms-win-crt-*.dll` + `ADVAPI32`/`USER32`/`KERNEL32`) temiz bir DLL seti.

#### Yeniden kurulum adımları

1. Yukarıdaki `.7z` dosyasını indirip açın; içeriği (`bin/`, `include/`, `lib/`, `README.Wireshark`)
   `3rdParty/libgcryptbundle11241/` altına kopyalayın.
2. Paketin kendi `lib/libgcrypt-20.lib` / `lib/libgpg-error-0.lib` dosyaları **GNU ar-format
   `.dll.a` dosyalarının `.lib` uzantısıyla yeniden adlandırılmış hali** — MSVC'nin `link.exe`'si
   bunları doğrudan okuyamaz (`file` komutu ikisini de "current ar archive" gösterir, format farkı
   ayırt edilmez). Gerçek MSVC-uyumlu import lib'i kendiniz üretmeniz gerekir:

   Visual Studio Developer Command Prompt / PowerShell'de (`cl.exe`/`lib.exe`/`dumpbin.exe`
   PATH'te):

   ```bat
   cd 3rdParty\libgcryptbundle11241

   :: 1) DLL'in export tablosundan bir .def dosyası üret
   dumpbin /exports bin\libgcrypt-20.dll > exports.txt
   :: exports.txt'teki "ordinal hint RVA name" satırlarının altındaki isim sütununu
   :: (PowerShell'de: Select-String ile "name" grubunu çekip) lib\libgcrypt-20.def'e
   :: "LIBRARY libgcrypt-20" + "EXPORTS" başlığı altında, bir isim bir satır olacak şekilde yazın.

   :: 2) .def'ten gerçek MSVC import lib'i üret
   lib /def:lib\libgcrypt-20.def /out:lib\libgcrypt-20-msvc.lib /machine:x64
   ```

   Bu adımın çıktısı doğrulanmış: bir `gcry_check_version` çağıran basit bir `test.c`, bu
   `.lib`'e karşı `cl.exe` ile derlenip linklenip başarıyla çalıştırıldı (2026-09-19).

3. `AppBuilder.vcxproj`'daki x64-only `ItemDefinitionGroup` zaten `libgcrypt-20-msvc.lib`'i
   (NOT `libgcrypt-20.lib`'i) referans alıyor — adları karıştırmayın.
4. `libgpg-error-0.lib` için de aynı GNU-ar-format sorunu geçerli, ama `CLibgcryptProvider`
   şu anki haliyle `gpg-err`/`gpgrt` prefix'li fonksiyonları doğrudan çağırmıyor, o yüzden bu
   dosya için ayrı bir MSVC import lib üretmeye gerek kalmadı. İleride gerekirse aynı
   `dumpbin`/`lib.exe` yöntemi uygulanır.

#### Doğrulama

Değişiklikten sonra en az şunu derleyip çalıştırın:

```bat
msbuild projects\msvc\AppBuilder\AppBuilder.vcxproj /p:Configuration=Release /p:Platform=x64
```

`CryptoApiTester::RunLibgcryptProviderAllAlgorithmsTest`'in `"round-trip via factory"` dediğini
doğrulayın (`"correctly unsupported"` değil), ve build çıktısında
`"Copying the libgcrypt runtime DLLs next to the output executable"` post-build adımının
çalıştığını (DLL'lerin `.exe` ile aynı klasöre kopyalandığını) kontrol edin.

#### C++Builder (Borland/BCC64) import kütüphanesi

MSVC'nin `lib.exe /def:` ile ürettiği `libgcrypt-20-msvc.lib` (standart MS COFF
import kütüphanesi) ve paketin kendi MinGW/GNU-ar formatlı `libgcrypt-20.lib`'i
Borland'ın `ilink64`'ü tarafından okunamıyor (`Fatal: Invalid object file '/0'`).
Borland'ın KENDİ `mkexp.exe` aracı (RAD Studio `bin\` altında, "PE dosyası"
girdi modu `-p`) doğrudan DLL'in export tablosundan uyumlu bir import kütüphanesi
üretiyor — `implib.exe`/`impdef.exe` (klasik, 32-bit'e özgü Borland araçları)
Win64 PE DLL'lerini doğru ayrıştıramıyor, bu yüzden `mkexp` kullanılmalı:

```bat
cd 3rdParty\libgcryptbundle11241\lib
"C:\Program Files (x86)\Embarcadero\Studio\<surum>\bin\mkexp.exe" -p libgcrypt-20-bcc64.a ..\bin\libgcrypt-20.dll
```

Üretilen `libgcrypt-20-bcc64.a` repoya commit edilir (diğer `.lib` dosyalarıyla
aynı politika). `libgpg-error-0.dll` için ayrı bir import kütüphanesi gerekmiyor
— `CLibgcryptProvider` bu DLL'in fonksiyonlarını doğrudan çağırmıyor (yalnız
çalışma zamanında, `libgcrypt-20.dll`'in kendi bağımlılığı olarak yükleniyor).
`projects/cppbuilder/LibRunner/Main.cpp`'de `#pragma link "libgcrypt-20-bcc64.a"`
ile referans alınıyor; `LibBuilder.cbproj`/`LibRunner.cbproj`'daki tam kablolama
için C++Builder uyumluluk notları bölümüne bak.

### Python embed (pybind11 + CPython) — CryptoAPI notu

`3rdParty/scripts/python312/bin/*.dll`, `*.pyd` ve `3rdParty/scripts/python312/libs/python312.lib`
**git'e commit edilmiyor** (`.gitignore`'daki genel `*.dll`/`*.lib` kuralları + `*.pyd` için özel
satır bu klasörü kapsıyor) — libgcrypt bundle ile birebir aynı politika, bkz.
libgcrypt paketi bölümü. Header'lar (`python312/Include/*.h`) commit'e giriyor; onlar
build artifact değil, doğrudan CPython kaynak ağacından kopyalanmış sabit dosyalar.
`3rdParty/scripts/pybind11310/` (header-only) tamamen commit'e giriyor, hiçbir dosyası
gitignore'da değil.

#### Windows mimarileri

AppBuilder, DllRunner ve LibRunner, Win32 ve x64 üzerinde CPython 3.12.10 kullanır.
Debug ve Release aynı mimarinin aynı embeddable paketini kullanır. Başlık dosyaları ortaktır.

| MSVC platformu | Çalışma zamanı | Import kitaplığı |
|---|---|---|
| x64 | `3rdParty/scripts/python312/bin/` | `3rdParty/scripts/python312/libs/python312.lib` |
| Win32 | `3rdParty/scripts/python312/Win32/bin/` | `3rdParty/scripts/python312/Win32/libs/python312.lib` |

Win32 paketi için aşağıdaki komutları depo kökünde, MSVC Developer PowerShell oturumunda çalıştırın.
[CPython 3.12.10 sürüm sayfası](https://www.python.org/downloads/release/python-31210/)

```powershell
$archive = "$env:TEMP\python-3.12.10-embed-win32.zip"
curl.exe --fail --location --output $archive https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-win32.zip
if ((Get-FileHash $archive -Algorithm MD5).Hash -ne '93BEB9042BE23D7B5CD528FA15E8FEA7') { throw 'Unexpected CPython archive checksum' }
$runtime = '3rdParty/scripts/python312/Win32'
Expand-Archive -LiteralPath $archive -DestinationPath "$runtime/bin" -Force
New-Item -ItemType Directory -Path "$runtime/libs" -Force | Out-Null
& "$runtime/bin/python.exe" 3rdParty/make-python-win32-def.py
lib.exe /nologo /machine:x86 "/def:$runtime/libs/python312.def" "/out:$runtime/libs/python312.lib"
```

MSVC üç çalıştırıcının çıktı klasörüne ilgili mimarinin DLL, PYD ve `python312.zip` dosyalarını
kopyalar. Win32 çalışma zamanı ve import kitaplığı mevcut üçüncü taraf ikili dosya politikası
uyarınca Git dışında tutulur.

#### Kullanılan sürümler

- **pybind11 v3.1.0** — https://github.com/pybind/pybind11/releases/tag/v3.1.0 (`archive/refs/tags/v3.1.0.zip`)
- **CPython 3.12.10** — https://www.python.org/ftp/python/3.12.10/ — 3.12 serisinin, hem
  "Windows embeddable package" hem de kaynak tarball'ının ikisinin birden yayınlandığı **son**
  patch sürümü (3.12.11'den itibaren 3.12 yalnızca kaynak/güvenlik yaması olarak çıkıyor, artık
  Windows binary paketi yok — bu yüzden 3.12.14 değil 3.12.10 kullanıldı).

#### Nereden/nasıl indirildi

pybind11 header-only; doğrudan GitHub release zip'inden `include/pybind11/` ağacı ve `LICENSE`
alındı, başka hiçbir şey gerekmedi:

```bat
curl -sL -o pybind11-3.1.0.zip https://github.com/pybind/pybind11/archive/refs/tags/v3.1.0.zip
:: aç, include/pybind11 -> 3rdParty/scripts/pybind11310/include/pybind11, LICENSE -> yanına kopyala
```

CPython tarafı üç ayrı parçadan birleştirildi — python.org'un embeddable paketi DLL+stdlib'i
veriyor ama header'ları ve import lib'i **vermiyor**; bunları tam bir Windows installer kurmadan
elde etmenin pratik yolu şu:

1. **DLL + zip'lenmiş stdlib** — resmi "Windows embeddable package":
   ```bat
   curl -sL -o python-3.12.10-embed-amd64.zip https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip
   ```
   Bu zip'in TÜM içeriği (`python312.dll`, `python3.dll`, `python312.zip` — zip'lenmiş stdlib,
   her `_xxx.pyd` extension modülü, `vcruntime140*.dll`, `libssl-3.dll`, `libcrypto-3.dll`,
   `libffi-8.dll`, `sqlite3.dll`, ...) `3rdParty/scripts/python312/bin/` altına kopyalandı.
   `AppBuilder.vcxproj`'daki PostBuildEvent bu klasördeki `*.dll`/`*.pyd`/`python312.zip`'i derleme
   çıktısının (`$(OutDir)`) yanına kopyalıyor — embed paketi zaten "DLL'in yanına at, çalışır"
   şeklinde tasarlanmış, `Lib/` klasörüne ihtiyaç yok.

2. **Header'lar** — embeddable pakette YOK; CPython kaynak tarball'ından alındı:
   ```bat
   curl -sL -o Python-3.12.10.tar.xz https://www.python.org/ftp/python/3.12.10/Python-3.12.10.tar.xz
   tar -xJf Python-3.12.10.tar.xz Python-3.12.10/Include Python-3.12.10/PC/pyconfig.h Python-3.12.10/LICENSE
   ```
   `Include/*.h` (ve `Include/cpython/`, `Include/internal/`) doğrudan
   `3rdParty/scripts/python312/Include/` altına, `PC/pyconfig.h` (Windows'a özel, `configure`
   çalıştırmadan doğrudan kullanılabilir hazır header) da aynı klasöre `pyconfig.h` adıyla
   kopyalandı — CPython'un kendi build sistemi de tam olarak bunu yapıyor (PC/pyconfig.h,
   Include/ ile aynı klasöre kopyalanıp derleniyor).

3. **Import lib** (`python312.lib`) — embeddable pakette YOK, kaynak tarball'ında da YOK (o da bir
   installer/build çıktısı). Tam bir Windows installer kurmadan, doğrudan elde etmenin yolu:
   `python312.dll`'in kendi export tablosundan bir `.def` dosyası türetip `lib.exe` ile gerçek bir
   MSVC-native import lib üretmek — libgcrypt bundle'daki `libgcrypt-20-msvc.lib` için izlenen
   YÖNTEMİN BİREBİR AYNISI, bkz. libgcrypt paketi bölümü:

   ```bat
   :: Visual Studio Developer Command Prompt'ta (dumpbin.exe/lib.exe PATH'te)
   dumpbin /exports python312.dll > python312_exports.txt

   :: "ordinal hint RVA name" başlığının altındaki, dört sütunlu (ordinal/hint/RVA/name) satırları
   :: ayıklayıp isim sütununu al -- python312_exports.txt'nin başındaki/sonundaki dumpbin banner ve
   :: "Summary" bölümü dört sütunlu DEĞİL, bu yüzden satır şekline göre filtrelemek (awk ile
   :: "$1 sayısal, $2/$3 hex, NF==4" testi) yeterli; sadece son sütunu "$4" almak banner
   :: satırlarındaki rastgele son kelimeleri de (Dumper, functions, name, ...) yanlışlıkla
   :: sembolmüş gibi işlemeye sokuyor -- bu tuzağa 2026-09-21'de gerçekten düşüldü, ilk üretilen
   :: .def'te 6 sahte satır vardı (1712 satır, olması gereken 1706), ikinci denemede düzeltildi.

   echo LIBRARY python312 > python312.def
   echo EXPORTS >> python312.def
   awk "$1 ~ /^[0-9]+$/ && $2 ~ /^[0-9A-Fa-f]+$/ && $3 ~ /^[0-9A-Fa-f]{8}$/ && NF==4 {print $4}" python312_exports.txt >> python312.def

   lib /def:python312.def /out:python312.lib /machine:x64
   ```

   Sonuç: 1706 export (CPython 3.12.10'un `python312.dll`'inin export sayısıyla birebir eşleşiyor)
   içeren, MSVC `link.exe`'nin doğrudan okuyabildiği gerçek bir import lib. `python312.lib` daha
   sonra `3rdParty/scripts/python312/libs/` altına kopyalandı.

#### Neden bu üç parçalı yöntem

Görevin kendisi "tam bir Windows installer kurmadan header/import-lib nasıl elde edilir" sorusunu
araştırmayı istedi. NuGet paketi (`python` / `pythonx64` paketleri hem header hem import lib
içeriyor) kullanıcının bu oturumda **elle vendoring'i NuGet'e tercih ettiği** açıkça belirtildiği
için bilerek kullanılmadı — `AppBuilder.vcxproj`'a hiçbir `<PackageReference>` eklenmedi, sadece
düz include/lib path'leri. `dumpbin`+`lib.exe` yöntemi zaten bu repo'da libgcrypt için daha önce
kanıtlanmış, aynı iki araca (MSVC toolchain'in kendi parçaları, ekstra bağımlılık yok) ihtiyaç
duyan bir yöntem olduğu için tekrarlandı.

#### x64 yeniden kurulum adımları

1. pybind11 zip'ini indirip aç, `include/pybind11` -> `3rdParty/scripts/pybind11310/include/pybind11`.
2. Embeddable zip'i indirip aç, tüm içeriği -> `3rdParty/scripts/python312/bin/`.
3. Kaynak tarball'ını indirip `Include/` ve `PC/pyconfig.h`'ı aç -> `3rdParty/scripts/python312/Include/`
   (pyconfig.h, `Include/pyconfig.h` olarak).
4. `bin/python312.dll` üzerinde yukarıdaki `dumpbin`+`lib.exe` adımlarını çalıştır ->
   `3rdParty/scripts/python312/libs/python312.lib`.

#### Doğrulama

Çözümdeki `x86` platformu, C++ projelerindeki `Win32` platformuna karşılık gelir.
Debug ve Release için `projects/msvc/All/All.sln` çözümünü bu platformla derleyin.
Çıktı klasöründeki AppBuilder, DllRunner ve LibRunner'ı `-action run-tests` ile
çalıştırın ve Python senaryolarının sonuçlarını inceleyin. Gerçek SSH senaryoları
yerel SSH test sunucusunu gerektirir.

## Katkı ve lisans

Hata bildirimleri, tasarım geri bildirimleri ve pull request'ler kabul edilir. Büyük API veya mimari değişikliklerini uygulamadan önce bir issue üzerinden görüş.

CryptoAPI [Apache License 2.0](LICENSE) ile lisanslanır.
