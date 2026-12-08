# CryptoAPI C++Builder proje iskeletleri

C++Builder IDE'de `All/All.groupproj` açılır. Altı proje ayrı ayrı kendi
`.cbproj` dosyalarıyla da açılabilir. Bunlar Visual Studio projelerinin
C++Builder karşılıklarıdır.

| Proje | Tür | Durum |
| --- | --- | --- |
| LibBuilder | Static library | **TAMAMLANDI** — çekirdek `CCryptoApi` + Windows CNG + OpenSSL + CryptoPP + libgcrypt + Pgp/Certificates/Ssh, Win64 Debug/Release derlenip doğrulandı |
| LibRunner | Console EXE | **TAMAMLANDI** — statik SDK ile CNG/OpenSSL/CryptoPP/libgcrypt hash+AEAD, native PGP sign/verify, self-signed sertifika üretimi, libssh2 link+construct ve Lua/Sol2 scripting testleri, Win64 Debug/Release çalışır durumda |
| AppBuilder | Console EXE | **TAMAMLANDI** — doğrudan derleme (DLL/LIB sınırı yok), çekirdek + CNG, aynı hash+AEAD testi |
| AppRunner | Console EXE | **TAMAMLANDI** — AppBuilder.exe'yi ayrı süreçte çalıştırıp exit code doğrulayan minimal harness |
| DllBuilder | Native DLL | **TAMAMLANDI** — çekirdek + CNG, `CreateCryptoApi`/`DestroyCryptoApi` C-ABI dışa açık |
| DllRunner | Console EXE | **TAMAMLANDI** — `LoadLibraryA`/`GetProcAddress` ile DllBuilder.dll'i dinamik yükleyip hash+AEAD testi |
| OpenSslBuilder | Static library | **TAMAMLANDI** — vendored OpenSSL 4.0.2 kaynağının tamamı (977 dosya) Borland/BCC64 için derlendi |
| CryptoPPBuilder | Static library | **TAMAMLANDI** — vendored Crypto++ 8.9.0 kaynağının tamamı (175 dosya, `cryptlib.vcxproj`'daki liste) Borland/BCC64 için derlendi |
| Libssh2Builder | Static library | **TAMAMLANDI** — vendored libssh2 1.11.1 kaynağının tamamı (26 dosya, `Ssh2.vcxproj`'daki liste) Borland/BCC64 için derlendi |
| Lua547Builder | Static library | **TAMAMLANDI** — vendored Lua 5.4.7 kaynağının tamamı (32 dosya, `Lua547.vcxproj`'daki liste) Borland/BCC64 için derlendi |
| LuaSolBuilder | Static library | **TAMAMLANDI** — `LuaScriptEngineSol.cpp` (sol2 binding), 3 Dinkumware64 STL conformance gap'i yamalanarak; LibRunner'dan BİLEREK ayrı proje (aşağıya bakın) |
| LuaBridgeLegacyBuilder | Static library | **TAMAMLANDI** — `LuaScriptEngineLuaBridgeLegacy.cpp` (LuaBridge 2.10 binding); LibRunner'dan BİLEREK ayrı proje, hem include-path çakışması hem derleyici çökmesi nedeniyle (aşağıya bakın) |
| ChaiScriptBuilder | Static library | **TAMAMLANDI** — `ChaiScriptEngine.cpp` (`CHAISCRIPT_NO_THREADS` ile), LibRunner'dan BİLEREK ayrı proje (aşağıya bakın) |
| PythonScriptBuilder | Static library | **TAMAMLANDI** — `PythonScriptEngine.cpp` (pybind11+CPython 3.12), LibRunner'dan BİLEREK ayrı proje (aşağıya bakın) |

Win32 (classic BCC32) tarafı şu an ayrıca engelli: paylaşılan `src/` kodu
`override` (C++11) ve `<mutex>` kullanıyor, classic BCC32 derleyicisi ikisini
de desteklemiyor/sağlamıyor. Bu, Win64'teki ortam kurulum sorunlarından
(aşağıda) ayrı, daha büyük bir karar gerektiriyor — bkz. "Bilinen sınırlamalar".

**Botan sağlayıcısı da desteklenmiyor (bilinçli karar, Win32/Win64x ile aynı
kategori):** Botan 3.13.0'ın amalgamation'ı C++20'yi (`concept`, `std::span`)
zorunlu kılıyor. Classic Win64'ün (bcc64) kullandığı STL
(`include\dinkumware64`, `_CPPLIB_VER 803`) bu header'ları HİÇ içermiyor —
`<span>`/`<concepts>` sadece Win64x'in (Modern, zaten kapsam dışı) kendi
libc++ ağacında (`include\x86_64-w64-mingw32\c++\v1`) var. Bu bir include-path
sorunu değil: iki STL'yi (Dinkumware ve libc++) tek bir derleme biriminde
karıştırmak, SDK'nın geri kalanının (aynı binary içindeki) Dinkumware tabanlı
`std::vector`/`std::string` kullanımıyla ABI çakışması yaratır — denenmedi,
riski Win64x'in kendi deneyiminden (çalışan hedefi bozma) biliniyor. Botan 2.x
LTS'e (C++11, concepts/span gerektirmez) düşürmek teorik olarak mümkün ama
`BotanProvider.cpp`'nin çağırdığı Botan 3.x API'sinin de uyarlanmasını
gerektirir — küçük bir yama değil, ayrı bir doğrulama turu; şu an yapılmadı.

## Ortak kaynak ve çıktılar

Ortak kodlar kökteki `src` klasöründedir. Proje başına göreli yol
`../../../src` (`$(CryptoApiSourceDir)` MSBuild özelliği). SDK kaynakları
ilgili projelere dosya referanslarıyla eklenir; projeler arasında kopyalanmaz.

Win32 (classic BCC32) ve Win64 (BCC64), Debug/Release tanımlıdır.
VCL/FMX veya runtime package bağımlılığı yoktur. Çıktılar her projenin
`build/<Platform>/<Config>` dizinindedir. Win64 statik kütüphane çıktısı
`.a` uzantılıdır (ör. `LibBuilder.a`), MSVC `.lib` ile ikili uyumluluk yoktur.

### Sağlayıcı/özellik kapsamı makroları

`src/Providers/CryptoProviderRegistry.cpp` ve `src/CryptoApiFactory.*`
paylaşılan dosyalardır; MSVC tarafı her zaman tüm sağlayıcıları/özellikleri
derler (hiçbir makro tanımlamaz). C++Builder projeleri, henüz C++Builder'a
taşınmamış ağır bağımlılıkları (Botan'ın C++20 gerektiren amalgamation'ı ve
`CryptoApiTester.cpp`'nin geniş test paketi) derlemeye hiç girmemesi için şu
makroyu tanımlar:

| Makro | Etkisi |
| --- | --- |
| `CRYPTOAPI_EXCLUDE_BOTAN` | Botan'ı `CryptoProviderRegistry.cpp`'den çıkarır (Botan'ın C++20 header'larını hiç görmez) |
| `CRYPTOAPI_EXCLUDE_TESTER` | `CryptoApiFactory.h/.cpp`'de `CryptoApiTester` create/destroy çiftini çıkarır — bu dosya Pgp/Ssh/Certificates/OpenSSL'e doğrudan bağımlı AMA kendisi ayrı, çok büyük bir test paketi; LibRunner kendi hafif test fonksiyonlarını kullanıyor, bu dosyanın tamamını taşımaya gerek kalmadı |

`CRYPTOAPI_EXCLUDE_OPENSSL`, `CRYPTOAPI_EXCLUDE_CRYPTOPP`,
`CRYPTOAPI_EXCLUDE_LIBGCRYPT`, `CRYPTOAPI_EXCLUDE_PGP`, `CRYPTOAPI_EXCLUDE_SSH`
ve `CRYPTOAPI_EXCLUDE_CERTIFICATES` artık LibBuilder'da tanımlı DEĞİL —
OpenSSL Faz 4'te, CryptoPP Faz 5'te, libgcrypt Faz 6'da, Pgp/Certificates/Ssh
Faz 7'de eklendi (aşağıya bakın). Bu makrolar MSVC projelerinde hiç tanımlı
değildir, dolayısıyla MSVC derlemesi birebir eskisi gibi kalır.

## Derleme

Kurulu C++Builder'ın RAD Studio Command Prompt ortamında:

```bat
msbuild All\All.groupproj /t:Build /p:Config=Debug /p:Platform=Win32
msbuild All\All.groupproj /t:Build /p:Config=Release /p:Platform=Win64
```

`BDS` ortam değişkeni ve `CodeGear.Cpp.Targets` kurulu C++Builder'dan alınır;
makineye özel kurulum yolu proje dosyalarına yazılmaz. Eski IDE projeyi
kaydettiğinde veya yeni IDE yükselttiğinde proje sürümü metadata'sı değişebilir.
C++Builder 10+ hedeflenir; her sürümün doğrulanması ayrı derleme gerektirir.

## Yapılan doğrulama

**10 Eylül 2026:** Kurulu RAD Studio 37.0 araçlarıyla altı projenin boş
iskelet hâli Win32/Win64 ve Debug/Release kombinasyonlarında başarıyla
derlendi (24 hedef, SDK implementasyonu yok).

**6 Aralık 2026 — Faz 1:** `LibBuilder`/`LibRunner` gerçek SDK koduna
(çekirdek `CCryptoApi` + Windows CNG) bağlandı. **Win64, Debug ve Release**
ikisi de gerçek derleme + gerçek çalıştırma ile doğrulandı: `LibRunner.exe`
bir SHA-256 hash ve bir AES-256-GCM AEAD round-trip'i başarıyla çalıştırıp
`ALL TESTS PASSED` / exit code 0 ile bitiyor. Bu, hem komut satırından
(`msbuild`) hem de **RAD Studio 13 IDE'sinin kendisinden** ("Windows 64-bit"
hedef platformu Target Platforms'a eklenip aktif yapıldıktan sonra, "Windows
64-bit (Modern)"/bcc64x DEĞİL) doğrulandı. **Win32 (classic BCC32) bu fazda
çalışmıyor** — paylaşılan `src/` kodundaki `override`/`<mutex>` kullanımı
classic BCC32'nin desteklediği C++ alt kümesinin dışında; bu, ortam
kurulumundan ayrı, daha büyük bir karar/iş gerektiriyor.

**IDE kullanırken dikkat:** Yeni bir RAD Studio 13 kurulumunda proje ilk
açıldığında Target Platforms listesinde sadece "Windows 64-bit (Modern)"
görünebilir — "Windows 64-bit"i Target Platforms düğümüne sağ tık ->
Add Platform ile eklemek ve üst çubuktan aktif platform yapmak gerekir.
"RAD Studio 13 (64-bit)" IDE host'u bu adımı düzgün sunmayabilir; normal
"RAD Studio 13" kısayolu kullanılmalı.

### Ortam kurulum notları (bu makineye özel, tekrar kurulumda gerekebilir)

RAD Studio 13 (sürüm 37.0) Windows SDK'yı IDE ile birlikte getirmiyor; kendi
`include\windows\sdk` klasörü boş geldi. Resmi yama aracı (`patchsdk.exe`,
IDE'nin "Add SDK" sihirbazı) yalnızca 3 belirli Microsoft SDK revizyonunu
(`10.0.26100.4188/.4654/.4948`) tanıyor; bu makinedeki kurulu SDK (`.7175`,
daha yeni) hiçbiriyle eşleşmediği için "unable to determine sdk version"
hatası veriyor. Çözüm olarak resmi yama atlanıp şu adımlar elle uygulandı:

1. Kurulu Microsoft Windows SDK'nın (`C:\Program Files (x86)\Windows Kits\10\
   Include\10.0.26100.0`) `um` ve `shared` klasörleri RAD Studio'nun kendi
   `include\windows\sdk` klasörüne düz kopyalandı (resmi yama uygulanmadı).
2. Kopyalanan `stralign.h` içinde Clang'ın MSVC'den daha sıkı const-correctness
   kontrolü yüzünden 1 derleme hatası çıktı (`ua_wcschr`, satır 335) — `(PUWSTR_C)`
   cast eklenerek düzeltildi.
3. Win64 linki sırasında `UUID.LIB` bulunamadı — RAD Studio'nun kendi
   `lib\win64\release\psdk\UUID.a` dosyası var ama linker tam olarak
   `UUID.LIB` adını arıyor (Microsoft başlıklarındaki `#pragma comment(lib,
   "uuid.lib")` nedeniyle). `UUID.a`'nın aynı klasörde `UUID.LIB` adıyla bir
   kopyası oluşturuldu (format aynı, sadece dosya adı eşleşmesi gerekiyordu).
4. `MicrosoftProvider.cpp`'nin kendi `#pragma link "Bcrypt.lib"` isteği aynı
   nedenle Win64'te başarısız oluyordu; sistem dosyasına dokunmak yerine
   kaynakta derleyicinin kendi `_WIN64` makrosu (proje tanımlı `ARCH_WIN64`
   DEĞİL — bu, IDE'nin build orkestrasyonunda güvenilir şekilde tanımlanmadığı
   gözlendi) için doğrudan `#pragma link "BCRYPT.a"` kullanıldı. `LibRunner`'ın
   kendi `#pragma link "LibBuilder.a"` seçimi de aynı nedenle `_WIN64`'e göre
   karar veriyor.

Bu dört adım, C++Builder kurulumunun kendi dosyalarını (repo dışı, `Program
Files\Embarcadero\Studio\37.0` altı) değiştiriyor; başka bir makinede aynı
RAD Studio 13 + aynı "tanınmayan" Windows SDK revizyonu kombinasyonu varsa
tekrarlanması gerekir. Alternatif: patchsdk'nın tanıdığı tam SDK revizyonlarından
birini (`10.0.26100.4188` veya `.4654`) kurup resmi "Add SDK" akışını kullanmak
— bu makinede denendi ama kurulu daha yeni SDK yüzünden pratikte resmi yolu
tetiklemedi (bkz. oturum notları).

### IDE'de açıp kaydetme riski (çözüldü, ama bilinmesi gerekir)

RAD Studio 13 IDE'si bir `.cbproj`'u açıp kapatınca (içerik değişmese bile)
kendi proje-yazıcısı dosyayı yeniden üretebiliyor. Bir seferinde bu, `<CppCompile
Include="$(CryptoApiSourceDir)\...">` içindeki MSBuild değişken sözdizimini
IDE'nin kendi makro sözdizimine (`%CryptoApiSourceDir%`) çevirip dosyayı
bozdu — bu biçim `Include` yolunda literal metin olarak kalıp "no such file
or directory" hatası veriyordu. **Çözüm:** `CppCompile Include` değerleri artık
düz bağıl yol (`..\..\..\src\...`), MSBuild değişkeni DEĞİL — bu sözdizimi
IDE'nin yeniden yazmasından etkilenmiyor, IDE ve komut satırı build'leri
birbirini bozmuyor. `IncludePath`/`ILINK_LibraryPath` gibi düz property
değerlerinde `$(CryptoApiSourceDir)` kullanımı sorunsuz (sadece `Include`
attribute'ları etkileniyordu).

Ayrıca: yeni bir RAD Studio kurulumunda proje ilk defa açıldığında Target
Platforms'ta sadece "Windows 64-bit (Modern)" (bcc64x) görünebilir; "Windows
64-bit" (klasik bcc64, bu SDK'nın hedeflediği) Target Platforms düğümüne sağ
tık → Add Platform ile eklenip üst çubuktan aktif platform yapılmalı. "RAD
Studio 13 (64-bit)" IDE host'u bu adımı düzgün sunmadı; normal "RAD Studio 13"
kısayolu kullanılmalı. Bir kere doğru platform eklenip seçildikten sonra IDE'den
F9/Build tamamen çalışıyor (`LibRunner.exe`'nin konsol penceresi programın
çıkışıyla hemen kapanıyor — bu normal, çıktıyı görmek için harici bir
komut isteminden çalıştırın).

IDE resave'leri sadece dosya içeriğini değil, `All.groupproj`'daki proje
listesini de bozabiliyor — bir seferinde `LibBuilder` grup dosyasından
tamamen silindi (hem `<ItemGroup>` hem Build/Clean/Make hedeflerinden).
"All" grubunun "Build succeeded" demesi, içindeki HER projenin HER platform
için gerçekten derlendiği anlamına gelmez: bir proje o platformu
`TargetedPlatforms` bit mask'inde listelemiyorsa, grup derlemesi o projeyi o
platform için sessizce atlar (hata vermez). Şüphede kalırsanız ilgili projenin
`build/<Platform>/<Config>/bin` klasöründe gerçek çıktı dosyasının (`.exe`/`.a`)
var olup olmadığını ve zaman damgasının güncel olduğunu kontrol edin.

### Win64x (Modern) desteklenmiyor — bilinçli karar

"Windows 64-bit (Modern)" (bcc64x, MinGW tabanlı header/kütüphane seti)
denendi ama desteklenmiyor: RAD Studio'nun derleme sistemi `include\windows\sdk`
klasörünü (Win64 klasik için elle doldurduğumuz Microsoft header'ları) Win64x
için de otomatik `-isystem` yoluna ekliyor — bu, Win64x'in kendi MinGW header
setiyle çakışıyor (`struct timeval` iki kere tanımlanıyor, `basetsd.h`'deki
bazı cast'ler Win64x'in daha sıkı kontrolünde hataya dönüşüyor). Bu çakışmayı
Microsoft header'larını ayrı bir klasöre taşıyarak çözmeye çalışıldı, ama bu
sefer RAD Studio IDE'sinin kendi "Platform SDK kaydı" bozuldu ve **Win64
(klasik, çalışan) için de** "Add a New SDK" penceresi/`Active developer path
is invalid` hatası çıkmaya başladı — yani düzeltme asıl çalışan hedefi bozdu,
bu nedenle **geri alındı**. Kalıcı çözüm `$(BDS)\Bin\CodeGear.Cpp.Targets`'ı
(makinedeki TÜM C++Builder projelerini etkileyen bir sistem dosyası)
değiştirmeyi gerektirir — bilinçli olarak denenmedi. Win64x, Win32 ile aynı
kategoride: **bu SDK için şu an desteklenmiyor**, sadece "Windows 64-bit"
(klasik, Modern olmayan) hedeflenmeli.

## OpenSslBuilder: OpenSSL 4.0.2'nin Borland/BCC64 derlemesi

`3rdParty/openssl402`'deki vendored OpenSSL kaynağı (MSVC için `libcrypto.lib`
olarak derlenen, "no-asm" yapılandırılmış ağaç), OpenSSL'in kendi Perl/Makefile
build sistemine hiç dokunmadan, doğrudan bizim `.cbproj` mekanizmamızla
(`OpenSslBuilder.cbproj`, statik kütüphane) derlendi. Sonuç: 977 `.c` dosyası,
0 hata, `OpenSslBuilder.a` (~25 MB). `LibBuilder`/`LibRunner` artık hem CNG hem
OpenSSL üzerinden gerçek hash+AEAD round-trip'i doğruluyor (`LibRunner.exe`
ikisini de ayrı ayrı çalıştırıyor, bkz. `feedback_no_dry_test_methods` —
saglayici basina ayrı test fonksiyonu, paylaşılan yardımcı yok).

### Dosya listesinin çıkarılması

OpenSSL'in build sistemi `configdata.pm` (Perl modülü) içinde `libcrypto`
hedefinin tam kaynak dosya grafiğini tutar; bu, `libcrypto` → ara `.o`
anahtarları → gerçek `.c` dosyaları şeklinde **çok katmanlı** bir zincir (bazı
dosyalar `providers\libcommon.a` gibi AYRI bir statik kütüphane hedefinden
geliyor — bu, ilk denemede 108 "unresolved external" hatasına yol açtı, ikinci
bir resolve geçişiyle düzeltildi). Dosya listesi `configdata.pm`'i bir Perl
script ile (`Pod::Usage` modülü bu msys2 Perl kurulumunda yoktu, boş bir stub
modülle `-I` üzerinden geçici olarak sahtesi kondu) `require`/`use` edip
`%unified_info{sources}` grafiğini özyinelemeli gezerek çıkarıldı. Üretilen tam
liste `projects/cppbuilder/OpenSslBuilder/libcrypto_sources.txt`'te (977 satır) — tekrar
üretmek gerekirse referans/provenance belgesi olarak saklanıyor.

### Vendored kaynağa yapılan Borland uyumluluk yamaları

Dört küçük, hepsi `defined(__BORLANDC__)` veya `#ifndef` ile korunan (MSVC
davranışını değiştirmeyen, regresyon kontrolüyle doğrulanan) yama,
`include/internal/e_os.h` ve `include/internal/common.h`'ye eklendi:

| Dosya | Sorun | Çözüm |
| --- | --- | --- |
| `e_os.h` | `_locale_t`/`_stricmp_l`/`_strnicmp_l`/`_free_locale` Borland CRT'sinde yok (MSVC UCRT'ye özgü) | `__BORLANDC__` dalında `locale_t`'yi `void*` yapıp `_l` fonksiyonlarını locale'siz eşdeğerlerine (`_stricmp`/`_strnicmp`) yönlendiren bir blok eklendi |
| `e_os.h` | `_setmode`/`_malloca`/`_freea` Borland CRT'sinde yok | `static` no-op/`malloc`+`free` tabanlı minimal eşdeğerleri eklendi (performans-kritik olmayan çağrı yerleri: dosya ikili/metin modu, küçük getenv arabellekleri) |
| `common.h` | `OPENSSLDIR`/`MODULESDIR` normalde Configure'un `-D` ile verdiği derleme-zamanı yol dizeleri, MSBuild'in `<Defines>`'ında iç tırnak escaping'i güvenilir değildi | `#ifndef OPENSSLDIR`/`#ifndef MODULESDIR` ile kaynak içinde varsayılan dize sağlandı (sadece tanı amaçlı, güvenlik-ilgisiz) |

`stralign.h` yaması (Faz 1'den, RAD Studio'nun kendi kopyaladığı Microsoft
SDK header'ında) bu işle ilgisiz, orada kalıyor.

### Bilinmeyen/doğrulanmamış kapsam

Bu, OpenSSL'in TÜM `libcrypto` yüzeyinin derlendiğini gösteriyor, ama
`OpenSslProvider.cpp`'nin gerçekte KULLANDIĞI yüzeyin (EVP hash/AEAD/RSA/EC/
DSA, `bn.h`/`rand.h`/`hmac.h`) ötesindeki geniş kısımlar (CMS, CMP, X.509
zincir doğrulama, async, dso, engine) henüz Borland'da hiç gerçek bir senaryoda
egzersiz edilmedi — sadece derlendiler. `libssl` (TLS) ayrı bir hedef, hiç
denenmedi.

## CryptoPPBuilder: Crypto++ 8.9.0'ın Borland/BCC64 derlemesi

`3rdParty/cryptopp890`'daki vendored Crypto++ kaynağı, MSVC tarafındaki
`cryptlib.vcxproj`'un `ClCompile` listesinden çıkarılan 175 dosyayla, aynen
OpenSslBuilder'daki gibi OpenSslBuilder'ın kendi build sistemine dokunmadan,
doğrudan bizim `.cbproj` mekanizmamızla derlendi. Sonuç: 0 hata/0 uyarı,
`CryptoPPBuilder.a` (~229 MB Debug). `LibBuilder`/`LibRunner` artık CNG,
OpenSSL VE CryptoPP üzerinden gerçek hash+AEAD round-trip'i doğruluyor; Win64
Debug ve Release ikisi de gerçek derleme + gerçek çalıştırma ile doğrulandı.
Dosya listesi `projects/cppbuilder/CryptoPPBuilder/cryptlib_sources.txt`'te
saklanıyor.

### Vendored kaynağa yapılan Borland uyumluluk yamaları

Dördü de `defined(__BORLANDC__)` (gerekirse `&& defined(__clang__)`) ile
korunan — ilki bir `.cbproj` define'ı, kalan üçü vendored dosya yaması —
hepsi MSVC regresyon kontrolüyle (Debug+Release/x64, 0 hata, dokunulan
dosyalarda yeni uyarı yok) doğrulandı:

| Dosya/Ayar | Sorun | Çözüm |
| --- | --- | --- |
| `<Defines>` (proje ayarı, `config_asm.h`'nin okuduğu makro) | SIMD intrinsics (`blake2b_simd.cpp` vb.) "target feature 'ssse3' gerekiyor ama olmadan inline ediliyor" hatası veriyordu (107 hata) | `LibBuilder`/`CryptoPPBuilder` `<Defines>`'ına `CRYPTOPP_DISABLE_ASM` eklendi — Crypto++'ın kendi belgelenmiş taşınabilirlik anahtarı |
| `config_cpu.h` | bcc64 `__BORLANDC__` tanımlıyor (uyumluluk için) ama classic Borland/MSVC'nin `__asm { }` blok sözdizimini desteklemiyor; bu yüzden `XGETBV64`/`CPUID64` harici MASM sembollerine link hatası veriyordu | bcc64'ün AYRICA `__clang__` tanımladığı doğrulandı (`bcc64.exe -E -dM -`); yeni bir `#elif defined(__BORLANDC__) && defined(__clang__)` dalı eklenip `CRYPTOPP_GNU_STYLE_INLINE_ASSEMBLY`'ye yönlendirildi (klasik `__BORLANDC__` kontrolünden ÖNCE) |
| `config_int.h` | Yukarıdaki düzeltme `cpu.cpp`'yi GNU-tarzı 128-bit (`__uint128_t`) bignum yoluna soktu, bu da Borland'ın runtime kütüphanesinde olmayan `__udivti3`/`__umodti3` compiler-rt sembollerine link hatası veriyordu | `word128`/`CRYPTOPP_WORD128_AVAILABLE`'ı etkinleştiren koşula `&& !defined(__BORLANDC__)` eklendi — Crypto++'ın kendi taşınabilir (native olmayan) word64-dword yoluna düşürüldü, hiçbir yeni runtime sembolü gerekmedi |
| `cpu.cpp` | `CRYPTOPP_GNU_STYLE_INLINE_ASSEMBLY` dalı `CpuId()`'de POSIX `sigset_t`/`sigprocmask` kullanıyor (sinyal maskesini kaydet/geri yükle) — Windows'ta (bcc64 dahil) bu tip yok; kod zaten `__MINGW32__` için bu bloğu atlıyordu | İki `# ifndef __MINGW32__` korumasına `&& !defined(__BORLANDC__)` eklendi — bcc64, MinGW ile aynı muameleyi görüyor (POSIX sinyal maskesi atlanıyor, CPUID'in kendisi yine inline `asm volatile` ile çalışıyor) |

### Bilinmeyen/doğrulanmamış kapsam

Sadece `cryptlib.vcxproj`'un temel 175 dosyası (hash/blok şifre/AEAD/RSA/EC/
imza çekirdeği) derlendi — `TestData`/`Validation` gibi test-only dosyalar ve
Crypto++'ın daha nadir kullanılan algoritma aileleri (ör. bazı eski/deneysel
şema uygulamaları) `cryptlib.vcxproj` listesinde yoksa buraya da girmedi.
`CryptoPPProvider.cpp`'nin gerçekte kullandığı yüzeyin ötesi egzersiz edilmedi.

## libgcrypt'in Borland/BCC64'e bağlanması (Faz 6)

OpenSSL/Crypto++'tan farklı: libgcrypt vendored KAYNAK olarak değil, önceden
derlenmiş bir DLL paketi olarak taşınıyor (`3rdParty/libgcryptbundle11241`,
Wireshark'ın MSYS2 clang64 toolchain'iyle derlediği 1.12.4 DLL'leri + başlıklar).
MSVC tarafı bu DLL'e karşı `lib.exe /def:` ile ürettiği kendi import kütüphanesini
(`libgcrypt-20-msvc.lib`) kullanıyordu — bu format Borland'ın `ilink64`'ü
tarafından okunamıyor (`Fatal: Invalid object file '/0'`), aynı şekilde paketin
kendi MinGW/GNU-ar formatlı `libgcrypt-20.lib`'i de okunamadı. Çözüm: Borland'ın
KENDİ `mkexp.exe` aracı (`-p` bayrağıyla, "PE dosyası" girdi modu) doğrudan DLL'in
export tablosundan bir `ilink64`-uyumlu import kütüphanesi üretiyor:

```bat
mkexp -p libgcrypt-20-bcc64.a 3rdParty\libgcryptbundle11241\bin\libgcrypt-20.dll
```

Üretilen `libgcrypt-20-bcc64.a` (~16 KB), MSVC'nin kendi `.lib`'i gibi
`3rdParty/libgcryptbundle11241/lib/` altına commit edildi (bu paketin diğer
`.lib` dosyalarıyla aynı politika — gitignore'lu değil, binary olarak saklanıyor).
`LibgcryptProvider.cpp/.h`'ye TEK BİR satır dahi dokunulmadı: dosya zaten
derleyiciye özgü hiçbir `#pragma` içermiyor (kütüphane bağlama tamamen proje
dosyası seviyesinde), ve `_WIN64` builtin makrosunu zaten `ARCH_WIN64`'ün
yanında bir fallback olarak kontrol ediyordu (`CRYPTOAPI_LIBGCRYPT_AVAILABLE`
guard'ı) — bu, MSVC projesinden bağımsız bir oturumda daha önce eklenmiş
toolchain-agnostik bir kontroldü, Borland'a tam uydu. `LibRunner.exe` artık
CNG+OpenSSL+CryptoPP+libgcrypt dördünü de ayrı ayrı hash+AEAD round-trip ile
doğruluyor; `libgcrypt-20.dll`/`libgpg-error-0.dll` `AfterTargets="Build"` bir
`<Copy>` hedefiyle çalışma zamanında `LibRunner.exe`'nin yanına kopyalanıyor
(DllRunner/AppRunner'daki aynı desen). Win32 zaten bu sağlayıcı sınıfının
kendi içinde "desteklenmiyor" olarak işaretli (bundle'ın sadece x64 DLL'i var) —
cppbuilder'ın genel Win32 kısıtlamasıyla çakışmıyor, ek bir iş gerekmedi.

Yeniden üretim adımları `3rdParty/LIBGCRYPT_BUNDLE.md`'ye eklendi.

## Botan desteklenmiyor — bilinçli karar (Win32/Win64x ile aynı kategori)

Botan 3.13.0'ın amalgamation'ı (`3rdParty/botan3130`) C++20'yi (`concept`,
`std::span`) zorunlu kılıyor. bcc64'ün `-std=c++2a` bayrağını kabul ettiği
doğrulandı (frontend C++20 sözdizimini anlıyor), AMA classic Win64'ün
kullandığı STL (`include\dinkumware64`, `_CPPLIB_VER 803`) bu header'ları hiç
içermiyor — `<span>`/`<concepts>` sadece Win64x'in (Modern, zaten kapsam dışı)
kendi libc++ ağacında (`include\x86_64-w64-mingw32\c++\v1`) var. Bu bir
include-path sorunu değil: iki STL'yi tek bir derleme biriminde karıştırmak,
SDK'nın geri kalanının (aynı binary içindeki) Dinkumware tabanlı
`std::vector`/`std::string` kullanımıyla ABI çakışması yaratır — denenmedi.
Botan 2.x LTS'e (C++11, concepts/span gerektirmez) düşürmek teorik olarak
mümkün ama `BotanProvider.cpp`'nin çağırdığı Botan 3.x API'sinin de
uyarlanmasını gerektirir — küçük bir yama değil, ayrı bir doğrulama turu; şu
an yapılmadı. `LibBuilder.cbproj`'daki `CRYPTOAPI_EXCLUDE_BOTAN` define'ına
dokunulmadı.

## Pgp/Certificates/Ssh: Borland'a bağlanması (Faz 7)

`CryptoApiFactory.h/.cpp` artık LibBuilder'a dahil; `CRYPTOAPI_EXCLUDE_PGP`/
`_SSH`/`_CERTIFICATES` kaldırıldı (`CRYPTOAPI_EXCLUDE_TESTER` kasıtlı olarak
hâlâ tanımlı — `CryptoApiTester.cpp`'nin kendisi taşınmadı, bkz. yukarıdaki
makro tablosu). Üç alt sistem, üç farklı bağımlılık profiline sahipti:

- **Certificates** (`CertificateManager`/`CmsService`/`TimestampService`):
  sadece OpenSSL + `wincrypt.h` — yeni bir bağımlılık yok, zaten çalışan
  `OpenSslBuilder.a`'ya karşı derlendi/linklendi. En düşük riskli parça.
- **Pgp** (`PgpEngine`, native engine): CryptoPP + OpenSSL — ikisi de zaten
  Borland'da çalışıyordu (Faz 4/5). Üç gerçek hata bulundu, hepsi OUR kod
  (vendored değil): (1) `CryptoPP::ECPPoint::operator!=` yok (sadece
  `operator==`, MSVC'nin `stdcpp20`'si bunu otomatik türetiyor — Borland'da
  türetilmiyor çünkü cppbuilder projeleri kasıtlı olarak C++20'ye
  geçirilmedi, bkz. Rules.md) — çağrı yerinde `!(a == b)`'ye çevrildi. (2)
  `std::filesystem::directory_entry::is_symlink()`/`is_regular_file()` üye
  fonksiyonları Dinkumware64'te yok (sadece serbest fonksiyon formları
  `std::filesystem::is_symlink(path)`/`is_regular_file(path)` var) — çağrı
  yerleri serbest fonksiyona çevrildi. (3) `std::u8string`/`char8_t` (C++20)
  Dinkumware64'te hiç yok — 3 kullanım yeri (`path::u8string()`) kaldırılıp
  `WideCharToMultiByte`/`MultiByteToWideChar` tabanlı küçük bir `pathToUtf8`
  yardımcı fonksiyonuyla (PgpEngine.cpp) ve mevcut `utf8ToWide`'ın simetriği
  bir `wideToUtf8`'le (PgpEngineWrapper.cpp, zaten vardı) değiştirildi —
  davranışsal olarak birebir eşdeğer, MSVC'de de aynı şekilde çalışıyor.
- **Ssh** (`SshManager`, libssh2 üzerinden): yeni vendored kaynak gerektirdi
  — `3rdParty/libssh21111`'in MSVC'nin kendi `Ssh2.vcxproj`'undaki listesinden
  çıkarılan 26 dosyası (`.c`, OpenSSL crypto backend), aynen OpenSslBuilder/
  CryptoPPBuilder'daki gibi yeni `Libssh2Builder.cbproj` ile derlendi — ilk
  denemede 26/26 dosya 0 hatayla derlendi. `SshManager.cpp`'de gerçek bir
  hata bulundu: dosya `<winsock2.h>`'yi `NOMINMAX` tanımlamadan include
  ediyordu (PgpEngine.cpp/PgpEngineWrapper.cpp'nin aksine) — bu, `windows.h`'nin
  gerçek `max`/`min` makrolarını aktif bırakıyor, `<fstream>`'in (transitive
  olarak `<filesystem>`→`<codecvt>`'i içeren) `numeric_limits<_Elem>::max()`
  kullanımıyla çakışıp "too few arguments provided to function-like macro
  invocation" hatası veriyordu (Dinkumware64'ün `<codecvt>`'i parensiz
  `max()`/`min()` çağırıyor, CryptoPP'nin kendi `misc.h`'ındaki
  `((std::numeric_limits<size_t>::max)())` gibi savunmacı parens'i yok) —
  tek satır `#define NOMINMAX` eklenerek çözüldü, aynı MicrosoftProvider.cpp/
  PgpEngine.cpp'de zaten kullanılan desen. (`#pragma comment(lib,
  "ws2_32.lib")` da `#if defined(_MSC_VER) ... #elif defined(__BORLANDC__)
  ... #pragma link "ws2_32.a"` ile ayrıldı.)

`LibRunner.exe` artık PGP (native sign/verify round-trip), Certificate
(self-signed sertifika üretimi) ve SSH (sadece link+construct — bu makinede
gerçek bir SSH sunucusu yok, MSVC tarafında da aynı nedenle canlı-sunucu testi
atlanmıştı, bkz. `project_ssh_csshmanager_v1_done` hafıza notu) testlerini de
çalıştırıp PASS veriyor; Win64 Debug ve Release ikisi de doğrulandı. MSVC
regresyon kontrolü (Debug+Release/x64 tam derleme + `LibRunner.exe -action
run-tests` ile PGP'nin gerçek GnuPG interop testleri dahil) temiz kaldı —
değişen 3 dosya (`PgpEngine.cpp`, `PgpEngineWrapper.cpp`, `SshManager.cpp`)
paylaşılan kaynak, davranış MSVC'de de birebir aynı kaldı.

### Bilinmeyen/doğrulanmamış kapsam

`LibRunner`'ın Pgp testi sadece native `CPgpEngine`'in sign/verify yolunu
kullanıyor — `CPgpEngineWrapper` (gpg.exe subprocess) ve encrypt/decrypt
(ImportPeerPublicKey+EncryptBuffer) yolu bu runner'da egzersiz edilmedi (ikisi
de MSVC tarafında zaten kapsamlı test ediliyor, Borland'a özgü bir risk
taşımıyorlar — CPgpEngineWrapper subprocess tabanlı, CryptoPP/OpenSSL'e hiç
dokunmuyor). `SshManager`'ın gerçek bir sunucuya bağlanma/exec/upload/download
yüzeyi Borland'da hiç egzersiz edilmedi, sadece derleme+link+construct
doğrulandı.

## Scripting: Lua + Sol2 (Faz 8, ilk motor)

`Lua547Builder.cbproj`: Lua 5.4.7'nin MSVC'nin kendi `Lua547.vcxproj`'undaki
32 dosyası, aynı `.cbproj` mekanizmasıyla derlendi (`WIN32_LEAN_AND_MEAN` —
`loadlib.c` `windows.h` üzerinden tam COM yüzeyini çekiyordu, OpenSSL'deki
aynı `PROPVARIANT incomplete type` sorunu).

`src/Scripts/LuaScript/LuaScriptEngineSol.cpp` (sol2 binding) Dinkumware64'te
(classic Win64 STL) **3 gerçek conformance gap**'i açığa çıkardı, hepsi
vendored `sol.hpp`'ye `#if defined(__BORLANDC__)` korumalı yama olarak
eklendi (MSVC davranışı değişmedi, regresyon kontrolüyle doğrulandı):

| Sorun | Çözüm |
| --- | --- |
| `(std::max)({initializer_list})` constexpr DEĞİL (Dinkumware64'te `_CONST_FUN1`, C++14 conformance gap) | Fold-expression tabanlı bir lambda ile değiştirildi |
| `std::unordered_map::extract()` yok (C++17 node-extraction) | `.clear()`'dan önce her entry'yi tek tek `reset()`'leyen bir döngüyle değiştirildi |
| bare `llround(...)` global namespace'te yok (sadece `std::llround`) | 4 çağrı yeri `std::llround(...)`'a çevrildi |

**`LuaSolBuilder.cbproj` (yeni, LibRunner'dan BİLEREK ayrı proje):**
`LuaScriptEngineSol.cpp` sol2'nin ağır şablon kaydı yüzünden debug bilgisiyle
~80MB'lık bir `.o` üretiyor — Borland'ın `ilink64`'ü bunu reddediyor
(`Fatal: Invalid object file`), MSVC'nin aynı sorunu `/bigobj`'la çözdüğü
yerde Borland'da bu bayrağın karşılığı yok. Çözüm: bu dosyayı LibRunner'dan
ayırıp kendi statik kütüphanesine taşımak, hem Debug hem Release'de HER ZAMAN
optimize edilmiş (`BCC_OptimizeForSpeed`) derlemek — debug bilgisi olmadan
optimizasyonsuz ~24MB'lık `.o` bile Borland'ın `tlib64` arşivleyicisinin
(ilink64'ten BAĞIMSIZ, daha eski/düşük) kendi boyut sınırını aşıyordu
("unable to read"); optimize edilmiş ~6.5MB'lık `.o` sorunsuz. Bu, bu motorun
kendi içine artık source-level debug yapılamayacağı anlamına geliyor (kabul
edilebilir bir ödün — vendored 3rdParty koda zaten genelde debug edilmez).

`LibRunner.exe`'ye bir Lua/Sol2 testi eklendi: bir Lua scripti `CryptoApi.new(
ProviderKind.PROVIDER_MICROSOFT, HashAlgorithm.HASH_SHA256)` ile gerçek bir
`CScriptCryptoApi` nesnesi kuruyor, `ComputeHashString`'i çağırıp 32 byte'lık
bir digest döndürüyor — tüm zincir (sol2 → CScriptCryptoApi → CCryptoApi →
MicrosoftProvider/CNG) Win64 Debug+Release'de PASS. MSVC regresyon kontrolü
(Debug/x64 tam derleme) temiz, `sol.hpp`'de yeni uyarı yok.

## Scripting: LuaBridge 3.0 (ikinci motor)

`LuaScriptEngineLuaBridge.cpp`, vendored `LuaBridge.h`'de (`3rdParty/scripts/
luaBridge30/Distribution`) **tek bir conformance-gap deseni**nin 165 farklı
şablon örneklenmesinde tekrarladığını ortaya çıkardı: birkaç sınıfta (`Expected`,
`Result`, `TypeResult`, `expected_base_trivial`, `FlagSet`) `= default` ile
birlikte AÇIK bir `noexcept(std::is_nothrow_*_v<...>)` ifadesi vardı —
Dinkumware64'ün bu trait'leri hesaplama şekli Clang'ın "hesaplanmış" (implicit)
exception spec'iyle uyuşmuyordu ("exception specification ... does not match
the calculated one"). Çözüm: 15 satırdaki açık `noexcept(...)` ifadesi
kaldırılıp sade `= default` bırakıldı — bu, standardın zaten `=default` için
otomatik hesapladığı spec'in AYNISI, yani davranışsal olarak hiçbir fark
yaratmıyor (MSVC'de de sonuç birebir aynı kalıyor, regresyon kontrolüyle
doğrulandı). Bu motor, sol2'nin aksine LibRunner'a DOĞRUDAN derlendi — debug
bilgili `.o`'su sadece ~13.6MB (sol2'nin ~80MB'ının çok altında), ayrı bir
proje gerekmedi.

Bir sözdizimi farkı da bulundu (Borland bug'ı DEĞİL): LuaBridge3'te constructor
çağrısı sol2'nin `ClassName.new(...)`'i gibi değil, doğrudan `ClassName(...)`
şeklinde (`CryptoApi(ProviderKind.PROVIDER_MICROSOFT, HashAlgorithm.
HASH_SHA256)`) — LuaBridge3'ün kendi Manual.md'sinde belgelenmiş bir kural.

`LibRunner.exe`'ye aynı deseni izleyen bir `RunLuaBridge3Test` eklendi, Win64
Debug+Release'de PASS. MSVC regresyonu (Debug/x64) temiz.

## Scripting: LuaBridge 2.10 / Legacy (üçüncü motor)

`LuaScriptEngineLuaBridgeLegacy.cpp` standalone probe'da (sadece kendi
`luaBridge210\Source` include dizini açıkken) 0 hatayla derlendi — ama
LibRunner'a doğrudan eklenince (LuaBridge 3.0'ın `luaBridge30\Distribution`
dizini de AYNI global `IncludePath`'te) **165 "redefinition" hatası** çıktı.
Kök neden: hem LuaBridge 3.0 hem 2.10 aynı `#include <LuaBridge/LuaBridge.h>`
satırını kullanıyor; iki include dizini de aynı projenin global yolundaysa bu
angle-bracket include **her iki dosya için de 3.0'ın kopyasına** çözülüyor
(search-path sırasında önce o geliyor) — MSVC'nin per-`ClCompile`
`AdditionalIncludeDirectories`'iyle her dosyaya kendi doğru include dizinini
verdiği yerde, Borland'ın `.cbproj`'u böyle bir dosya-başına override
desteklemiyor (`LuaSolBuilder`'daki `-g0` denemesinde de aynı kısıt
gözlenmişti). Çözüm: `LuaScriptEngineLuaBridgeLegacy.cpp`'yi, `IncludePath`'inde
SADECE `luaBridge210\Source` olan **yeni, ayrı bir `LuaBridgeLegacyBuilder.cbproj`**
projesine taşımak — LuaBridge 3.0'ın dizini bu projenin görüş alanına hiç
girmiyor.

Bu ayrıştırma ikinci bir, farklı sorunu da ortaya çıkardı: Debug config'in
`-debug-info-kind=standalone` bayrağıyla bu dosyayı derlemek **bcc64'ün
kendisini çökertti** (`clang exited with code -1073741819`, STATUS_ACCESS_
VIOLATION — gerçek bir derleyici segfault'u, tanılı bir hata değil).
`LuaSolBuilder`'daki aynı "debug bilgisi + ağır şablon" deseni — çözüm de aynı:
`LuaBridgeLegacyBuilder` hem Debug hem Release'de HER ZAMAN
`BCC_OptimizeForSpeed` ile derler, debug bilgisi hiç üretmez.

LuaBridge 2.10'un kendi API'si kasıtlı olarak sınırlı (bkz.
`LuaScriptEngineLuaBridgeLegacy.h`'nin kendi yorum bloğu): `addConstructor`
sadece TEK bir imza alıyor (sol2/LuaBridge3'ün overload listesi yok), enum
tablo desteği hiç yok. Bu yüzden test scripti sadece varsayılan constructor'ı
kullanıyor: `CryptoApi()` (LuaBridge3 gibi `ClassName(...)`, sol2'nin
`.new()`'inden farklı).

`LibRunner.exe`'ye `RunLuaBridgeLegacyTest` eklendi, Win64 Debug+Release'de
PASS. Bu turda MSVC-paylaşılan hiçbir dosyaya dokunulmadı (sadece yeni
Borland-only proje dosyaları + `LuaBridge.h`'nin zaten önceki turda regresyon
kontrolünden geçen yaması) — ayrı bir MSVC regresyon turu atlandı.

## Scripting: ChaiScript (dördüncü motor)

`ChaiScriptEngine.cpp` iki ayrı sorun çıkardı, ikisi de bilinen desenlerin
tekrarı:

1. **Eksik NOMINMAX (Faz 7'deki `SshManager.cpp` ile aynı kök neden):**
   `ChaiScriptEngine.h`'nin `<chaiscript/chaiscript.hpp>`'si `<Windows.h>`'yi
   NOMINMAX tanımlamadan çekiyor — gerçek `max`/`min` makroları, Dinkumware64'ün
   `<algorithm>`/`<limits>`'indeki parensiz `numeric_limits<T>::max()`
   çağrılarıyla çakışıp aynı "too few arguments" hatasını veriyordu. Dosyanın
   en başına (her şeyden önce) bir `#define NOMINMAX` eklenerek çözüldü.
2. **Derleyici hatası değil, gerçek bir Clang backend sınırlaması:** ChaiScript'in
   kendi thread-safety katmanı (`chaiscript_threading.hpp`) non-trivial
   destructor'lı bir `thread_local std::unordered_map<...>` kullanıyor —
   bcc64'ün kullandığı özel triple (`x86_64-pc-win32-elf`) için Clang bunu
   derleyemiyor ("cannot compile this non-trivial TLS destruction yet").
   Çözüm ChaiScript'in KENDİ resmi belgelenmiş kaçış yolu: `CHAISCRIPT_NO_THREADS`
   define'ı (CryptoPP'nin `CRYPTOPP_DISABLE_ASM`'ıyla aynı desen) — bu SDK tek
   threadli kullanıyor, davranışsal kayıp yok.

`LuaSolBuilder`/`LuaBridgeLegacyBuilder`'daki aynı "ağır şablon → debug bilgili
.o çok büyük" deseni burada da çıktı (debug bilgiyle ~42MB) — yeni
`ChaiScriptBuilder.cbproj`, LibRunner'dan BİLEREK ayrı, her configte HER ZAMAN
optimize derliyor.

`ChaiScriptEngine.h`'yi `Main.cpp`'ye dahil etmek (sadece .h, .cpp'nin kendisi
ayrı projede) kendi başına üçüncü, daha önce bilinen bir sorunu (`WinError.h`'nin
`NO_ERROR` makrosu, `ChaiScriptEngine.cpp`'nin kendi yorum bloğunda zaten
belgelenmiş) `Main.cpp`'ye de taşıdı — aynı `#undef NO_ERROR` çözümüyle giderildi.

ChaiScript'in enum sabitleri sol2/LuaBridge3'ün tablolarının aksine BARE
global'ler (`add_global_const(..., "PROVIDER_MICROSOFT")`), kendi C-benzeri
sözdizimi (`var api = CryptoApi(PROVIDER_MICROSOFT, HASH_SHA256);`) kullanıyor.
`LibRunner.exe`'ye `RunChaiScriptTest` eklendi, Win64 Debug+Release PASS
(ilk gerçek denemede çalıştı). MSVC regresyonu (Debug/x64 tam derleme) temiz,
`ChaiScriptEngine.cpp`'de yeni uyarı yok.

## Scripting: Python / pybind11 (beşinci ve son motor — scripting TAMAMLANDI)

`PythonScriptEngine.cpp`, pybind11'in CPython'u gömme (embedding) katmanı
üzerinden bağlanıyor; `python312.dll`'in kendisi MSVC ile derlenmiş, hazır bir
CPython dağıtımı (libgcrypt'teki aynı "kaynak değil, prebuilt DLL" durumu) —
`python312.lib` (MSVC import kütüphanesi) Borland'ın `ilink64`'üyle uyumsuz,
Faz 6'daki aynı çözüm: Borland'ın kendi `mkexp.exe` aracıyla
`python312.dll`'den sıfırdan bir import kütüphanesi (`python312-bcc64.a`)
üretildi.

**İki gerçek vendored (pybind11) sorunu, ikisi de küçük, iyi anlaşılmış:**

1. **`PYBIND11_BUILD_ABI` tespiti Dinkumware64'ü tanımıyor:** pybind11'in kendi
   ABI-etiketleme mekanizması sadece `_MSC_VER`/`_LIBCPP_ABI_VERSION`/
   `_GLIBCXX_USE_CXX11_ABI`'yi tanıyor, bcc64'ün Dinkumware64'ünü HİÇ
   tanımıyor — `"Unknown platform or compiler: PLEASE REVISE THIS CODE."`
   derleme hatası. Çözüm: `PYBIND11_BUILD_ABI` makrosunu proje seviyesinde
   `"_bcc64"` olarak önceden tanımlamak (`.cbproj`'da XML entity
   `&quot;`'larla) — bu SDK sadece gömülü kullanım yapıyor, ayrı derlenmiş
   başka bir pybind11 modülüne karşı ABI uyumu gerekmiyor, değerin kendisi
   önemsiz.
2. **`pybind11::bytes` → `std::string` belirsiz dönüşüm** (`type_caster_base.h`,
   gerçek bir pybind11 kaynak kodu tutarsızlığı, muhtemelen upstream'de de
   latent): `bytes` sınıfı hem `operator std::string()` hem
   `operator std::string_view()` sunuyor; Dinkumware64'ün `basic_string`
   overload kümesi `std::string(bytesObj)` fonksiyonel-cast'ini bu ikisi
   arasında belirsiz buluyor (MSVC/GCC'nin kendi STL'leri bunu farklı
   sıralıyor, hiç çakışmıyor). Çözüm: çağrı yerinde `.operator std::string()`
   ile istenen dönüşümü doğrudan adlandırmak, `std::string`'in kendi overload
   çözümlemesini tamamen atlayarak.

`LuaSolBuilder`/`LuaBridgeLegacyBuilder`/`ChaiScriptBuilder`'daki aynı "ağır
şablon → debug bilgili .o çok büyük" deseni burada da çıktı (~34.5MB) — yeni
`PythonScriptBuilder.cbproj`, LibRunner'dan BİLEREK ayrı, her configte HER
ZAMAN optimize derliyor.

Python modülü `cryptoapi_native` adıyla kaydediliyor ve motor kendi içinde
`from cryptoapi_native import *` çalıştırıyor — enum sabitleri
`.export_values()` ile bare global olarak görünüyor (ChaiScript'in bare
globallerine benzer, sol2/LuaBridge3'ün tablolarından farklı). Test scripti
gerçek Python sözdizimi kullanıyor: `api = CryptoApi(PROVIDER_MICROSOFT,
HASH_SHA256)`. `python312.dll` + bağımlı DLL'leri + her `*.pyd` uzantı
modülü + gömülü stdlib (`python312.zip`) çalışma zamanında `LibRunner.exe`'nin
yanına kopyalanıyor (aynı DLL-arama-sırası deseni).

`LibRunner.exe`'ye `RunPythonTest` eklendi — **ilk gerçek denemede çalıştı**
(iki bilinen-desen fix'i önceden uygulandıktan sonra). Win64 Debug+Release
PASS. MSVC regresyonu (Debug/x64 tam derleme) temiz, `type_caster_base.h`'de
yeni uyarı yok.

**Scripting'in 5 motorunun TAMAMI artık Borland/BCC64'te çalışıyor: sol2,
LuaBridge 3.0, LuaBridge 2.10 (Legacy), ChaiScript, Python.** Botan hariç,
kullanıcının "Hepsi" hedefi (diğer sağlayıcılar + Pgp/Ssh/Certificates +
Scripting) artık tamamen bitti.

### DLL-hosted scripting testi (tamamlandı)

`LibRunner.exe`'ye `RunDllHostedScriptingTest` eklendi: `DllBuilder.dll`
`LoadLibraryA`/`GetProcAddress` ile (DllRunner/`Main.cpp`'deki AYNI
`CreateCryptoApi`/`DestroyCryptoApi` deseniyle) dinamik yükleniyor, dönen
`ICryptoApi*` bir `CScriptCryptoApiDll` ile sarılıyor, sol2 motoruna
`SetDllCryptoApi` ile global `cryptoApi` olarak enjekte ediliyor (sol2'nin
`.new()` constructor sözdizimi DEĞİL — script zaten var olan bu global
üzerinden `cryptoApi:ComputeHashString(...)` çağırıyor). `LibRunner.cbproj`'a
`CopyDllBuilderDll` adında bir `AfterTargets="Build;Make"` hedefi eklendi
(`DllBuilder.dll`'i `DllBuilder`'ın kendi build çıktısından `LibRunner`'ın
`build\bin` klasörüne kopyalar — aynı libgcrypt/Python DLL kopyalama deseni).
Win64 Debug+Release PASS. Hiçbir `src/`/vendored paylaşımlı dosya
değişmedi (sadece `LibRunner/Main.cpp` + `LibRunner.cbproj`, ikisi de
Borland-only), bu yüzden MSVC regresyon kontrolü gerekmedi.

### `CryptoApiTester.cpp` taşındı (tamamlandı)

MSVC'nin kendi 27.000+ satırlık yerleşik test paketi (`CryptoApiTester.cpp`
+ `CryptoApiTester.h` + `Interfaces/ICryptoApiTester.h/.cpp`) `LibBuilder`'a
eklendi: `CRYPTOAPI_EXCLUDE_TESTER` define'i kaldırıldı, iki `.cpp` dosyası
`LibBuilder.cbproj`'un `CppCompile` listesine eklendi — artık tam MSVC
paritesi (`LibBuilder.vcxproj` bu dosyayı hiçbir zaman dışlamamıştı).

**27.000+ satırda tek bir gerçek Borland uyumsuzluğu çıktı:**
`RunSshLocalhostInteropTest`'in `_dupenv_s` kullanımı — MSVC'nin kendi
`/sdl` derleyici ayarının çıplak `getenv`'i yasakladığı için seçilmiş
güvenli-CRT fonksiyonu, Borland'ın CRT header'larında hiç tanımlı değil.
`#if defined(__BORLANDC__)` ile korunan bir `std::getenv` fallback'i eklendi
— `/sdl` kuralı MSVC'ye özgü, Borland'da bu kısıtlama yok, ve bu zaten
opsiyonel bir test-only ortam değişkeni okuması (güvenlik sınırı değil).
Sahiplik farkına da dikkat edildi: `getenv`'in döndürdüğü pointer CRT'nin
kendi ortam bloğuna ait (free() edilmemeli), `_dupenv_s`'in MSVC tarafındaki
kendi heap-ayrılmış kopyasının aksine — bu yüzden `free()` çağrıları da
ayrıca `#if !defined(__BORLANDC__)` ile korundu.

`LibRunner`'ın `Main.cpp`'sine `RunCryptoApiTesterSuiteTest` eklendi:
`CCryptoApiTester::Run()`'ı çağırıyor (ortam/versiyon bilgisi basan,
`CryptoApi.GetVersion()` içeren küçük bir fonksiyon) — MSVC'nin KENDİ
`LibRunner/Main.cpp`'sindeki AYNI davranışla tam paritede: oradaki tek tek
`cryptoApiTester.RunXxxTest()` çağrılarının HEPSİ zaten devre dışı bir
`#if 0` envanter bloğunun içinde (hiç derlenmiyor, hiç çalışmıyor) — yani
Borland'da da sadece `Run()`'ı çağırmak, MSVC'nin bugün gerçekte yaptığından
daha az bir şey yapmıyor, tam olarak aynısını yapıyor.

Win64 Debug+Release PASS. `CryptoApiTester.cpp` paylaşımlı/vendored bir
`src/` dosyası olduğu için MSVC regresyon kontrolü (Debug/x64 tam derleme)
çalıştırıldı — 0 hata, dokunulan dosyada yeni uyarı yok.

## MSVC ile tam parite taraması (Faz A–D)

Yukarıdaki fazlar `LibBuilder`/`LibRunner`'ı MSVC ile paritede bıraktı, ama
`AppBuilder`/`AppRunner`/`DllBuilder`/`DllRunner` geride kalmıştı (Faz 1-2
seviyesinde donmuşlardı: sadece CNG, CLI yok). MSVC kaynağı taranıp
("orada yapıp burada yapmadığımız ne kaldıysa yapalım") bu boşluk 4 fazda
kapatıldı — artık **5 projenin (AppBuilder/AppRunner/DllBuilder/DllRunner/
LibRunner) hepsi MSVC ile tam parite**.

### Faz A — AppBuilder alt sistem+scripting paritesi

`AppBuilder.cbproj` `LibBuilder`'ın tam kapsamına (4 sağlayıcı + Pgp/
Certificates/Ssh/Tester + 5 scripting motoru) getirildi; MSVC'nin kendi
`runTestsViaCryptoApiTester()`/`runTestsViaXxxScriptEngine()`/
`runAllTests()`'i (`#if 0`/`#if 1` durumu dahil) birebir taşındı. 2 gerçek
yeni bug bulundu: `CRYPTOPP_DISABLE_ASM` eksikliği (CryptoPP ABI
uyumsuzluğu → native PGP RSA keygen çöküyordu) ve ChaiScript'in
`int`→`unsigned int` dönüşümünün bcc64'te çökmesi (açık `1u`/`0u` literal
kullanımıyla düzeltildi). **164/164 PASS, 0 FAILED, 7 SKIPPED.**

### Faz B — DllBuilder/DllRunner alt sistem+scripting paritesi

`DllBuilder.dll`'in C-ABI'si tam kapsama genişletildi. `DllRunner`,
el-yazımı `LoadLibraryA`/`GetProcAddress` yerine MSVC'nin kendi kullandığı
`CCryptoApiDllLoader`'a ve 1688 satırlık `runAllTests()`'ine (DLL-hosted 5
scripting motoru dahil) birebir taşındı. **Gerçek yapısal keşif:** 5
scripting motorunun hepsi `#ifndef DLL_RUNNER` korumalı yerel kayıtlar
içeriyordu, ama Borland'ın paylaşımlı izole builder projeleri
(`LuaSolBuilder`/`LuaBridgeLegacyBuilder`/`ChaiScriptBuilder`/
`PythonScriptBuilder`) tek bir `DLL_RUNNER`'sız `.a` üretiyordu — 4 yeni
`...Dll` varyant projesi (`LuaSolBuilderDll` vb., `DLL_RUNNER` tanımlı)
eklendi. **213/213 PASS, 0 FAILED, 3 SKIPPED.**

### Faz C — CLI katmanı (en büyük faz)

`src/Cli/CommandLineParser.h/.cpp` (saf STL, değişiklik gerekmedi) + MSVC'nin
~30 aksiyonluk CLI dispatch'i (`version`/`hash`/`encrypt-string`/
`decrypt-string`/`pgp-*`/`ssh-*`/`run-tests`/`list-actions`) 3 runner'a
(`AppBuilder`/`DllRunner`/`LibRunner`) + `AppRunner`'ın 561 satırlık
subprocess harness'ine (`-target appbuilder|dllrunner|librunner`,
`-examples`, `-pgp-examples`) birebir taşındı. `AppRunner.exe -examples`
gerçek subprocess'lerle version/hash/encrypt-decrypt (aynı VE farklı
hedefler arası format uyumluluğu dahil)/pgp-roundtrip/hata-yolu senaryolarını
çalıştırıyor; `-pgp-examples` gerçek `gpg.exe` ile 8 adımlık kalıcı-keyring
PGP akışını (gen-key→list-keys→export→encrypt→decrypt→sign→verify) ayrı
invocation'larla çalıştırıyor — ikisi de PASS.

### Faz D — Son doğrulama

`All.groupproj`'a eksik kalmış 7 proje eklendi (`LuaBridgeLegacyBuilder`/
`ChaiScriptBuilder`/`PythonScriptBuilder` — Faz 8'den beri unutulmuş —
+ 4 yeni `...Dll` varyantı), `Build`/`Clean`/`Make` hedefleri doğru
bağımlılık sırasıyla yeniden düzenlendi. `msbuild All.groupproj /t:Build`
ile **18 projenin hepsi tek geçişte, 0 hatayla** derlendi.

**Sonuç:** Kullanıcının "Hepsi" hedefi artık MSVC'nin HER projesinde
(Botan hariç) tam karşılığını buluyor — ne eksik ne fazla.
