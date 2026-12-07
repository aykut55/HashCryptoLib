# libgcrypt bundle — CryptoAPI notu

x64 paketi `3rdParty/libgcryptbundle11241/` altındadır. Win32 paketi, aşağıdaki
adımlarla `3rdParty/libgcryptbundle11241/Win32/` altında hazırlanır. Win32
dosyaları Git dışında tutulur.

## Win32 (x86)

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

## Nereden indirilir

Wireshark, Windows build'leri için libgcrypt'i zaten derleyip paketliyor:

https://dev-libs.wireshark.org/windows/packages/libgcrypt/

Kullanılan paket: **`libgcrypt-bundle-1.12.4-1-x64-mingw-dynamic-ws.7z`** — MSYS2'nin
clang64 (UCRT tabanlı) toolchain'iyle derlenmiş, MinGW runtime bağımlılığı olmayan (yalnızca
`api-ms-win-crt-*.dll` + `ADVAPI32`/`USER32`/`KERNEL32`) temiz bir DLL seti.

## Yeniden kurulum adımları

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

## Doğrulama

Değişiklikten sonra en az şunu derleyip çalıştırın:

```bat
msbuild projects\msvc\AppBuilder\AppBuilder.vcxproj /p:Configuration=Release /p:Platform=x64
```

`CryptoApiTester::RunLibgcryptProviderAllAlgorithmsTest`'in `"round-trip via factory"` dediğini
doğrulayın (`"correctly unsupported"` değil), ve build çıktısında
`"Copying the libgcrypt runtime DLLs next to the output executable"` post-build adımının
çalıştığını (DLL'lerin `.exe` ile aynı klasöre kopyalandığını) kontrol edin.

## C++Builder (Borland/BCC64) import kütüphanesi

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
için bkz. `projects/cppbuilder/README.md`'deki "libgcrypt'in Borland/BCC64'e
bağlanması" bölümü.
