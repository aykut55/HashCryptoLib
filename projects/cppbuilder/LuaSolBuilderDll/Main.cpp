// Statik kütüphanenin kendi başına bir giriş noktasına ihtiyacı yok; LuaScriptEngineSol.cpp
// LuaSolBuilder.cbproj'un ItemGroup'unda referans veriliyor (../../../src/Scripts/LuaScript).
// Bu dosya AYRI bir proje: LuaScriptEngineSol.cpp, sol2'nin agir sablon kaydi yuzunden cok buyuk
// bir .o uretiyor (debug bilgisiyle ~80MB) - Borland'in ilink64'u bunu "Invalid object file"
// hatasiyla reddediyor. Cozum: bu TEK dosyayi (LibRunner'in geri kalanindan AYRI) hic debug
// bilgisi olmadan derlemek - MSVC'nin /bigobj'una (COFF section sayisi limitini kaldirir)
// Borland'da dogrudan bir karsiligi yok, ama debug bilgisini kaldirmak .o boyutunu ~80MB'tan
// ~24MB'a dusuruyor ve ilink64 bunu sorunsuz kabul ediyor. LibRunner.exe kendi debug bilgisini
// (Debug config'inde) korur, sadece bu motorun kendi icine source-level debug yapilamaz.
