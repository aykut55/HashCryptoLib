// Statik kütüphanenin kendi başına bir giriş noktasına ihtiyacı yok; PythonScriptEngine.cpp
// PythonScriptBuilder.cbproj'un ItemGroup'unda referans veriliyor (../../../src/Scripts/PythonScript).
// Bu dosya LibRunner'dan BİLEREK ayrı bir proje: aynı sol2/LuaBridge2.10/ChaiScript'teki "ağır
// şablon + debug bilgisi" sorunu burada da var (debug bilgili .o ~34.5MB, Borland'ın tlib64
// arşivleyicisinin kendi boyut sınırını aşıyor). Bu proje her configte HER ZAMAN
// BCC_OptimizeForSpeed ile derler, debug bilgisi hiç üretmez.
