// Statik kütüphanenin kendi başına bir giriş noktasına ihtiyacı yok; LuaScriptEngineLuaBridgeLegacy.cpp
// LuaBridgeLegacyBuilder.cbproj'un ItemGroup'unda referans veriliyor
// (../../../src/Scripts/LuaScript). Bu dosya AYRI bir proje: LuaBridge 2.10 (Source) ve LuaBridge
// 3.0 (Distribution) ikisi de "#include <LuaBridge/LuaBridge.h>" kullanıyor; her iki include
// dizini AYNI LibRunner projesinin global IncludePath'inde olsaydı bu angle-bracket include
// Legacy dosya için de YANLIŞ (3.0'ın) kopyasını bulurdu (Borland'ın .cbproj'u MSVC'nin
// per-ClCompile AdditionalIncludeDirectories'i gibi dosya-başına include-path override'ı
// desteklemiyor) - bu da LuaBridge210'un kendi iç başlıklarının (LuaHelpers.h/ClassInfo.h/
// Userdata.h/TypeTraits.h) "redefinition" hatasıyla iki kere derlenmesine yol açıyordu. Çözüm:
// bu dosyayı, IncludePath'inde SADECE luaBridge210'un kendi dizini olan ayrı bir projeye taşımak.
