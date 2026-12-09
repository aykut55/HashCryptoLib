<#
.SYNOPSIS
    git'in .gitignore'a gore "ignored" isaretledigi TUM build/IDE ciktilarini
    siler - takip edilen (tracked) hicbir dosyaya dokunmaz.

.DESCRIPTION
    ClearBuildDirectories.ps1 (ClearAll.bat) sadece bilinen uygulama adlarina
    ait ciktilari (exe/dll/lib/pdb) secerek siler ve paylasimli 'All'
    klasorundeki log/.vs/.user gibi dosyalara dokunmaz - Lua/libssh2
    ciktilarini korumak icin bilerek boyle tasarlandi. Bu script onun yerine
    gecmez; MSVC ve Borland ile tekrar tekrar derleme sonucu biriken HER TURLU
    build/IDE artigini (klasor+dosya) tek seferde temizlemek icin kullanilir.

    Guvenlik: git clean -X SADECE .gitignore'da eslesen (ignored) yollari
    hedefler; tracked (git'e eklenmis) hicbir dosyaya asla dokunmaz. .claude/
    ve 3rdParty/ varsayilan olarak kapsam disinda tutulur - 3rdParty'nin
    OpenSSL/Crypto++/Botan/Lua/libssh2 derleme onbellekleri yeniden uretmesi
    uzun surer, bilerek korunur.

    MSVC'de bu bagimlilik onbellekleri zaten 3rdParty/ altinda yasadigi icin
    varsayilan kapsam (3rdParty haric) onlari otomatik korur. Ama C++Builder
    tarafinda her bagimlilik bir "wrapper" proje olarak projects/cppbuilder/
    icinde kendi build/ klasorune yazar (OpenSslBuilder, CryptoPPBuilder,
    Libssh2Builder, Lua547Builder, LuaSolBuilder) - bu yuzden -CppBuilder
    modunda bu 5 proje, ClearAll.bat ile AYNI isim listesiyle varsayilan
    olarak korunur; -IncludeDependencies onlari da kapsama dahil eder.

.PARAMETER CppBuilder
    projects/msvc yerine projects/cppbuilder (Borland) agacini hedefler.
    Belirtilmezse varsayilan MSVC'dir. src/ ve buildScripts/ her iki modda da
    ortak kapsamda kalir (toolchain'e ozel degiller).

.PARAMETER IncludeDependencies
    3rdParty/ altindaki (OpenSSL/Crypto++/Botan/Lua/libssh2) derleme
    ciktilarini da kapsama dahil eder. -CppBuilder ile birlikte kullanilirsa,
    projects/cppbuilder altindaki OpenSslBuilder/CryptoPPBuilder/
    Libssh2Builder/Lua547Builder/LuaSolBuilder build/ klasorlerini de dahil
    eder. Bir sonraki derleme bu bagimliliklari sifirdan derleyecegi icin
    uzun surer.

.PARAMETER WhatIf
    Silmeden, silinecek hedefleri listeler.

.EXAMPLE
    ClearAllBuildJunk.bat -WhatIf
    projects/msvc, src/, buildScripts/ altinda ne silinecegini onceden
    gosterir.

.EXAMPLE
    ClearAllBuildJunk.bat
    projects/msvc, src/, buildScripts/ altindaki tum build/IDE ciktilarini
    siler.

.EXAMPLE
    ClearAllBuildJunk.bat -CppBuilder
    projects/cppbuilder, src/, buildScripts/ altindaki tum build/IDE
    ciktilarini siler.

.EXAMPLE
    ClearAllBuildJunk.bat -IncludeDependencies
    3rdParty/ dahil her seyi siler (OpenSSL/Crypto++ bir sonraki derlemede
    sifirdan derlenir).
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$CppBuilder, [switch]$IncludeDependencies)

$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).ProviderPath

# ClearAll.bat'in cppbuilder tarafinda korudugu ayni bagimlilik-wrapper listesi.
$preservedCppBuilderProjects = @('OpenSslBuilder', 'CryptoPPBuilder', 'Libssh2Builder', 'Lua547Builder', 'LuaSolBuilder')

if ($CppBuilder -and -not $IncludeDependencies) {
    $cppBuilderRoot = Join-Path $repo 'projects/cppbuilder'
    $includedProjects = Get-ChildItem -LiteralPath $cppBuilderRoot -Directory |
        Where-Object { (Test-Path -LiteralPath (Join-Path $_.FullName "$($_.Name).cbproj")) -and ($_.Name -notin $preservedCppBuilderProjects) } |
        ForEach-Object { "projects/cppbuilder/$($_.Name)" }
    $scopes = @('src', 'projects/cppbuilder/All') + $includedProjects + @('buildScripts')
    Write-Host "Korunan bagimlilik projeleri (build/ silinmiyor): $($preservedCppBuilderProjects -join ', ')"
} else {
    $toolchainProjectRoot = if ($CppBuilder) { 'projects/cppbuilder' } else { 'projects/msvc' }
    $scopes = @('src', $toolchainProjectRoot, 'buildScripts')
}
if ($IncludeDependencies) { $scopes += '3rdParty' }

Push-Location -LiteralPath $repo
try {
    $gitArgs = @('clean', '-d', '-X')
    if ($WhatIfPreference) { $gitArgs += '-n' } else { $gitArgs += '-f' }
    $gitArgs += '--'
    $gitArgs += $scopes

    Write-Host "Kapsam: $($scopes -join ', ')"
    Write-Host "Calistirilan: git $($gitArgs -join ' ')"
    Write-Host ""

    $output = & git @gitArgs
    $output | ForEach-Object { Write-Host $_ }

    $count = ($output | Where-Object { $_ -match '^(Would remove|Removing) ' }).Count
    Write-Host ""
    if ($WhatIfPreference) {
        Write-Host "Onizlenen hedef sayisi: $count (hicbir sey silinmedi)"
    } else {
        Write-Host "Silinen hedef sayisi: $count"
    }
}
finally {
    Pop-Location
}
