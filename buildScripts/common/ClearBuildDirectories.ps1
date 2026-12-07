<#
.SYNOPSIS
    Proje çıktılarını temizler ve varsayılan olarak üçüncü taraf derlemelerini korur.

.DESCRIPTION
    Günlük geliştirmede genellikle HashCryptoLib kaynakları değişir. Bu durumda
    uygulama ve SDK çıktılarını temizlemek yeterlidir. Üçüncü taraf kütüphanelerin
    .lib veya .a dosyalarını ve ara çıktılarını korumak sonraki derlemeyi hızlandırır.

    MSVC tarafında OpenSSL'in hazır libcrypto.lib çıktısı silinirse Configure
    Perl ile yeniden çalışır. Ardından NMAKE, OpenSSL kaynaklarını yeniden derler.
    Dört platform ve yapılandırma birleşimi için bu işlem ayrı ayrı yapılır.
    Crypto++ da çok sayıda kaynak dosyası içerdiği için temiz derlemesi zaman alır.
    Lua ve libssh2'nin .lib, .pdb ve .idb dosyaları All çözümünde uygulamalarla
    aynı dizindedir. Bu dizinde uygulama ve SDK çıktılarını adlarına göre seçerek
    temizleriz. Lua ve libssh2'nin kendi proje dizinlerindeki ara çıktıları da kalır.

    C++Builder'da her proje kendi build dizinine yazar. Varsayılan temizlik
    OpenSslBuilder, CryptoPPBuilder, Libssh2Builder, Lua547Builder ve
    LuaSolBuilder'ın build dizinlerini korur. Uygulama ve SDK projelerinin build
    dizinleri grup dosyasından bulunur ve temizlenir.

    Üçüncü taraf kaynağı, derleyici araç seti veya kütüphane derleme seçenekleri
    değiştiğinde bağımlılıkları da temizlemek için -IncludeDependencies kullan.
    Yalnızca OpenSSL'i yeniden üretmek istediğinde -IncludeOpenSsl kullan.
    -WhatIf, seçilen temizliğin hedeflerini silmeden listeler.

.EXAMPLE
    ClearAll.bat
    Günlük temizlik. Üçüncü taraf derleme çıktıları korunur.

.EXAMPLE
    ClearAll.bat -IncludeOpenSsl -WhatIf
    Proje çıktılarıyla birlikte OpenSSL çıktılarının temizliğini önizler.

.EXAMPLE
    ClearAll.bat -IncludeDependencies
    Proje çıktılarını ve üçüncü taraf derleme çıktılarını birlikte temizler.
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$CppBuilder, [switch]$IncludeOpenSsl, [switch]$IncludeDependencies)

$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).ProviderPath
$repoPrefix = $repo.TrimEnd('\') + '\'
if (-not (Test-Path -LiteralPath (Join-Path $repo 'projects\msvc\All\All.sln') -PathType Leaf)) {
    throw "All.sln could not be found under $repo."
}

$projectRoots = @(
    foreach ($project in 'AppBuilder', 'AppRunner', 'DllBuilder', 'DllRunner', 'LibBuilder', 'LibRunner') {
        "projects\msvc\$project"
        "projects\msvc\$project\$project"
    }
    if ($IncludeDependencies) {
        'projects\msvc\All'
        '3rdParty\scripts\lua547'
        '3rdParty\scripts\lua547\Lua547'
        '3rdParty\libssh21111'
        '3rdParty\libssh21111\Ssh2'
    }
    if ($IncludeDependencies -or $IncludeOpenSsl) {
        '3rdParty\openssl402'
    }
)

# Lua547 and Ssh2 share the solution output folders with the application projects.
$sharedOutputDirectories = @()
if (-not $IncludeDependencies -and -not $CppBuilder) {
    $sharedOutputDirectories = @(
        foreach ($platform in '', 'x64\', 'Win32\') {
            foreach ($configuration in 'Debug', 'Release') {
                "projects\msvc\All\$platform$configuration"
            }
        }
    )
}
$applicationOutputs = '^(AppBuilder|AppRunner|DllBuilder|DllRunner|LibBuilder|LibRunner|CryptoAPI|CryptoAPI_static)\.(exe|dll|lib|exp|pdb|idb|ilk|iobj|ipdb|map|manifest|exe\.manifest|dll\.manifest)$'

$directories = @(
    $sharedOutputDirectories
    foreach ($root in $projectRoots) {
        foreach ($folder in 'Debug', 'Release', 'x64', 'Win32') {
            Join-Path $root $folder
        }
    }
    foreach ($platform in 'x64', 'Win32') {
        if ($IncludeDependencies) {
            foreach ($folder in 'cryptlib', 'Output', 'DLL_Output') {
                "3rdParty\cryptopp890\$platform\$folder"
            }
        }
        if ($IncludeDependencies -or $IncludeOpenSsl) {
            "3rdParty\openssl402\_libs\$platform"
        }
    }
    if ($IncludeDependencies -or $IncludeOpenSsl) {
        foreach ($folder in 'win32d', 'win32', 'x64d', 'x64') {
            "3rdParty\openssl402\_install\$folder"
        }
    }
)

if ($CppBuilder) {
    $cppRoot = Join-Path $repo 'projects\cppbuilder'
    $groupPath = Join-Path $cppRoot 'All\All.groupproj'
    [xml]$group = Get-Content -LiteralPath $groupPath -Raw -ErrorAction Stop
    $preservedBuilds = @()
    if (-not $IncludeDependencies) {
        $preservedBuilds = @('CryptoPPBuilder', 'Libssh2Builder', 'Lua547Builder', 'LuaSolBuilder')
        if (-not $IncludeOpenSsl) {
            $preservedBuilds += 'OpenSslBuilder'
        }
    }
    $directories = @(
        foreach ($project in $group.Project.ItemGroup.Projects) {
            if ($project.Include -notmatch '^\.\.\\([^\\]+)\\[^\\]+\.cbproj$') {
                throw "Unexpected C++Builder project path: $($project.Include)"
            }
            $projectName = $Matches[1]
            if ($projectName -notin $preservedBuilds) {
                Join-Path "projects\cppbuilder\$projectName" 'build'
            }
        }
    )
}

if (-not $CppBuilder -and -not $WhatIfPreference) {
    & (Join-Path $PSScriptRoot 'StopOrphanedCompilers.ps1')
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not check or stop orphaned compiler processes.'
    }
}

if (-not $IncludeDependencies) {
    Write-Host 'Crypto++, Lua and libssh2 outputs preserved. Use -IncludeDependencies for a full cleanup.'
}

if (-not $IncludeDependencies -and -not $IncludeOpenSsl) {
    Write-Host 'OpenSSL libraries preserved. Use -IncludeOpenSsl to remove only the OpenSSL cache as well.'
}

$failed = $false
$removed = 0
$removedFiles = 0
foreach ($relative in $directories) {
    try {
        $target = [IO.Path]::GetFullPath((Join-Path $repo $relative))
        if (-not $target.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Path is outside the repository: $target"
        }
        if (-not (Test-Path -LiteralPath $target -PathType Container)) {
            continue
        }

        # Check the target and every ancestor below the repository before deleting.
        $current = $target
        while ($current -ne $repo) {
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Path passes through a link or junction: $current"
            }
            $current = Split-Path -LiteralPath $current
        }
        $link = Get-ChildItem -LiteralPath $target -Force -Recurse -Attributes ReparsePoint -ErrorAction Stop |
            Select-Object -First 1
        if ($link) {
            throw "Directory contains a link or junction: $($link.FullName)"
        }
        if ($relative -in $sharedOutputDirectories) {
            foreach ($file in (Get-ChildItem -LiteralPath $target -File -Force -ErrorAction Stop)) {
                if ($file.Name -match $applicationOutputs -and $PSCmdlet.ShouldProcess($file.FullName, 'Remove application build file')) {
                    Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop
                    Write-Host "Removed: $relative\$($file.Name)" -ForegroundColor Green
                    $removedFiles++
                }
            }
            continue
        }
        if ($PSCmdlet.ShouldProcess($target, 'Remove build directory')) {
            Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
            Write-Host "Removed: $relative" -ForegroundColor Green
            $removed++
        }
    } catch {
        Write-Host "FAIL: $relative - $_" -ForegroundColor Red
        $failed = $true
    }
}
Write-Host "Directories removed: $removed"
Write-Host "Application files removed from shared output directories: $removedFiles"
if ($failed) { exit 1 }
