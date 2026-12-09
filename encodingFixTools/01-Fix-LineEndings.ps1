<#
01-Fix-LineEndings.ps1

Amac: Beyond Compare'in gosterdigi "encoding uyusmazligi" probleminin gercek
kok sebebi - bazi dosyalarda satirlarin bir kismi CRLF, bir kismi yalniz LF
ile bitiyor (karisik satir sonu). git core.autocrlf=true karsilastirma
yaparken bunu normalize ettigi icin `git diff`/`git status` bu farki hic
gostermiyor, ama diskteki byte'lar farkli oluyor.

Bu script, kapsamdaki her dosyadaki TUM satir sonlarini tek tip CRLF'e
normalize eder. Dosyanin mevcut karakter kodlamasina (encoding) dokunmaz -
sadece \r\n / \n karisikligini duzeltir. Encoding duzeltmesi icin
02-Fix-Encoding.ps1'i kullan.

Script nereye tasinirsa tasinsin veya nereden calistirilirsa calistirilsin
calisir: repo root'u sabit bir klasor derinligiyle degil, .gitignore dosyasini
ust dizinlere cikarak bularak tespit eder.

Kullanim:
    powershell -File 01-Fix-LineEndings.ps1
#>

function Find-RepoRoot([string]$startPath) {
    $dir = Get-Item -LiteralPath $startPath
    while ($null -ne $dir) {
        if (Test-Path (Join-Path $dir.FullName '.gitignore')) {
            return $dir.FullName
        }
        $dir = $dir.Parent
    }
    throw ".gitignore bulunamadi - repo root tespit edilemedi (baslangic: $startPath)"
}

$RepoRoot = Find-RepoRoot $PSScriptRoot
Write-Host "Repo root: $RepoRoot"

# Sadece proje kaynak dosyalari taranir - 3rdParty (vendor kutuphaneler) ve
# build ciktilari (build/Debug/Release/Win32/Win64) kapsam disi birakilir.
$IncludeRoots    = @('src', 'projects', 'buildScripts')
$ExcludeDirNames = @('3rdParty', 'build', 'Build', 'Debug', 'Release', 'Win32', 'Win64', '.git', '.vs', 'bin', 'obj', '__history', '__recovery')

# Visual Studio proje/solution dosyalari (.vcxproj/.sln/.filters/.groupproj)
# bilerek disaride tutuldu: MSBuild bu XML dosyalarinda encoding/BOM'a karsi
# hassas, yanlis dokunulursa build kirilabilir.
$Extensions = @('.cpp', '.h', '.hpp', '.c', '.cc', '.inl', '.md', '.txt', '.ps1', '.py', '.cmd', '.bat')

function Test-ExcludedPath([string]$path) {
    foreach ($seg in ($path -split '[\\/]')) {
        if ($ExcludeDirNames -contains $seg) { return $true }
    }
    return $false
}

function Get-TargetFiles {
    $files = @()
    foreach ($dir in $IncludeRoots) {
        $full = Join-Path $RepoRoot $dir
        if (Test-Path $full) {
            $files += Get-ChildItem -Path $full -Recurse -File | Where-Object {
                $Extensions -contains $_.Extension.ToLower() -and -not (Test-ExcludedPath $_.FullName)
            }
        }
    }
    # kok dizindeki gevsek dosyalar (alt klasorlere inmeden)
    $files += Get-ChildItem -Path $RepoRoot -File | Where-Object {
        $Extensions -contains $_.Extension.ToLower()
    }
    return $files
}

$targets = Get-TargetFiles
Write-Host "Taranan dosya sayisi: $($targets.Count)"
Write-Host ""

$changed = 0
foreach ($file in $targets) {
    $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
    if ($bytes.Length -eq 0) { continue }

    # Mevcut encoding'i (BOM'lu/BOM'suz UTF-8) koru, sadece satir sonlarina dokun
    $hasBom   = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
    $encoding = New-Object System.Text.UTF8Encoding($hasBom)

    $text = $encoding.GetString($bytes)

    # Once her turlu satir sonunu yalniz LF'e indir, sonra tek tip CRLF'e cikar
    $normalized = $text -replace "`r`n", "`n"
    $normalized = $normalized -replace "`r", "`n"
    $normalized = $normalized -replace "`n", "`r`n"

    if ($normalized -ne $text) {
        [System.IO.File]::WriteAllText($file.FullName, $normalized, $encoding)
        $relative = $file.FullName.Substring($RepoRoot.Length + 1)
        Write-Host "Duzeltildi: $relative"
        $changed++
    }
}

Write-Host ""
Write-Host "Toplam duzeltilen dosya: $changed / $($targets.Count)"
