<#
02-Fix-Encoding.ps1

Amac: Kapsamdaki tum dosyalari UTF-8 (BOM'suz) karakter kodlamasina
getirmek. Satir sonlarina (CRLF/LF) dokunmaz - bunun icin
01-Fix-LineEndings.ps1'i kullan.

Neden ANSI kod sayfasi tahmini YAPILMIYOR:
  Turkce (Windows-1254), Rusca/Kiril (Windows-1251) ve Bati Avrupa Latin
  (Windows-1252) kod sayfalari ayni yuksek byte araligini (0x80-0xFF)
  BIRBIRINDEN TAMAMEN FARKLI harflere esliyor. Dogru tespit icin gercek bir
  dil/istatistik tabanli charset detector (chardet/uchardet benzeri) gerekir;
  "sistemin varsayilan ANSI kod sayfasini kullan" gibi kaba bir tahmin, Rusca
  bir dosyayi Turkce/Latin kod sayfasiyla okuyup SESSIZCE yanlis karakterlere
  (mojibake) cevirebilir - hata vermez ama veriyi bozar.

  Bu yuzden bu script sadece KESIN olarak tanilanabilen durumlari otomatik
  cevirir (UTF-8 BOM'lu, UTF-16 LE/BE BOM'lu, zaten gecerli UTF-8). Gercek
  UTF-8 olmayan ve BOM'u da olmayan bir dosyaya rastlarsa, TAHMIN YURUTMEDEN
  sadece rapor eder; donusturme islemini atlar. (Bu repodaki dosyalarin
  hepsinin zaten gecerli UTF-8 oldugu daha once `file` komutuyla dogrulandi -
  bu dal pratikte calismayabilir, guvenlik agi olarak var.)

Script nereye tasinirsa tasinsin veya nereden calistirilirsa calistirilsin
calisir: repo root'u sabit bir klasor derinligiyle degil, .gitignore dosyasini
ust dizinlere cikarak bularak tespit eder.

Kullanim:
    powershell -File 02-Fix-Encoding.ps1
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

$IncludeRoots    = @('src', 'projects', 'buildScripts')
$ExcludeDirNames = @('3rdParty', 'build', 'Build', 'Debug', 'Release', 'Win32', 'Win64', '.git', '.vs', 'bin', 'obj', '__history', '__recovery')
$Extensions      = @('.cpp', '.h', '.hpp', '.c', '.cc', '.inl', '.md', '.txt', '.ps1', '.py', '.cmd', '.bat')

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
    $files += Get-ChildItem -Path $RepoRoot -File | Where-Object {
        $Extensions -contains $_.Extension.ToLower()
    }
    return $files
}

$utf8NoBom  = New-Object System.Text.UTF8Encoding($false)
$strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)   # throwOnInvalidBytes = true

$targets = Get-TargetFiles
Write-Host "Taranan dosya sayisi: $($targets.Count)"
Write-Host ""

$changed = 0
$skippedUnknown = @()

foreach ($file in $targets) {
    $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
    if ($bytes.Length -eq 0) { continue }

    $relative = $file.FullName.Substring($RepoRoot.Length + 1)
    $text = $null
    $needsRewrite = $false

    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        # UTF-8 BOM'lu -> icerik zaten UTF-8, sadece BOM'u at
        $text = [System.Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3)
        $needsRewrite = $true
    }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        # UTF-16 LE BOM -> kesin taniliyor, guvenle UTF-8'e cevir
        $text = [System.Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
        $needsRewrite = $true
    }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
        # UTF-16 BE BOM -> kesin taniliyor, guvenle UTF-8'e cevir
        $text = [System.Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2)
        $needsRewrite = $true
    }
    else {
        # BOM yok: gecerli UTF-8 mi diye kesin kontrol et (Turkce/Rusca/Latin
        # Unicode karakterleri UTF-8 icinde sorunsuz temsil edilir, bu kontrol
        # dilden bagimsizdir)
        try {
            $text = $strictUtf8.GetString($bytes)
            $needsRewrite = $false   # zaten dogru UTF-8, dokunma
        }
        catch {
            # Gercekten UTF-8 degil. Hangi ANSI kod sayfasi oldugunu TAHMIN
            # ETMEDEN atla - yanlis tahmin Rusca/Turkce karakterleri sessizce
            # bozabilir. Hata FIRLATMAZ, sadece raporlar.
            $skippedUnknown += $relative
            continue
        }
    }

    if ($needsRewrite) {
        [System.IO.File]::WriteAllText($file.FullName, $text, $utf8NoBom)
        Write-Host "Donusturuldu (UTF-8 BOM'suz): $relative"
        $changed++
    }
}

Write-Host ""
Write-Host "Toplam donusturulen dosya: $changed / $($targets.Count)"

if ($skippedUnknown.Count -gt 0) {
    Write-Host ""
    Write-Host "UYARI: Asagidaki dosyalar gecerli UTF-8 degil ve hangi ANSI kod sayfasinda oldugu otomatik tespit edilemedi - DOKUNULMADI, manuel kontrol gerekiyor:"
    foreach ($f in $skippedUnknown) { Write-Host "  - $f" }
}
