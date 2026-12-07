param([switch]$CppBuilder)

$rows = @(
    @{ Number = 1; Label = 'x64 Debug ve Release'; Configurations = @(3, 4) }
    @{ Number = 2; Label = 'x86 Debug ve Release'; Configurations = @(5, 6) }
    @{ Number = 3; Label = 'x64 Debug'; Configurations = @(3) }
    @{ Number = 4; Label = 'x64 Release'; Configurations = @(4) }
    @{ Number = 5; Label = 'x86 Debug'; Configurations = @(5) }
    @{ Number = 6; Label = 'x86 Release'; Configurations = @(6) }
)

$selected = @(3, 4, 5, 6)
if ($env:selection -ne '0') {
    $selected = $rows[[int]$env:selection - 1].Configurations
}
$title = 'MSVC - All.sln'
if ($CppBuilder) {
    $title = 'C++Builder - All.groupproj'
    $rows = @(
        @{ Number = 1; Label = 'Win64 Debug'; Configurations = @(1) }
        @{ Number = 2; Label = 'Win64 Release'; Configurations = @(2) }
        @{ Number = 0; Label = 'Win64 Debug ve Release'; Configurations = @(1, 2) }
    )
    $selected = @(1, 2)
    if ($env:selection -ne '0') {
        $selected = @([int]$env:selection)
    }
}

$statusByConfiguration = @{}
$startedAt = @{}
$finishedAt = @{}
foreach ($number in $selected) {
    $statusByConfiguration[$rows[$number - 1].Label] = 'Bekliyor'
}

$colors = @{
    '-'             = 'DarkGray'
    'Bekliyor'       = 'Gray'
    'Derleniyor...'  = 'Yellow'
    'PASS'          = 'Green'
    'FAIL'          = 'Red'
}
$console = $Host.UI.RawUI
$console.WindowTitle = "$title - Derleme Durumu"
Clear-Host
Write-Host $title
Write-Host ''
Write-Host ('{0,2} | {1,-23} | {2,-14} | {3}' -f 'No', 'Yapilandirma', 'Durum', 'Sure')
Write-Host '---+-------------------------+----------------+----------'
$displayRows = $rows | Sort-Object Number
foreach ($row in $displayRows) {
    Write-Host ('{0,2} | {1,-23} | ' -f $row.Number, $row.Label) -NoNewline
    $row.StatusPosition = $console.CursorPosition
    Write-Host ('{0,-14} | {1,-8}' -f '-', '-')
    $durationPosition = $row.StatusPosition
    $durationPosition.X += 17
    $row.DurationPosition = $durationPosition
    $row.DisplayedStatus = '-'
    $row.DisplayedDuration = '-'
}
Write-Host ''
Write-Host "Log: $env:buildLog"

$previous = $null
$previousSecond = $null

do {
    $snapshot = Get-Content -LiteralPath $env:buildDashboardState -Raw -ErrorAction SilentlyContinue
    $now = (Get-Date).TimeOfDay
    $second = [math]::Floor($now.TotalSeconds)
    if ($null -eq $snapshot -or ($snapshot -eq $previous -and $second -eq $previousSecond)) {
        Start-Sleep -Milliseconds 300
        continue
    }
    $previous = $snapshot
    $previousSecond = $second
    $complete = $false

    # The producer appends one complete line per state change.
    foreach ($line in ($snapshot -split '\r?\n')) {
        if ($line -eq 'DONE') {
            $complete = $true
        } elseif ($line -match '^((?:x64|x86|Win64) (?:Debug|Release)) (RUNNING|PASS|FAIL) (.+)$') {
            $configuration = $Matches[1]
            $state = $Matches[2]
            $timestamp = [TimeSpan]::Parse($Matches[3].Trim().Replace(',', '.'), [Globalization.CultureInfo]::InvariantCulture)
            $statusByConfiguration[$configuration] = $state.Replace('RUNNING', 'Derleniyor...')
            if ($state -eq 'RUNNING') {
                $startedAt[$configuration] = $timestamp
            } else {
                $finishedAt[$configuration] = $timestamp
            }
        }
    }

    foreach ($row in $displayRows) {
        $states = @(
            foreach ($number in $row.Configurations) {
                $statusByConfiguration[$rows[$number - 1].Label]
            }
        )
        $status = '-'
        if ($states -notcontains $null) {
            if ($states -contains 'Derleniyor...') {
                $status = 'Derleniyor...'
            } elseif ($states -contains 'Bekliyor') {
                $status = 'Bekliyor'
            } elseif ($states -contains 'FAIL') {
                $status = 'FAIL'
            } else {
                $status = 'PASS'
            }
        }

        $elapsedText = '-'
        $first = $rows[$row.Configurations[0] - 1].Label
        if ($status -ne '-' -and $startedAt.ContainsKey($first)) {
            $end = $now
            if ($status -in 'PASS', 'FAIL') {
                $last = $rows[$row.Configurations[-1] - 1].Label
                $end = $finishedAt[$last]
            }
            $elapsed = $end - $startedAt[$first]
            if ($elapsed -lt [TimeSpan]::Zero) {
                $elapsed += [TimeSpan]::FromDays(1)
            }
            $elapsedText = $elapsed.ToString('hh\:mm\:ss')
        }
        if ($status -ne $row.DisplayedStatus) {
            $statusText = '{0,-14}' -f $status
            $statusCells = $console.NewBufferCellArray([string[]]@($statusText), [ConsoleColor]$colors[$status], $console.BackgroundColor)
            $console.SetBufferContents($row.StatusPosition, $statusCells)
            $row.DisplayedStatus = $status
        }
        if ($elapsedText -ne $row.DisplayedDuration) {
            $durationText = '{0,-8}' -f $elapsedText
            $durationCells = $console.NewBufferCellArray([string[]]@($durationText), $console.ForegroundColor, $console.BackgroundColor)
            $console.SetBufferContents($row.DurationPosition, $durationCells)
            $row.DisplayedDuration = $elapsedText
        }
    }
} until ($complete)

Remove-Item -LiteralPath $env:buildDashboardState -ErrorAction SilentlyContinue
Write-Host ''
[void](Read-Host 'Pencereyi kapatmak icin Enter')
