[CmdletBinding(SupportsShouldProcess)]
param([switch]$CppBuilder)

$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).ProviderPath
$repoPrefix = $repo.TrimEnd('\') + '\'
$found = 0
$failed = $false

$processFilter = "Name = 'cl.exe'"
$cppProjectPrefix = $repoPrefix + 'projects\cppbuilder\'
if ($CppBuilder) {
    $processFilter = "Name = 'bcc64.exe' OR Name = 'ilink64.exe' OR Name = 'tlib64.exe'"
}

foreach ($compiler in (Get-CimInstance Win32_Process -Filter $processFilter -ErrorAction Stop)) {
    if ($CppBuilder) {
        $parent = Get-CimInstance Win32_Process -Filter "ProcessId = $($compiler.ParentProcessId)" -ErrorAction Stop
        if ($parent -and $parent.CreationDate -le $compiler.CreationDate) {
            continue
        }

        # C++Builder tools can carry an absolute project path in their arguments or response file.
        $arguments = [string]$compiler.CommandLine
        foreach ($argument in [regex]::Matches($arguments, '@(?:"([^"]+\.rsp)"|([^\s"]+\.rsp))', 'IgnoreCase')) {
            $responsePath = if ($argument.Groups[1].Success) { $argument.Groups[1].Value } else { $argument.Groups[2].Value }
            if ([IO.Path]::IsPathRooted($responsePath)) {
                $arguments += ' ' + (Get-Content -LiteralPath $responsePath -Raw -ErrorAction SilentlyContinue)
            }
        }
        if ($arguments.IndexOf($cppProjectPrefix, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
            continue
        }
        $logDirectory = $cppProjectPrefix
    } else {
        $tracker = Get-CimInstance Win32_Process -Filter "ProcessId = $($compiler.ParentProcessId)" -ErrorAction Stop
        if ($tracker.Name -ne 'Tracker.exe' -or $tracker.CreationDate -gt $compiler.CreationDate) {
            continue
        }
        $buildParent = Get-CimInstance Win32_Process -Filter "ProcessId = $($tracker.ParentProcessId)" -ErrorAction Stop
        if ($buildParent -and $buildParent.CreationDate -le $tracker.CreationDate) {
            continue
        }

        # Tracker's /i argument identifies the absolute directory of the build logs.
        if ($tracker.CommandLine -notmatch '@(?:"([^"]+\.tmp)"|([^\s]+\.tmp))') {
            continue
        }
        $trackerResponse = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
        $trackerOptions = Get-Content -LiteralPath $trackerResponse -Raw -ErrorAction SilentlyContinue
        if ($trackerOptions -notmatch '(?:^|\s)/i\s+(?:"([^"]+)"|(\S+))') {
            continue
        }
        $logDirectory = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
        if (-not $logDirectory.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
    }

    try {
        $process = Get-Process -Id $compiler.ProcessId -ErrorAction Stop
        if ($process.ProcessName -ne [IO.Path]::GetFileNameWithoutExtension($compiler.Name) -or [math]::Abs(($process.StartTime - $compiler.CreationDate).TotalSeconds) -gt 1) {
            continue
        }
        $found++
        if ($PSCmdlet.ShouldProcess("$($compiler.Name) PID $($process.Id) ($logDirectory)", 'Stop orphaned build process')) {
            Stop-Process -InputObject $process -ErrorAction Stop
            if (-not $process.WaitForExit(5000)) {
                throw "Compiler PID $($process.Id) did not exit."
            }
            Write-Host "Stopped $($compiler.Name) PID $($process.Id)." -ForegroundColor Green
        }
    } catch {
        Write-Host "FAIL: $($compiler.Name) PID $($compiler.ProcessId) - $_" -ForegroundColor Red
        $failed = $true
    }
}
if ($found -eq 0) {
    Write-Host 'No orphaned build processes found for this repository.'
}
if ($failed) { exit 1 }
exit 0
