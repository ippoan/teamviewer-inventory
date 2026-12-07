# Parses every .ps1 under agent/ with the PowerShell parser (does not run them). Also checks that
# they are ASCII only, because Windows PowerShell 5.1 reads BOM-less files as the ANSI code page.
$ErrorActionPreference = 'Stop'
$root = Join-Path $PSScriptRoot '..'
$bad = 0
foreach ($f in Get-ChildItem -LiteralPath $root -Recurse -Filter '*.ps1') {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
    foreach ($e in $errors) {
        Write-Output ("{0}:{1}: {2}" -f $f.FullName, $e.Extent.StartLineNumber, $e.Message)
        $bad++
    }
    foreach ($b in [System.IO.File]::ReadAllBytes($f.FullName)) {
        if ($b -gt 127) { Write-Output ("{0}: non-ASCII byte" -f $f.FullName); $bad++; break }
    }
}
if ($bad -gt 0) { exit 1 }
Write-Output 'all .ps1 files parse'
