# Unit tests for the launcher's verification functions. Runs on pwsh (Linux in CI) or Windows
# PowerShell. Does not run the launcher itself (dot-sourcing only loads the functions).
#
#   pwsh -NoProfile -File agent/tests/launcher.tests.ps1 -PublicKeyXmlPath pub.xml `
#        -ScriptPath agent/body.ps1 -SignaturePath sig.bin -Version 7
#
# The key and signature come from scripts/interop-test.sh (a throwaway key made by openssl and a
# signature made by the Worker's src/sign.ts).

param(
    [Parameter(Mandatory = $true)][string]$PublicKeyXmlPath,
    [Parameter(Mandatory = $true)][string]$ScriptPath,
    [Parameter(Mandatory = $true)][string]$SignaturePath,
    [Parameter(Mandatory = $true)][long]$Version
)

$ErrorActionPreference = 'Stop'
. (Join-Path (Join-Path $PSScriptRoot '..') 'launcher.ps1')

$failures = 0
function Check {
    param([string]$Name, [bool]$Condition)
    if ($Condition) { Write-Output "ok   - $Name" } else { Write-Output "FAIL - $Name"; $script:failures++ }
}

$xml = ([System.IO.File]::ReadAllText($PublicKeyXmlPath)).Trim()
$bytes = [System.IO.File]::ReadAllBytes($ScriptPath)
$sig = [System.IO.File]::ReadAllBytes($SignaturePath)

Check 'valid signature passes' (Test-AgentSignature -PublicKeyXml $xml -Version $Version -Script $bytes -Signature $sig)

$tampered = [byte[]]$bytes.Clone()
$tampered[0] = $tampered[0] -bxor 1
Check 'one changed script byte fails' (-not (Test-AgentSignature -PublicKeyXml $xml -Version $Version -Script $tampered -Signature $sig))

$badSig = [byte[]]$sig.Clone()
$badSig[10] = $badSig[10] -bxor 1
Check 'one changed signature byte fails' (-not (Test-AgentSignature -PublicKeyXml $xml -Version $Version -Script $bytes -Signature $badSig))

Check 'same script under another version fails' (-not (Test-AgentSignature -PublicKeyXml $xml -Version ($Version + 1) -Script $bytes -Signature $sig))
Check 'garbage key fails' (-not (Test-AgentSignature -PublicKeyXml '<RSAKeyValue>x</RSAKeyValue>' -Version $Version -Script $bytes -Signature $sig))

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('tvinv-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $p = Join-Path $tmp 'last_version'
    Check 'missing last_version -> null (do not run)' ($null -eq (Read-LastVersion -Path $p))
    Set-Content -LiteralPath $p -Value 'abc' -NoNewline
    Check 'non-integer last_version -> null (do not run)' ($null -eq (Read-LastVersion -Path $p))
    Set-Content -LiteralPath $p -Value '-1' -NoNewline
    Check 'negative last_version -> null (do not run)' ($null -eq (Read-LastVersion -Path $p))
    Set-Content -LiteralPath $p -Value "5`r`n" -NoNewline
    Check 'last_version 5 is read' ((Read-LastVersion -Path $p) -eq 5)

    Check 'older version is refused' (-not (Test-VersionAllowed -Version 4 -LastVersion 5))
    Check 'same version is allowed' (Test-VersionAllowed -Version 5 -LastVersion 5)
    Check 'newer version is allowed' (Test-VersionAllowed -Version 6 -LastVersion 5)
    Check 'unknown last_version is refused' (-not (Test-VersionAllowed -Version 6 -LastVersion $null))
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force
}

if ($failures -gt 0) { Write-Output "$failures failure(s)"; exit 1 }
Write-Output 'all launcher tests passed'
