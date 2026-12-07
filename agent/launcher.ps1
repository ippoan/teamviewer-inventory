# TeamViewer Inventory - launcher
#
# Installed by install.ps1 to C:\ProgramData\TeamViewerInventory\launcher.ps1 and run by the
# scheduled task at every logon (as NT AUTHORITY\LOCAL SERVICE). This file itself is never
# auto-updated. It fetches the latest agent body from the Worker, verifies its RSA signature
# against the public key embedded below, refuses to go back to an older version, and runs the
# verified bytes in memory. Any failure means: do nothing, write one log line, exit.
#
# Keep this file ASCII only (Windows PowerShell 5.1 reads BOM-less files as the ANSI code page).

Set-StrictMode -Version 2

$script:BaseUrl = 'https://tv-inventory.ippoan.org'
# install.ps1 replaces the placeholder with the contents of agent/signing-pub.xml.
$script:PublicKeyXml = '__SIGNING_PUB_XML__'
# Set in Invoke-Launcher (not at load time, so tests can dot-source this file off Windows).
$script:StateDir = $null
$script:TotalSeconds = 30

function Write-LauncherLog {
    param([string]$Message)
    try {
        if ($null -eq $script:StateDir) { return }
        $log = Join-Path $script:StateDir 'launcher.log'
        foreach ($p in @($log, ($log + '.old'))) {
            # never write through a link (junction / symlink) planted in state\
            if ([System.IO.File]::Exists($p) -or [System.IO.Directory]::Exists($p)) {
                if (([System.IO.File]::GetAttributes($p) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return }
            }
        }
        if ((Test-Path -LiteralPath $log) -and (Get-Item -LiteralPath $log).Length -gt 262144) {
            Move-Item -LiteralPath $log -Destination ($log + '.old') -Force
        }
        $line = '{0} {1}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $Message
        Add-Content -LiteralPath $log -Value $line -Encoding ASCII
    } catch {
        # logging must never break the logon
    }
}

# "tv-inventory-agent\n" + <version> + "\n" + <script bytes>  (must match src/sign.ts)
function Get-SignedMessage {
    param([long]$Version, [byte[]]$Script)
    $head = [System.Text.Encoding]::ASCII.GetBytes("tv-inventory-agent`n$Version`n")
    $msg = New-Object byte[] ($head.Length + $Script.Length)
    [Array]::Copy($head, 0, $msg, 0, $head.Length)
    [Array]::Copy($Script, 0, $msg, $head.Length, $Script.Length)
    return , $msg
}

# RSA 3072+, PKCS#1 v1.5, SHA-256. Returns $true only for a valid signature.
function Test-AgentSignature {
    param([string]$PublicKeyXml, [long]$Version, [byte[]]$Script, [byte[]]$Signature)
    $rsa = $null
    try {
        $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
        # Windows: never persist. Off Windows the property may not be settable; ignore that.
        try { $rsa.PersistKeyInCsp = $false } catch { }
        $rsa.FromXmlString($PublicKeyXml)
        if ($rsa.KeySize -lt 3072) { return $false }
        $msg = Get-SignedMessage -Version $Version -Script $Script
        return [bool]$rsa.VerifyData($msg, 'SHA256', $Signature)
    } catch {
        return $false
    } finally {
        if ($null -ne $rsa) { $rsa.Dispose() }
    }
}

# Returns the last executed version, or $null when the file is missing / unreadable / not an
# integer. $null means "do not run" (fail closed).
function Read-LastVersion {
    param([string]$Path)
    try {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
        $text = ([System.IO.File]::ReadAllText($Path)).Trim()
        if ($text -notmatch '^\d{1,9}$') { return $null }
        return [long]$text
    } catch {
        return $null
    }
}

function Test-VersionAllowed {
    param([long]$Version, $LastVersion)
    if ($null -eq $LastVersion) { return $false }
    return ($Version -ge [long]$LastVersion)
}

function Invoke-Launcher {
    $deadline = (Get-Date).AddSeconds($script:TotalSeconds)
    $script:StateDir = Join-Path $env:ProgramData 'TeamViewerInventory\state'
    $lastPath = Join-Path $script:StateDir 'last_version'

    $last = Read-LastVersion -Path $lastPath
    if ($null -eq $last) { Write-LauncherLog 'last_version missing or invalid; not running'; return }
    if ($script:PublicKeyXml -notmatch '^<RSAKeyValue>') { Write-LauncherLog 'public key not configured; not running'; return }

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $envelope = Invoke-RestMethod -Uri ($script:BaseUrl + '/agent/latest') -Method Get -UseBasicParsing -TimeoutSec 15
    } catch {
        Write-LauncherLog ('fetch failed: ' + $_.Exception.Message)
        return
    }

    try {
        $version = [long]$envelope.version
        $scriptBytes = [Convert]::FromBase64String([string]$envelope.script)
        $sig = [Convert]::FromBase64String([string]$envelope.sig)
    } catch {
        Write-LauncherLog 'malformed envelope; not running'
        return
    }
    if ($version -lt 1) { Write-LauncherLog 'malformed envelope; not running'; return }

    if (-not (Test-AgentSignature -PublicKeyXml $script:PublicKeyXml -Version $version -Script $scriptBytes -Signature $sig)) {
        Write-LauncherLog ("signature check FAILED for version $version; not running")
        return
    }
    if (-not (Test-VersionAllowed -Version $version -LastVersion $last)) {
        Write-LauncherLog ("version $version is older than last_version $last; not running")
        return
    }
    if ($version -gt $last) {
        try {
            [System.IO.File]::WriteAllText($lastPath, [string]$version)
        } catch {
            Write-LauncherLog 'cannot update last_version; not running'
            return
        }
    }

    try {
        # Run the verified bytes directly; nothing is written to disk between verify and run.
        $strict = New-Object System.Text.UTF8Encoding($false, $true)
        $text = $strict.GetString($scriptBytes)
        $block = [ScriptBlock]::Create($text)
        & $block -AgentVersion $version -BaseUrl $script:BaseUrl -Deadline $deadline
    } catch {
        Write-LauncherLog ("agent version $version failed: " + $_.Exception.Message)
    }
}

# Run only when executed (powershell -File); dot-sourcing (tests) just loads the functions.
if ($MyInvocation.InvocationName -ne '.') {
    Invoke-Launcher
}
