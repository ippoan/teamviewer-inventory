# TeamViewer Inventory - one-time installer. Run as Administrator:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
#
# Needs signing-pub.xml next to this file (written by scripts/setup-secrets.sh). Without it the
# install stops: the launcher would have no key to verify the agent with.
#
# What it does:
#   1. C:\ProgramData\TeamViewerInventory: owner = Administrators, inheritance off, only SYSTEM and
#      Administrators have Full Control (also when the folder already existed - a normal user could
#      have created it first to own it). Existing contents get the same ACL.
#   2. Writes launcher.ps1 with the public key embedded. LOCAL SERVICE may only read it.
#   3. state\ (LOCAL SERVICE may modify) with last_version = 0 when missing or invalid.
#   4. Scheduled task: at logon of any user, run as LOCAL SERVICE, time limit 1 minute.
#
# Keep this file ASCII only.

#Requires -Version 5.1
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$TaskName = 'TeamViewerInventory'
$Root = Join-Path $env:ProgramData 'TeamViewerInventory'
$StateDir = Join-Path $Root 'state'
$LauncherPath = Join-Path $Root 'launcher.ps1'

$SidSystem = '*S-1-5-18'
$SidAdmins = '*S-1-5-32-544'
$SidLocalService = '*S-1-5-19'

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as Administrator.'
    }
}

function Invoke-Icacls {
    param([string[]]$Arguments)
    & icacls.exe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw ('icacls failed: ' + ($Arguments -join ' ')) }
}

function Test-ReparsePoint {
    param([string]$Path)
    $attr = [System.IO.File]::GetAttributes($Path)
    return (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

# Remove a junction / symlink itself (never what it points to).
function Remove-Link {
    param([string]$Path)
    $attr = [System.IO.File]::GetAttributes($Path)
    if (($attr -band [System.IO.FileAttributes]::Directory) -ne 0) {
        [System.IO.Directory]::Delete($Path, $false)
    } else {
        [System.IO.File]::Delete($Path)
    }
}

function Remove-LinksIn {
    param([string]$Dir)
    if (-not [System.IO.Directory]::Exists($Dir)) { return }
    foreach ($entry in [System.IO.Directory]::GetFileSystemEntries($Dir)) {
        if (Test-ReparsePoint $entry) { Remove-Link $entry }
    }
}

function Get-PublicKeyXml {
    $path = Join-Path $PSScriptRoot 'signing-pub.xml'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw 'Signing public key is not configured (signing-pub.xml is missing). Run scripts/setup-secrets.sh first.'
    }
    $xml = ([System.IO.File]::ReadAllText($path)).Trim()
    if ($xml -notmatch '^<RSAKeyValue><Modulus>[A-Za-z0-9+/=]+</Modulus><Exponent>[A-Za-z0-9+/=]+</Exponent></RSAKeyValue>$') {
        throw 'Signing public key is not configured (signing-pub.xml is not an RSAKeyValue).'
    }
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
    try {
        $rsa.PersistKeyInCsp = $false
        $rsa.FromXmlString($xml)
        if ($rsa.KeySize -lt 3072) { throw 'Signing public key must be RSA 3072 or larger.' }
    } finally { $rsa.Dispose() }
    return $xml
}

function Protect-Root {
    if ([System.IO.Directory]::Exists($Root) -and (Test-ReparsePoint $Root)) {
        Remove-Link $Root
    }
    if (-not [System.IO.Directory]::Exists($Root)) {
        [void][System.IO.Directory]::CreateDirectory($Root)
    }
    # The folder itself first, so nobody else can add entries while we clean up.
    Invoke-Icacls @($Root, '/setowner', $SidAdmins, '/C', '/Q')
    Invoke-Icacls @($Root, '/reset', '/C', '/Q')
    Invoke-Icacls @($Root, '/inheritance:r', '/grant:r', "${SidSystem}:(OI)(CI)F", "${SidAdmins}:(OI)(CI)F", '/C', '/Q')

    Remove-LinksIn $Root
    Remove-LinksIn $StateDir

    if ([System.IO.Directory]::GetFileSystemEntries($Root).Count -gt 0) {
        $children = Join-Path $Root '*'
        Invoke-Icacls @($children, '/setowner', $SidAdmins, '/T', '/C', '/Q')
        Invoke-Icacls @($children, '/reset', '/T', '/C', '/Q')
    }
    # LOCAL SERVICE: read this folder (no inheritance).
    Invoke-Icacls @($Root, '/grant', "${SidLocalService}:(RX)", '/C', '/Q')
}

function Install-Launcher {
    param([string]$PublicKeyXml)
    $template = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot 'launcher.ps1'))
    if (-not $template.Contains("'__SIGNING_PUB_XML__'")) { throw 'launcher.ps1 template has no key placeholder.' }
    $launcher = $template.Replace("'__SIGNING_PUB_XML__'", "'" + $PublicKeyXml + "'")
    [System.IO.File]::WriteAllText($LauncherPath, $launcher, (New-Object System.Text.UTF8Encoding($true)))
    Invoke-Icacls @($LauncherPath, '/grant', "${SidLocalService}:(R)", '/C', '/Q')
}

function Install-State {
    if (-not [System.IO.Directory]::Exists($StateDir)) {
        [void][System.IO.Directory]::CreateDirectory($StateDir)
    }
    Invoke-Icacls @($StateDir, '/grant', "${SidLocalService}:(OI)(CI)M", '/C', '/Q')
    $last = Join-Path $StateDir 'last_version'
    $keep = $false
    if (Test-Path -LiteralPath $last -PathType Leaf) {
        $keep = (([System.IO.File]::ReadAllText($last)).Trim() -match '^\d{1,9}$')
    }
    if (-not $keep) { [System.IO.File]::WriteAllText($last, '0') }
}

function Register-LauncherTask {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $existing) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false }

    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $LauncherPath + '"')
    $trigger = New-ScheduledTaskTrigger -AtLogOn
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\LOCAL SERVICE' -LogonType ServiceAccount -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 1) `
        -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal `
        -Settings $settings -Description 'Reports the TeamViewer version to the inventory Worker.' | Out-Null
}

Assert-Admin
$pub = Get-PublicKeyXml
Protect-Root
Install-Launcher -PublicKeyXml $pub
Install-State
Register-LauncherTask
Write-Output "Installed. Task '$TaskName' runs $LauncherPath at every logon as LOCAL SERVICE."
