# TeamViewer Inventory - agent body
#
# This is the ORIGINAL of the first body to publish. It is not deployed from the repo: publish it
# (or a newer edit) from the Worker's /admin page. The launcher verifies the signature and runs it
# in memory with -AgentVersion / -BaseUrl / -Deadline.
#
# Runs as NT AUTHORITY\LOCAL SERVICE: only reads HKLM and sends one POST. Keep this file ASCII only.

param(
    [long]$AgentVersion,
    [string]$BaseUrl,
    [datetime]$Deadline
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$versionPattern = '^\d{1,3}(\.\d{1,5}){1,3}$'

function Get-TeamViewerVersion {
    foreach ($key in @('HKLM:\SOFTWARE\TeamViewer', 'HKLM:\SOFTWARE\WOW6432Node\TeamViewer')) {
        try {
            $v = [string](Get-ItemProperty -LiteralPath $key -Name Version -ErrorAction Stop).Version
            if ($v -match $versionPattern) { return $v }
        } catch { }
    }
    $uninstallRoots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    foreach ($root in $uninstallRoots) {
        try {
            foreach ($sub in Get-ChildItem -LiteralPath $root -ErrorAction Stop) {
                try {
                    $p = Get-ItemProperty -LiteralPath $sub.PSPath -ErrorAction Stop
                    $names = $p.PSObject.Properties.Name
                    if (($names -contains 'DisplayName') -and ($names -contains 'DisplayVersion') -and
                        ([string]$p.DisplayName -like 'TeamViewer*') -and ([string]$p.DisplayVersion -match $versionPattern)) {
                        return [string]$p.DisplayVersion
                    }
                } catch { }
            }
        } catch { }
    }
    return $null
}

$domainJoined = $false
try { $domainJoined = [bool](Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain } catch { }

$report = [ordered]@{
    name          = [string]$env:COMPUTERNAME
    tv_version    = Get-TeamViewerVersion
    domain_joined = $domainJoined
    agent_version = [long]$AgentVersion
}
$json = $report | ConvertTo-Json -Compress

$remaining = [int][Math]::Floor(($Deadline - (Get-Date)).TotalSeconds)
if ($remaining -lt 1) { return }
$timeout = [Math]::Min($remaining, 10)

Invoke-RestMethod -Uri ($BaseUrl + '/api/report') -Method Post -ContentType 'application/json' `
    -Body ([System.Text.Encoding]::UTF8.GetBytes($json)) -UseBasicParsing -TimeoutSec $timeout | Out-Null
