<#
.SYNOPSIS
Mirrors the DLP settings and policies into the Rustinel data folder.

.DESCRIPTION
Run as SYSTEM or an administrator, for example as an Intune script or a GPO
startup script. It copies dlp.toml (overwriting the host's copy) and
rules\dlp\*.yml and *.yaml from -Source into -Target, and removes *.yml and
*.yaml files in -Target\rules\dlp that are not in -Source. It stops with an
error, before copying or deleting anything, when -Source holds no policy. It
touches nothing else. It never reads, writes or deletes dlp.key (each host creates its own
key) and it does not change permissions: the managed folder's inherited ACL is
what lets Rustinel accept the files. Running it again with the same input
leaves the same result.
#>
[CmdletBinding()]
param(
    [string]$Source = (Join-Path $PSScriptRoot '..\examples'),
    [string]$Target = 'C:\ProgramData\Rustinel'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $settings = Join-Path $Source 'dlp.toml'
    $policies = Join-Path $Source 'rules\dlp'
    if (-not (Test-Path -LiteralPath $settings -PathType Leaf)) {
        throw "Missing $settings"
    }
    if (-not (Test-Path -LiteralPath $policies -PathType Container)) {
        throw "Missing $policies"
    }

    # The loader reads both extensions. Match them by extension, not by a
    # -Filter wildcard, which can also match longer extensions.
    $isPolicy = { $_.Extension -ieq '.yml' -or $_.Extension -ieq '.yaml' }
    $sourceFiles = @(Get-ChildItem -LiteralPath $policies -File | Where-Object $isPolicy)
    if ($sourceFiles.Count -eq 0) {
        # An empty source would otherwise wipe every policy on the host.
        throw "No policy (*.yml or *.yaml) in $policies"
    }

    $policyTarget = Join-Path $Target 'rules\dlp'
    New-Item -ItemType Directory -Path $policyTarget -Force | Out-Null

    Copy-Item -LiteralPath $settings -Destination (Join-Path $Target 'dlp.toml') -Force
    $wanted = @()
    foreach ($file in $sourceFiles) {
        Copy-Item -LiteralPath $file.FullName -Destination $policyTarget -Force
        $wanted += $file.Name
    }
    foreach ($stale in @(Get-ChildItem -LiteralPath $policyTarget -File | Where-Object $isPolicy)) {
        if ($wanted -notcontains $stale.Name) {
            Remove-Item -LiteralPath $stale.FullName -Force
        }
    }
    Write-Output "DLP files copied to $Target"
    exit 0
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
