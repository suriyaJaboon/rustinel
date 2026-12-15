<#
.SYNOPSIS
Copies the DLP settings and policies into the Rustinel data folder.

.DESCRIPTION
Run as SYSTEM or an administrator, for example as an Intune script or a GPO
startup script. It copies dlp.toml and rules\dlp\*.yml from -Source into
-Target. It never reads, writes or deletes dlp.key (each host creates its own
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

    $policyTarget = Join-Path $Target 'rules\dlp'
    New-Item -ItemType Directory -Path $policyTarget -Force | Out-Null

    Copy-Item -LiteralPath $settings -Destination (Join-Path $Target 'dlp.toml') -Force
    foreach ($file in Get-ChildItem -LiteralPath $policies -Filter '*.yml' -File) {
        Copy-Item -LiteralPath $file.FullName -Destination $policyTarget -Force
    }
    Write-Output "DLP files copied to $Target"
    exit 0
}
catch {
    Write-Error $_
    exit 1
}
