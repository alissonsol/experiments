#!/usr/bin/env pwsh
<#PSScriptInfo
.VERSION 2026.12.15
.GUID 4240408c-a442-4f00-b565-a68a3ad1f9cd
.AUTHOR Alisson Sol et al.
.COPYRIGHT (c) 2026 by Alisson Sol et al.
.TAGS vOPNsense
.LICENSEURI
.PROJECTURI
.ICONURI
.EXTERNALMODULEDEPENDENCIES
.REQUIREDSCRIPTS
.EXTERNALSCRIPTDEPENDENCIES
.RELEASENOTES
.PRIVATEDATA
#>

#Requires -Version 7.2

<#
.SYNOPSIS
    Removes the vOPNsense inspection CA with the given fingerprint from the system
    trust store (CERT-005). Companion of Install-vOPNsenseCA.ps1 -Action Remove.

.DESCRIPTION
    Removes only the trust entries whose SHA-256 equals -ExpectedSha256, verifies
    their absence and leaves every other root untouched. Exit codes are those of
    Install-vOPNsenseCA.ps1: 0 removed, 2 invalid fingerprint, 5 consent or
    elevation refused, 6 not found, 1 incomplete removal.

    Removing the local trust anchor does not de-enroll the device on the appliance,
    and de-enrolling on the appliance does not remove this trust anchor.

.PARAMETER ExpectedSha256
    The SHA-256 fingerprint of the vOPNsense CA to remove.
.PARAMETER NonInteractive
    Never prompt. Requires -Consent.
.PARAMETER Consent
    With -NonInteractive: records that the client administrator consents to the removal.

.EXAMPLE
    ./Remove-vOPNsenseCA.ps1 -ExpectedSha256 AB:CD:...
#>
[CmdletBinding()]
param(
    [string] $ExpectedSha256,
    [switch] $NonInteractive,
    [switch] $Consent
)

function Invoke-VopRemoveCompanion {
    <# Calls Install-vOPNsenseCA.ps1 -Action Remove and returns its exit code. #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [string] $ExpectedSha256,
        [switch] $NonInteractive,
        [switch] $Consent,
        [string] $InstallScript = (Join-Path $PSScriptRoot 'Install-vOPNsenseCA.ps1')
    )
    if (-not (Test-Path -LiteralPath $InstallScript -PathType Leaf)) {
        $Host.UI.WriteErrorLine("ERROR: $InstallScript was not found; keep both scripts from the enrollment package in the same folder.")
        return 1
    }
    $arguments = @{ Action = 'Remove'; ExpectedSha256 = $ExpectedSha256 }
    if ($NonInteractive) { $arguments.NonInteractive = $true }
    if ($Consent) { $arguments.Consent = $true }
    & $InstallScript @arguments
    return [int]$LASTEXITCODE
}

# Run only when invoked as a script, not when dot-sourced (tests dot-source this file).
if ($MyInvocation.InvocationName -ne '.') {
    exit (Invoke-VopRemoveCompanion @PSBoundParameters)
}
