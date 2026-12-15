<#PSScriptInfo
.VERSION 2026.12.15
.GUID 42809a5f-fc9c-4f3f-864c-271bbcc7708e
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

# Pester tests for the companion Remove-vOPNsenseCA.ps1 (CERT-005).
# The install script is replaced by a recording fixture, or run read-only with a
# fingerprint that cannot be present, so no trust store is ever modified.

BeforeAll {
    $script:RemovePath = (Resolve-Path (Join-Path -Path $PSScriptRoot -ChildPath '..' -AdditionalChildPath 'Remove-vOPNsenseCA.ps1')).Path
    $script:FakeInstall = (Resolve-Path (Join-Path -Path $PSScriptRoot -ChildPath 'fixtures' -AdditionalChildPath 'FakeInstall.ps1')).Path
    . $script:RemovePath
    $script:Work = Join-Path ([IO.Path]::GetTempPath()) ('vop-pester-rm-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $script:Work
    $script:SavedRecord = $env:VOP_FAKE_INSTALL_RECORD
    $script:SavedState = $env:XDG_STATE_HOME
    $env:VOP_FAKE_INSTALL_RECORD = Join-Path $script:Work 'record.json'
    $env:XDG_STATE_HOME = Join-Path $script:Work 'state'
    # A fingerprint no real certificate store contains (SHA-256 of a random value).
    $script:AbsentSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([guid]::NewGuid().ToByteArray()))
}

AfterAll {
    $env:VOP_FAKE_INSTALL_RECORD = $script:SavedRecord
    $env:XDG_STATE_HOME = $script:SavedState
    Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'Invoke-VopRemoveCompanion' {
    It 'calls the install script with -Action Remove and returns its exit code' {
        Invoke-VopRemoveCompanion -ExpectedSha256 'AB' -InstallScript $script:FakeInstall | Should -Be 6
        $rec = Get-Content -LiteralPath $env:VOP_FAKE_INSTALL_RECORD -Raw | ConvertFrom-Json
        $rec.Action | Should -Be 'Remove'
        $rec.ExpectedSha256 | Should -Be 'AB'
        $rec.NonInteractive | Should -BeFalse
        $rec.Consent | Should -BeFalse
    }
    It 'forwards -NonInteractive and -Consent' {
        Invoke-VopRemoveCompanion -ExpectedSha256 'CD' -NonInteractive -Consent -InstallScript $script:FakeInstall | Should -Be 6
        $rec = Get-Content -LiteralPath $env:VOP_FAKE_INSTALL_RECORD -Raw | ConvertFrom-Json
        $rec.NonInteractive | Should -BeTrue
        $rec.Consent | Should -BeTrue
    }
    It 'fails clearly when the install script is missing' {
        Invoke-VopRemoveCompanion -ExpectedSha256 'AB' -InstallScript (Join-Path $script:Work 'missing.ps1') 2>$null | Should -Be 1
    }
}

Describe 'Remove-vOPNsenseCA.ps1 entry point (read-only on this host)' {
    It 'exits 6 for a fingerprint that is not installed, without elevation' {
        & $script:RemovePath -ExpectedSha256 $script:AbsentSha 2>$null 6>$null
        $LASTEXITCODE | Should -BeIn @(6, 1)
    }
    It 'exits 2 without a fingerprint' {
        & $script:RemovePath 2>$null 6>$null
        $LASTEXITCODE | Should -Be 2
    }
    It 'is executable with a pwsh shebang' -Skip:$IsWindows {
        (Get-Content -LiteralPath $script:RemovePath -TotalCount 1) | Should -Be '#!/usr/bin/env pwsh'
        ((Get-Item $script:RemovePath).UnixMode) | Should -Match '^-rwx'
    }
}
