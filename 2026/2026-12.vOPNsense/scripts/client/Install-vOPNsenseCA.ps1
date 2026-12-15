#!/usr/bin/env pwsh
<#PSScriptInfo
.VERSION 2026.12.15
.GUID 42e09d4f-c278-4bb3-be22-57554bd16c89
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
    vOPNsense client trust utility: install, verify, report and remove the
    vOPNsense inspection CA in the system trust store (CERT-003, CERT-004, CERT-005).

.DESCRIPTION
    Supports PowerShell 7.2 or later on Windows, Ubuntu/Debian and macOS.

    Install  validates the public CA certificate against an independently obtained
             SHA-256 fingerprint (-ExpectedSha256 is mandatory), shows the appliance
             identity and the consequence of trusting it, asks for explicit consent,
             installs it system-wide with the OS-supported mechanism, verifies the
             exact fingerprint in the store (rolling back its own changes on failure)
             and runs the controlled trust probe against the appliance.
    Verify   checks that the exact fingerprint is trusted and runs the trust probe.
    Status   lists installed vOPNsense entries and probe reachability. Read-only.
    Remove   removes only the entries whose SHA-256 equals -ExpectedSha256. A file that
             also holds other certificates is reported and left unchanged.

    The script never changes execution policy, proxy settings, browser policies,
    TLS settings or other trusted roots, and makes no network call except the probe.

    Exit codes:
      0  success (for Install/Verify: trust verified and probe passed, or probe skipped)
      1  unexpected failure, unsupported OS, or a store change that failed (partial
         changes are rolled back and reported); Remove also returns 1 when the
         fingerprint is only inside a multi-certificate file, which is never deleted
      2  invalid input: missing/malformed fingerprint, fingerprint mismatch, tampered,
         malformed, expired, non-CA or private-key-bearing material. No changes made.
      3  trust store OK but the probe failed (not enrolled yet, or not routed through
         the appliance)
      4  TLS validation of the probe failed
      5  consent or elevation was refused. No changes made.
      6  the fingerprint was not found in the store (Remove, Verify, Status with
         -ExpectedSha256)

.PARAMETER Action
    Install, Verify, Status (default) or Remove.
.PARAMETER CertificatePath
    The public CA certificate (.crt PEM or .cer DER) from the enrollment package. Install only.
.PARAMETER ExpectedSha256
    The SHA-256 fingerprint read from the vOPNsense administrator's screen. Colons,
    spaces and case are ignored. Required for Install, Verify and Remove.
.PARAMETER ProbeHost
    Host name (optionally host:port) of the trust probe. Default enroll-probe.vopnsense.internal.
.PARAMETER SkipProbe
    Do not run the trust probe. Inspection enrollment is then NOT confirmed.
.PARAMETER NonInteractive
    Never prompt. Requires -Consent for changes; sudo runs with -n.
.PARAMETER Consent
    With -NonInteractive: records that the client administrator consents to the change.

.EXAMPLE
    ./Install-vOPNsenseCA.ps1 -Action Install -CertificatePath ./vOPNsense-CA-1.crt -ExpectedSha256 AB:CD:...
.EXAMPLE
    ./Install-vOPNsenseCA.ps1 -Action Status
#>
[CmdletBinding()]
param(
    [ValidateSet('Install', 'Verify', 'Status', 'Remove')]
    [string] $Action = 'Status',
    [string] $CertificatePath,
    [string] $ExpectedSha256,
    [string] $ProbeHost = 'enroll-probe.vopnsense.internal',
    [switch] $SkipProbe,
    [switch] $NonInteractive,
    [switch] $Consent
)

# ---------------------------------------------------------------------------
# Configuration and OS abstraction
# ---------------------------------------------------------------------------

function Get-VopConfig {
    <# Paths and names used by the store adapters. Tests replace this function. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $stateRoot = if ($IsWindows) {
        Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'vOPNsense'
    } elseif ($env:XDG_STATE_HOME) {
        Join-Path $env:XDG_STATE_HOME 'vopnsense'
    } else {
        Join-Path ([Environment]::GetFolderPath('UserProfile')) '.local/state/vopnsense'
    }
    return @{
        OsReleasePath  = '/etc/os-release'
        UbuntuCertDir  = '/usr/local/share/ca-certificates'
        UbuntuBundle   = '/etc/ssl/certs/ca-certificates.crt'
        MacKeychain    = '/Library/Keychains/System.keychain'
        LogFile        = Join-Path $stateRoot 'enrollment.log'
        SubjectPrefix  = 'vOPNsense Inspection CA'
        ProbeTimeout   = 15
    }
}

function Get-VopPlatform {
    <# Returns Windows, Ubuntu, MacOS or Unsupported (with Reason). #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [bool] $WindowsOS = $IsWindows,
        [bool] $MacOS = $IsMacOS,
        [bool] $LinuxOS = $IsLinux,
        [string] $OsReleasePath = (Get-VopConfig).OsReleasePath
    )
    if ($WindowsOS) { return [pscustomobject]@{ Name = 'Windows'; Reason = '' } }
    if ($MacOS) { return [pscustomobject]@{ Name = 'MacOS'; Reason = '' } }
    if ($LinuxOS) {
        if (-not (Test-Path -LiteralPath $OsReleasePath -PathType Leaf)) {
            return [pscustomobject]@{ Name = 'Unsupported'; Reason = "cannot identify the Linux distribution ($OsReleasePath missing)" }
        }
        $fields = @{}
        foreach ($line in Get-Content -LiteralPath $OsReleasePath) {
            if ($line -match '^\s*([A-Z_]+)\s*=\s*"?([^"]*)"?\s*$') { $fields[$Matches[1]] = $Matches[2] }
        }
        $ids = @($fields['ID']) + @(([string]$fields['ID_LIKE']) -split '\s+') | Where-Object { $_ }
        if ($ids -contains 'ubuntu' -or $ids -contains 'debian') {
            return [pscustomobject]@{ Name = 'Ubuntu'; Reason = '' }
        }
        $name = if ($fields['PRETTY_NAME']) { $fields['PRETTY_NAME'] } else { [string]$fields['ID'] }
        return [pscustomobject]@{ Name = 'Unsupported'; Reason = "Linux distribution '$name' is not supported (Ubuntu and Debian family only)" }
    }
    return [pscustomobject]@{ Name = 'Unsupported'; Reason = 'this operating system is not supported' }
}

function Invoke-VopNative {
    <# Runs an external command. The single seam for every external program. #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $FilePath,
        [string[]] $ArgumentList = @(),
        [switch] $Interactive
    )
    try {
        if ($Interactive) {
            & $FilePath @ArgumentList | Out-Host
            $output = @()
        } else {
            $output = @(& $FilePath @ArgumentList 2>&1 | ForEach-Object { "$_" })
        }
        return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output }
    } catch {
        return [pscustomobject]@{ ExitCode = 127; Output = @("$FilePath could not be run: $($_.Exception.Message)") }
    }
}

function Test-VopWindowsAdministrator {
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-VopPrivileged {
    <# True when the process already has the rights to change the system trust store. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $Platform)
    if ($Platform -eq 'Windows') { return [bool](Test-VopWindowsAdministrator) }
    # Environment.IsPrivilegedProcess exists from .NET 8 (PowerShell 7.4); older runtimes ask id(1).
    $property = [Environment].GetProperty('IsPrivilegedProcess')
    if ($property) { return [bool]$property.GetValue($null) }
    return Test-VopRootUid
}

function Test-VopRootUid {
    <# True when the effective user id is 0 (fallback for PowerShell 7.2/7.3). #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $r = Invoke-VopNative -FilePath 'id' -ArgumentList @('-u')
    return ($r.ExitCode -eq 0 -and (($r.Output -join '').Trim() -eq '0'))
}

function Get-VopWindowsRootCertificate {
    [CmdletBinding()]
    [OutputType([object[]])]
    param()
    return @(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\Root')
}

function Import-VopWindowsRoot {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    if (Get-Command -Name 'Import-Certificate' -ErrorAction SilentlyContinue) {
        $null = Import-Certificate -FilePath $Path -CertStoreLocation 'Cert:\LocalMachine\Root' -ErrorAction Stop
        return
    }
    # The PKI module is not loadable in this session: use the same store through .NET.
    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
    try {
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $store.Add((ConvertTo-VopCertificate -Der ([IO.File]::ReadAllBytes($Path))))
    } finally {
        $store.Dispose()
    }
}

function Uninstall-VopWindowsRoot {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Thumbprint)
    Remove-Item -LiteralPath "Cert:\LocalMachine\Root\$Thumbprint" -ErrorAction Stop
}

function Read-VopHost {
    <# Prompt seam (mocked in tests). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Prompt)
    return [string](Read-Host -Prompt $Prompt)
}

function Show-VopMessage {
    <# Human-readable output. Errors go to the error stream of the host. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Message,
        [ValidateSet('Info', 'Warn', 'Error', 'Ok')] [string] $Level = 'Info'
    )
    switch ($Level) {
        'Error' { $Host.UI.WriteErrorLine("ERROR: $Message") }
        'Warn' { Write-Host "WARNING: $Message" -ForegroundColor Yellow }
        'Ok' { Write-Host $Message -ForegroundColor Green }
        default { Write-Host $Message }
    }
}

function Write-VopLog {
    <# Appends one JSON line to the local enrollment log. Never fails the operation. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Config,
        [Parameter(Mandatory)] [hashtable] $Entry
    )
    try {
        $Entry['time'] = [DateTime]::UtcNow.ToString('o')
        $dir = Split-Path -Parent $Config.LogFile
        if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop }
        Add-Content -LiteralPath $Config.LogFile -Value ($Entry | ConvertTo-Json -Compress -Depth 5) -ErrorAction Stop
    } catch {
        Show-VopMessage -Level Warn -Message "could not write the log $($Config.LogFile): $($_.Exception.Message)"
    }
}

# ---------------------------------------------------------------------------
# Certificate parsing and validation
# ---------------------------------------------------------------------------

function ConvertTo-VopSha256Hex {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [byte[]] $Bytes)
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes))
}

function ConvertTo-VopNormalizedFingerprint {
    <# Uppercase 64-hex SHA-256, or $null when the input is not a SHA-256 fingerprint. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()] [AllowNull()] [string] $Fingerprint)
    if ([string]::IsNullOrWhiteSpace($Fingerprint)) { return $null }
    $clean = ($Fingerprint -replace '[\s:\-]', '').ToUpperInvariant()
    if ($clean -notmatch '^[0-9A-F]{64}$') { return $null }
    return $clean
}

function Format-VopFingerprint {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Hex)
    return (($Hex.ToUpperInvariant() -split '(..)' | Where-Object { $_ }) -join ':')
}

function ConvertFrom-VopPem {
    <# Returns the DER bytes of every CERTIFICATE block in a PEM text. #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)
    $blocks = [System.Collections.Generic.List[object]]::new()
    $pattern = '-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----'
    foreach ($m in [regex]::Matches($Text, $pattern)) {
        try {
            $blocks.Add([Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', '')))
        } catch {
            Write-Verbose "skipping an undecodable PEM block: $($_.Exception.Message)"
        }
    }
    return , $blocks.ToArray()
}

function ConvertTo-VopPem {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [byte[]] $Der)
    $b64 = [Convert]::ToBase64String($Der)
    $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }
    return "-----BEGIN CERTIFICATE-----`n$($lines -join "`n")`n-----END CERTIFICATE-----`n"
}

function ConvertTo-VopCertificate {
    <# Loads one DER certificate. Throws on malformed input. #>
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param([Parameter(Mandatory)] [byte[]] $Der)
    $loader = 'System.Security.Cryptography.X509Certificates.X509CertificateLoader' -as [type]
    if ($loader) { return $loader::LoadCertificate($Der) }
    return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Der)
}

function Read-VopCertificateFile {
    <#
    Reads a public certificate (PEM or DER). Rejects private keys, PKCS#12 and
    multi-certificate files. Returns @{ Certificate; Error }.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] [string] $Path)
    $fail = { param($msg) [pscustomobject]@{ Certificate = $null; Error = $msg } }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return & $fail "certificate file not found: $Path" }
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Path).ProviderPath)
    if ($bytes.Length -eq 0) { return & $fail 'the certificate file is empty' }
    if ($bytes.Length -gt 1MB) { return & $fail 'the certificate file is too large to be a single CA certificate' }
    $text = [Text.Encoding]::ASCII.GetString($bytes)
    if ($text -match ('PRIVATE' + ' KEY-----')) {
        return & $fail 'the file contains a PRIVATE KEY. Never install or distribute CA private keys; use the public .crt/.cer from the enrollment package'
    }
    if ($text -match '-----BEGIN ') {
        $ders = ConvertFrom-VopPem -Text $text
        if ($ders.Count -ne 1) { return & $fail "expected exactly one PEM CERTIFICATE block, found $($ders.Count)" }
        $der = [byte[]]$ders[0]
    } else {
        $der = $bytes
    }
    try {
        $kind = [System.Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($der)
    } catch {
        return & $fail "the file is not a certificate: $($_.Exception.Message)"
    }
    if ($kind -ne [System.Security.Cryptography.X509Certificates.X509ContentType]::Cert) {
        return & $fail "the file is a $kind object, not a single public X.509 certificate (PKCS#12/PFX files are refused)"
    }
    try {
        $cert = ConvertTo-VopCertificate -Der $der
    } catch {
        return & $fail "the certificate is malformed: $($_.Exception.Message)"
    }
    if ($cert.HasPrivateKey) { return & $fail 'the certificate carries a private key; refusing' }
    return [pscustomobject]@{ Certificate = $cert; Error = $null }
}

function Test-VopSelfSignature {
    <#
    Verifies the certificate's signature with its own public key. Chain engines do
    not check the self-signature of a trust anchor, so this is done explicitly.
    Returns $null when valid, otherwise the reason.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)
    try {
        $reader = [System.Formats.Asn1.AsnReader]::new($Certificate.RawData, [System.Formats.Asn1.AsnEncodingRules]::DER)
        $outer = $reader.ReadSequence()
        $tbs = $outer.ReadEncodedValue().ToArray()
        $algorithm = $outer.ReadSequence().ReadObjectIdentifier()
        $unusedBits = 0
        $signature = $outer.ReadBitString([ref]$unusedBits)
    } catch {
        return "the certificate structure cannot be parsed: $($_.Exception.Message)"
    }
    $hashes = @{
        '1.2.840.113549.1.1.11' = 'SHA256'; '1.2.840.113549.1.1.12' = 'SHA384'; '1.2.840.113549.1.1.13' = 'SHA512'
        '1.2.840.10045.4.3.2' = 'SHA256'; '1.2.840.10045.4.3.3' = 'SHA384'; '1.2.840.10045.4.3.4' = 'SHA512'
    }
    if (-not $hashes.ContainsKey($algorithm)) { return "unsupported signature algorithm $algorithm" }
    $hash = [System.Security.Cryptography.HashAlgorithmName]::new($hashes[$algorithm])
    if ($algorithm.StartsWith('1.2.840.113549.', [StringComparison]::Ordinal)) {
        $key = $Certificate.PublicKey.GetRSAPublicKey()
        $ok = $key -and $key.VerifyData($tbs, $signature, $hash, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } else {
        $key = $Certificate.PublicKey.GetECDsaPublicKey()
        $ok = $key -and $key.VerifyData($tbs, $signature, $hash, [System.Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence)
    }
    if ($ok) { return $null }
    return 'the signature does not verify with the certificate''s own key (tampered or not self-signed)'
}

function Test-VopCaCertificate {
    <#
    Validates a vOPNsense CA certificate: fingerprint, CA constraints, KeyCertSign,
    self-signature (X509Chain with CustomRootTrust) and validity period.
    Returns @{ Valid; Errors; Sha256 }.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
        [Parameter(Mandatory)] [string] $ExpectedSha256,
        [DateTime] $Now = [DateTime]::UtcNow
    )
    $errors = [System.Collections.Generic.List[string]]::new()
    $sha = ConvertTo-VopSha256Hex -Bytes $Certificate.RawData
    if ($sha -ne $ExpectedSha256) {
        $errors.Add("fingerprint mismatch: the file has SHA-256 $(Format-VopFingerprint $sha), expected $(Format-VopFingerprint $ExpectedSha256). Do not install it; obtain the package again through a trusted channel")
    }
    if ($Certificate.HasPrivateKey) { $errors.Add('the certificate carries a private key') }

    $bc = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' } | Select-Object -First 1
    if (-not $bc) {
        $errors.Add('not a CA certificate: BasicConstraints is missing')
    } else {
        $bcx = [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($bc, $bc.Critical)
        if (-not $bcx.CertificateAuthority) { $errors.Add('not a CA certificate: BasicConstraints CA=false') }
        if (-not $bc.Critical) { $errors.Add('BasicConstraints is not marked critical') }
    }
    $ku = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.15' } | Select-Object -First 1
    $keyCertSign = [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign
    if (-not $ku) {
        $errors.Add('KeyUsage is missing (keyCertSign required)')
    } else {
        $kux = [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new($ku, $ku.Critical)
        if (($kux.KeyUsages -band $keyCertSign) -ne $keyCertSign) { $errors.Add('KeyUsage does not include keyCertSign') }
    }

    $utcNow = $Now.ToUniversalTime()
    if ($utcNow -lt $Certificate.NotBefore.ToUniversalTime()) {
        $errors.Add("the certificate is not valid yet (NotBefore $($Certificate.NotBefore.ToUniversalTime().ToString('u')))")
    }
    if ($utcNow -ge $Certificate.NotAfter.ToUniversalTime()) {
        $errors.Add("the certificate has expired (NotAfter $($Certificate.NotAfter.ToUniversalTime().ToString('u')))")
    }

    $selfIssued = [Linq.Enumerable]::SequenceEqual([byte[]]$Certificate.SubjectName.RawData, [byte[]]$Certificate.IssuerName.RawData)
    if (-not $selfIssued) {
        $errors.Add('not a self-signed root: subject and issuer differ')
    } else {
        $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
        try {
            $chain.ChainPolicy.TrustMode = [System.Security.Cryptography.X509Certificates.X509ChainTrustMode]::CustomRootTrust
            $null = $chain.ChainPolicy.CustomTrustStore.Add($Certificate)
            $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
            # Time validity is reported separately above; evaluate the signature at a time inside the validity window.
            $chain.ChainPolicy.VerificationTime = $Certificate.NotBefore.AddSeconds(1)
            $built = $chain.Build($Certificate)
            if (-not $built -or $chain.ChainElements.Count -ne 1) {
                $status = ($chain.ChainStatus | ForEach-Object { $_.Status.ToString() }) -join ', '
                $errors.Add("the self-signature does not verify ($status)")
            } else {
                $signatureError = Test-VopSelfSignature -Certificate $Certificate
                if ($signatureError) { $errors.Add("the self-signature does not verify: $signatureError") }
            }
        } finally {
            $chain.Dispose()
        }
    }
    return [pscustomobject]@{ Valid = ($errors.Count -eq 0); Errors = $errors.ToArray(); Sha256 = $sha }
}

function Get-VopCertificateCommonName {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)
    return $Certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
}

function ConvertTo-VopStoreEntry {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
        [Parameter(Mandatory)] [string] $Store,
        [Parameter(Mandatory)] [string] $Location
    )
    return [pscustomobject]@{
        Store      = $Store
        Location   = $Location
        Sha256     = ConvertTo-VopSha256Hex -Bytes $Certificate.RawData
        Thumbprint = $Certificate.Thumbprint
        Subject    = $Certificate.Subject
        CommonName = Get-VopCertificateCommonName -Certificate $Certificate
        NotAfter   = $Certificate.NotAfter.ToUniversalTime()
        Der        = [byte[]]$Certificate.RawData
    }
}

function Get-VopPemFileEntry {
    <# Parses PEM certificates in a file into store entries, skipping unparsable blocks. #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Store
    )
    $entries = [System.Collections.Generic.List[object]]::new()
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    foreach ($der in (ConvertFrom-VopPem -Text ([IO.File]::ReadAllText($Path)))) {
        try {
            $entries.Add((ConvertTo-VopStoreEntry -Certificate (ConvertTo-VopCertificate -Der $der) -Store $Store -Location $Path))
        } catch {
            Write-Verbose "skipping an unparsable certificate in ${Path}: $($_.Exception.Message)"
        }
    }
    return $entries.ToArray()
}

# ---------------------------------------------------------------------------
# Trust store adapters
# ---------------------------------------------------------------------------

function Get-VopStoreEntry {
    <# Lists every certificate visible in the platform's system trust store. #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [string] $Platform,
        [Parameter(Mandatory)] [hashtable] $Config
    )
    $entries = [System.Collections.Generic.List[object]]::new()
    switch ($Platform) {
        'Windows' {
            foreach ($c in Get-VopWindowsRootCertificate) {
                $entries.Add((ConvertTo-VopStoreEntry -Certificate $c -Store 'LocalMachine\Root' -Location "Cert:\LocalMachine\Root\$($c.Thumbprint)"))
            }
        }
        'Ubuntu' {
            if (Test-Path -LiteralPath $Config.UbuntuCertDir -PathType Container) {
                foreach ($f in Get-ChildItem -LiteralPath $Config.UbuntuCertDir -Filter '*.crt' -File -Recurse) {
                    foreach ($e in Get-VopPemFileEntry -Path $f.FullName -Store 'ca-certificates (local)') { $entries.Add($e) }
                }
            }
            foreach ($e in Get-VopPemFileEntry -Path $Config.UbuntuBundle -Store 'ca-certificates (bundle)') { $entries.Add($e) }
        }
        'MacOS' {
            $r = Invoke-VopNative -FilePath 'security' -ArgumentList @('find-certificate', '-a', '-Z', '-p', $Config.MacKeychain)
            if ($r.ExitCode -ne 0) { throw "security find-certificate failed: $($r.Output -join ' ')" }
            foreach ($der in (ConvertFrom-VopPem -Text ($r.Output -join "`n"))) {
                try {
                    $entries.Add((ConvertTo-VopStoreEntry -Certificate (ConvertTo-VopCertificate -Der $der) -Store 'System.keychain' -Location $Config.MacKeychain))
                } catch {
                    Write-Verbose "skipping an unparsable keychain certificate: $($_.Exception.Message)"
                }
            }
        }
        default { throw "unsupported platform '$Platform'" }
    }
    return $entries.ToArray()
}

function Test-VopStoreTrust {
    <#
    Checks that the exact fingerprint is effective in the system trust store.
    Returns @{ Present; Entries; Details }.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Platform,
        [Parameter(Mandatory)] [hashtable] $Config,
        [Parameter(Mandatory)] [string] $Sha256
    )
    $matched = @(Get-VopStoreEntry -Platform $Platform -Config $Config | Where-Object { $_.Sha256 -eq $Sha256 })
    $details = [System.Collections.Generic.List[string]]::new()
    $present = $false
    switch ($Platform) {
        'Windows' {
            $present = $matched.Count -gt 0
            if (-not $present) { $details.Add('not present in Cert:\LocalMachine\Root') }
        }
        'Ubuntu' {
            $local = @($matched | Where-Object { $_.Store -eq 'ca-certificates (local)' })
            $bundle = @($matched | Where-Object { $_.Store -eq 'ca-certificates (bundle)' })
            if ($local.Count -eq 0) { $details.Add("no matching certificate file in $($Config.UbuntuCertDir)") }
            if ($bundle.Count -eq 0) { $details.Add("not present in $($Config.UbuntuBundle) (run update-ca-certificates)") }
            $present = ($local.Count -gt 0 -and $bundle.Count -gt 0)
        }
        'MacOS' {
            if ($matched.Count -eq 0) {
                $details.Add("not present in $($Config.MacKeychain)")
            } else {
                # The admin trust settings are keyed by the SHA-1 of this exact certificate.
                $trusted = Get-VopMacAdminTrust
                if ($trusted -contains $matched[0].Thumbprint) {
                    $present = $true
                } else {
                    $details.Add("present in the keychain but no admin trustRoot setting exists for SHA-1 $($matched[0].Thumbprint)")
                }
            }
        }
        default { throw "unsupported platform '$Platform'" }
    }
    return [pscustomobject]@{ Present = $present; Entries = $matched; Details = $details.ToArray() }
}

function Get-VopMacAdminTrust {
    <#
    Emits the SHA-1 thumbprints (uppercase hex) that carry an admin-domain
    trustRoot setting, read with `security trust-settings-export -d`. Entries
    whose settings deny trust are excluded. Read-only; no elevation needed.
    #>
    [CmdletBinding()]
    [OutputType([string[]], [object[]])]
    param()
    $tmp = Initialize-VopTempDirectory
    try {
        $plist = Join-Path $tmp 'admin-trust.plist'
        $r = Invoke-VopNative -FilePath 'security' -ArgumentList @('trust-settings-export', '-d', $plist)
        # No admin trust settings at all is reported as a failure by security(1).
        if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $plist -PathType Leaf)) { return @() }
        if ([IO.File]::ReadAllText($plist).StartsWith('bplist', [StringComparison]::Ordinal)) {
            $null = Invoke-VopNative -FilePath 'plutil' -ArgumentList @('-convert', 'xml1', $plist)
        }
        return @(ConvertFrom-VopTrustSettingsPlist -Text ([IO.File]::ReadAllText($plist)))
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function ConvertFrom-VopTrustSettingsPlist {
    <# Parses an XML trust-settings plist into the SHA-1 keys that are trusted as roots. #>
    [CmdletBinding()]
    [OutputType([string[]], [object[]])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)
    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Ignore
    $settings.XmlResolver = $null
    $doc = [System.Xml.XmlDocument]::new()
    try {
        $reader = [System.Xml.XmlReader]::Create([IO.StringReader]::new($Text), $settings)
        try { $doc.Load($reader) } finally { $reader.Dispose() }
    } catch {
        Write-Verbose "the trust settings are not readable XML: $($_.Exception.Message)"
        return @()
    }
    $list = $doc.SelectSingleNode("/plist/dict/key[.='trustList']/following-sibling::*[1]")
    if (-not $list -or $list.Name -ne 'dict') { return @() }
    $result = [System.Collections.Generic.List[string]]::new()
    foreach ($key in $list.SelectNodes('key')) {
        $hash = $key.InnerText.Trim().ToUpperInvariant()
        if ($hash -notmatch '^[0-9A-F]{40}$') { continue }
        $entry = $key.SelectSingleNode('following-sibling::*[1]')
        if (-not $entry -or $entry.Name -ne 'dict') { continue }
        $array = $entry.SelectSingleNode("key[.='trustSettings']/following-sibling::*[1]")
        # An empty or absent trustSettings array means "always trust as root".
        $results = @(if ($array) { $array.SelectNodes("dict/key[.='kSecTrustSettingsResult']/following-sibling::*[1]") | ForEach-Object { $_.InnerText.Trim() } })
        if ($results -contains '3') { continue }
        if ($results.Count -eq 0 -or $results -contains '1') { $result.Add($hash) }
    }
    return $result.ToArray()
}

function Revoke-VopMacTrust {
    <# Removes the admin-domain trust setting of one certificate. Throws on failure. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [pscustomobject] $Elevation,
        [Parameter(Mandatory)] [byte[]] $Der
    )
    $tmp = Initialize-VopTempDirectory
    try {
        $file = Join-Path $tmp 'vopnsense-ca.pem'
        [IO.File]::WriteAllText($file, (ConvertTo-VopPem -Der $Der))
        $r = Invoke-VopStoreCommand -Elevation $Elevation -FilePath 'security' -ArgumentList @('remove-trusted-cert', '-d', $file)
        if ($r.ExitCode -ne 0) { throw "security remove-trusted-cert failed: $($r.Output -join ' ')" }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Test-VopSingleCertificateFile {
    <#
    True when every PEM block in the file has the given SHA-256, so deleting the
    file removes nothing else. Undecodable blocks count as other content.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Sha256
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $text = [IO.File]::ReadAllText($Path)
    $blocks = [regex]::Matches($text, '-----BEGIN [^-]+-----').Count
    $ders = ConvertFrom-VopPem -Text $text
    if ($blocks -eq 0 -or $ders.Count -ne $blocks) { return $false }
    foreach ($der in $ders) {
        if ((ConvertTo-VopSha256Hex -Bytes ([byte[]]$der)) -ne $Sha256) { return $false }
    }
    return $true
}

function Request-VopElevation {
    <#
    Ensures the rights to change the system store. Returns a context with UseSudo,
    or $null when elevation is refused or impossible (the caller exits 5).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Platform,
        [switch] $NonInteractive
    )
    $privileged = Test-VopPrivileged -Platform $Platform
    if ($Platform -eq 'Windows') {
        if (-not $privileged) {
            Show-VopMessage -Level Error -Message 'Run from an elevated PowerShell 7 (Run as administrator). No changes were made.'
            return $null
        }
        return [pscustomobject]@{ UseSudo = $false; SudoArgs = @() }
    }
    if ($privileged) { return [pscustomobject]@{ UseSudo = $false; SudoArgs = @() } }
    # With -NonInteractive every sudo call (not only this check) runs with -n and never prompts.
    $sudoFlags = @(if ($NonInteractive) { '-n' })
    $r = Invoke-VopNative -FilePath 'sudo' -ArgumentList ($sudoFlags + @('-v')) -Interactive
    if ($r.ExitCode -ne 0) {
        Show-VopMessage -Level Error -Message 'Administrator authorization (sudo) was refused or is unavailable. No changes were made.'
        return $null
    }
    return [pscustomobject]@{ UseSudo = $true; SudoArgs = $sudoFlags }
}

function Invoke-VopStoreCommand {
    <# Runs a store command, through sudo when the context requires it. #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [pscustomobject] $Elevation,
        [Parameter(Mandatory)] [string] $FilePath,
        [string[]] $ArgumentList = @()
    )
    if ($Elevation.UseSudo) {
        $flags = @(if ($Elevation.PSObject.Properties['SudoArgs']) { $Elevation.SudoArgs })
        return Invoke-VopNative -FilePath 'sudo' -ArgumentList ($flags + @($FilePath) + $ArgumentList)
    }
    return Invoke-VopNative -FilePath $FilePath -ArgumentList $ArgumentList
}

function Initialize-VopTempDirectory {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('vopnsense-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $dir -Force
    return $dir
}

function ConvertTo-VopChangeRecord {
    <# A rollback record for one store change made by this run. #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Kind,
        [Parameter(Mandatory)] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
        [Parameter(Mandatory)] [string] $Location
    )
    return [pscustomobject]@{
        Kind       = $Kind
        Sha256     = ConvertTo-VopSha256Hex -Bytes $Certificate.RawData
        Thumbprint = $Certificate.Thumbprint
        Location   = $Location
        Der        = [byte[]]$Certificate.RawData
    }
}

function Install-VopStoreCertificate {
    <#
    Adds the validated certificate to the system trust store. Only what this run
    actually creates is appended to $Changes (before the next step), so a later
    failure rolls back exactly that and never an entry that existed before.
    Throws on failure.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Platform,
        [Parameter(Mandatory)] [hashtable] $Config,
        [Parameter(Mandatory)] [pscustomobject] $Elevation,
        [Parameter(Mandatory)] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.List[object]] $Changes
    )
    $sha = ConvertTo-VopSha256Hex -Bytes $Certificate.RawData
    $tmp = Initialize-VopTempDirectory
    try {
        switch ($Platform) {
            'Windows' {
                $location = "Cert:\LocalMachine\Root\$($Certificate.Thumbprint)"
                $existed = @(Get-VopWindowsRootCertificate | Where-Object { $_.Thumbprint -eq $Certificate.Thumbprint }).Count -gt 0
                if ($existed) {
                    Write-Verbose "$location already exists; not importing it again"
                } else {
                    $file = Join-Path $tmp 'vopnsense-ca.cer'
                    [IO.File]::WriteAllBytes($file, $Certificate.RawData)
                    Import-VopWindowsRoot -Path $file
                    $Changes.Add((ConvertTo-VopChangeRecord -Kind 'WindowsRoot' -Certificate $Certificate -Location $location))
                }
            }
            'Ubuntu' {
                if (-not (Test-Path -LiteralPath $Config.UbuntuCertDir -PathType Container)) {
                    throw "$($Config.UbuntuCertDir) does not exist; install the ca-certificates package"
                }
                $target = Join-Path $Config.UbuntuCertDir ("vopnsense-{0}.crt" -f $sha.Substring(0, 16).ToLowerInvariant())
                if (Test-Path -LiteralPath $target) {
                    # Already there (for example a stale bundle): keep it and only regenerate the bundle.
                    if (-not (Test-VopSingleCertificateFile -Path $target -Sha256 $sha)) {
                        throw "$target already exists with other content; refusing to overwrite it. Inspect or remove it first"
                    }
                } else {
                    $file = Join-Path $tmp 'vopnsense-ca.crt'
                    [IO.File]::WriteAllText($file, (ConvertTo-VopPem -Der $Certificate.RawData))
                    $r = Invoke-VopStoreCommand -Elevation $Elevation -FilePath 'install' -ArgumentList @('-m', '0644', $file, $target)
                    if ($r.ExitCode -ne 0) { throw "install to $target failed: $($r.Output -join ' ')" }
                    $Changes.Add((ConvertTo-VopChangeRecord -Kind 'UbuntuFile' -Certificate $Certificate -Location $target))
                }
                $r = Invoke-VopStoreCommand -Elevation $Elevation -FilePath 'update-ca-certificates'
                if ($r.ExitCode -ne 0) { throw "update-ca-certificates failed: $($r.Output -join ' ')" }
            }
            'MacOS' {
                $inKeychain = @(Get-VopStoreEntry -Platform 'MacOS' -Config $Config | Where-Object { $_.Sha256 -eq $sha }).Count -gt 0
                $file = Join-Path $tmp 'vopnsense-ca.pem'
                [IO.File]::WriteAllText($file, (ConvertTo-VopPem -Der $Certificate.RawData))
                $r = Invoke-VopStoreCommand -Elevation $Elevation -FilePath 'security' -ArgumentList @('add-trusted-cert', '-d', '-r', 'trustRoot', '-k', $Config.MacKeychain, $file)
                if ($r.ExitCode -ne 0) { throw "security add-trusted-cert failed: $($r.Output -join ' ')" }
                # A certificate that was already in the keychain only gained a trust setting: roll back only that.
                $kind = if ($inKeychain) { 'MacTrust' } else { 'MacCertificate' }
                $Changes.Add((ConvertTo-VopChangeRecord -Kind $kind -Certificate $Certificate -Location $Config.MacKeychain))
            }
            default { throw "unsupported platform '$Platform'" }
        }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Uninstall-VopStoreEntry {
    <#
    Removes exactly the given entries (matched by fingerprint). On Ubuntu a file is
    deleted only when every certificate in it has the entry's SHA-256. On macOS the
    admin trust setting is removed before the certificate. Returns the list of
    error messages (empty on success).
    #>
    [CmdletBinding()]
    [OutputType([string[]], [object[]])]
    param(
        [Parameter(Mandatory)] [string] $Platform,
        [Parameter(Mandatory)] [hashtable] $Config,
        [Parameter(Mandatory)] [pscustomobject] $Elevation,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Entries
    )
    $errors = [System.Collections.Generic.List[string]]::new()
    $removedFile = $false
    $macTrust = $null
    foreach ($e in $Entries) {
        try {
            switch ($Platform) {
                'Windows' { Uninstall-VopWindowsRoot -Thumbprint $e.Thumbprint }
                'Ubuntu' {
                    if (-not (Test-VopSingleCertificateFile -Path $e.Location -Sha256 $e.Sha256)) {
                        throw 'contained in a multi-certificate file (or the file changed); not deleted. Edit it manually'
                    }
                    $r = Invoke-VopStoreCommand -Elevation $Elevation -FilePath 'rm' -ArgumentList @('-f', '--', $e.Location)
                    if ($r.ExitCode -ne 0) { throw "rm $($e.Location) failed: $($r.Output -join ' ')" }
                    $removedFile = $true
                }
                'MacOS' {
                    if ($null -eq $macTrust) { $macTrust = @(Get-VopMacAdminTrust) }
                    if ($macTrust -contains $e.Thumbprint) { Revoke-VopMacTrust -Elevation $Elevation -Der $e.Der }
                    $r = Invoke-VopStoreCommand -Elevation $Elevation -FilePath 'security' -ArgumentList @('delete-certificate', '-Z', $e.Thumbprint, '-t', $Config.MacKeychain)
                    if ($r.ExitCode -ne 0) { throw "security delete-certificate failed: $($r.Output -join ' ')" }
                }
                default { throw "unsupported platform '$Platform'" }
            }
        } catch {
            $errors.Add("$($e.Location): $($_.Exception.Message)")
        }
    }
    if ($removedFile) {
        $r = Invoke-VopStoreCommand -Elevation $Elevation -FilePath 'update-ca-certificates' -ArgumentList @('--fresh')
        if ($r.ExitCode -ne 0) { $errors.Add("update-ca-certificates --fresh failed: $($r.Output -join ' ')") }
    }
    return , $errors.ToArray()
}

function Undo-VopSessionChange {
    <# Rolls back only the changes this session made (newest first). Returns error messages. #>
    [CmdletBinding()]
    [OutputType([string[]], [object[]])]
    param(
        [Parameter(Mandatory)] [string] $Platform,
        [Parameter(Mandatory)] [hashtable] $Config,
        [Parameter(Mandatory)] [pscustomobject] $Elevation,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.List[object]] $Changes
    )
    if ($Changes.Count -eq 0) { return , @() }
    $items = $Changes.ToArray()
    [array]::Reverse($items)
    $errors = [System.Collections.Generic.List[string]]::new()
    foreach ($c in $items) {
        if ($c.Kind -eq 'MacTrust') {
            # The certificate was in the keychain before this run: remove only the trust setting.
            try {
                Revoke-VopMacTrust -Elevation $Elevation -Der $c.Der
            } catch {
                $errors.Add("$($c.Location): $($_.Exception.Message)")
            }
        } else {
            foreach ($m in (Uninstall-VopStoreEntry -Platform $Platform -Config $Config -Elevation $Elevation -Entries @($c))) { $errors.Add($m) }
        }
    }
    if ($errors.Count -eq 0) { $Changes.Clear() }
    return , $errors.ToArray()
}

# ---------------------------------------------------------------------------
# Trust probe (validation stays ON; chain root fingerprint is captured)
# ---------------------------------------------------------------------------

function Initialize-VopTlsCapture {
    <#
    Compiles the validation callback once. A compiled delegate is used because the
    callback runs on a thread-pool thread without a PowerShell runspace. It returns
    true only when the platform validation reported no error.
    #>
    [CmdletBinding()]
    param()
    if ('VopTlsCapture' -as [type]) { return }
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public sealed class VopTlsCapture {
    public bool Invoked;
    public SslPolicyErrors Errors = SslPolicyErrors.None;
    public string RootSha256 = "";
    public string RootSubject = "";
    public string ChainStatus = "";
    public RemoteCertificateValidationCallback Callback { get { return Validate; } }
    public bool Validate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) {
        Invoked = true;
        Errors = errors;
        if (chain != null && chain.ChainElements.Count > 0) {
            X509Certificate2 root = chain.ChainElements[chain.ChainElements.Count - 1].Certificate;
            RootSha256 = Convert.ToHexString(SHA256.HashData(root.RawData));
            RootSubject = root.Subject;
            var parts = new System.Collections.Generic.List<string>();
            foreach (X509ChainStatus s in chain.ChainStatus) { parts.Add(s.Status.ToString()); }
            ChainStatus = string.Join(",", parts);
        }
        return errors == SslPolicyErrors.None;
    }
}
'@
}

function Invoke-VopHttpsGet {
    <#
    HTTPS GET with platform certificate validation. Returns connection, TLS and
    HTTP facts; never throws for network errors.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [Uri] $Uri,
        [int] $TimeoutSec = 15
    )
    Initialize-VopTlsCapture
    $capture = New-Object -TypeName 'VopTlsCapture'
    $handler = [System.Net.Http.SocketsHttpHandler]::new()
    # Direct connection: the probe is intercepted transparently; pending clients are refused by the explicit proxy.
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $handler.ConnectTimeout = [TimeSpan]::FromSeconds($TimeoutSec)
    $handler.SslOptions.RemoteCertificateValidationCallback = $capture.Callback
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
    $client.MaxResponseContentBufferSize = 65536
    $result = [ordered]@{ Connected = $false; StatusCode = 0; Body = ''; ProbeHeader = ''; Error = '' }
    try {
        $response = $client.GetAsync($Uri).GetAwaiter().GetResult()
        try {
            $result.Connected = $true
            $result.StatusCode = [int]$response.StatusCode
            $result.Body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            $values = $null
            if ($response.Headers.TryGetValues('X-Vop-Probe', [ref]$values)) { $result.ProbeHeader = [string](@($values)[0]) }
        } finally {
            $response.Dispose()
        }
    } catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        $result.Error = $ex.Message
    } finally {
        $client.Dispose()
    }
    $result.TlsInvoked = $capture.Invoked
    $result.TlsErrors = $capture.Errors.ToString()
    $result.RootSha256 = $capture.RootSha256
    $result.RootSubject = $capture.RootSubject
    $result.ChainStatus = $capture.ChainStatus
    return [pscustomobject]$result
}

function Get-VopNonce {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16)).ToLowerInvariant()
}

function Invoke-VopProbe {
    <#
    Controlled trust probe (design 15.5). Returns @{ Outcome; ExitCode; Message;
    VerificationCode; RootSha256 }. Outcome: Pass, TlsFailed, Unreachable,
    NotInspected, BadResponse.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $ProbeHost,
        [AllowEmptyString()] [string] $ExpectedSha256 = '',
        [int] $TimeoutSec = 15
    )
    $out = { param($outcome, $code, $msg, $vc = '', $root = '')
        [pscustomobject]@{ Outcome = $outcome; ExitCode = $code; Message = $msg; VerificationCode = $vc; RootSha256 = $root } }
    $nonce = Get-VopNonce
    $r = Invoke-VopHttpsGet -Uri ([Uri]"https://$ProbeHost/probe?nonce=$nonce") -TimeoutSec $TimeoutSec
    $root = [string]$r.RootSha256
    if ($r.TlsInvoked -and $r.TlsErrors -ne 'None') {
        $hint = if ($ExpectedSha256 -and $root -eq $ExpectedSha256) {
            'the chain ends at the vOPNsense CA but the system does not trust it yet (restart the application or check the store)'
        } else {
            "the chain root is $root ($($r.RootSubject))"
        }
        return & $out 'TlsFailed' 4 "TLS validation of $ProbeHost failed ($($r.TlsErrors); $($r.ChainStatus)): $hint" '' $root
    }
    if (-not $r.Connected) {
        return & $out 'Unreachable' 3 "probe $ProbeHost unreachable: $($r.Error). Not enrolled yet, or not routed through the appliance" '' $root
    }
    if ($ExpectedSha256 -and $root -ne $ExpectedSha256) {
        return & $out 'NotInspected' 3 "the probe connection was validated by a different root ($root): direct origin connection, not inspected by this appliance" '' $root
    }
    if ($r.StatusCode -ne 200) {
        return & $out 'BadResponse' 3 "probe answered HTTP $($r.StatusCode): not enrolled yet (ask the operator to start verification)" '' $root
    }
    try {
        $json = $r.Body | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return & $out 'BadResponse' 3 'probe answer is not JSON: not an inspected vOPNsense probe response' '' $root
    }
    $props = @($json.PSObject.Properties.Name)
    if (-not ($props -contains 'vop_probe' -and "$($json.vop_probe)" -eq '1')) {
        return & $out 'BadResponse' 3 'probe answer lacks vop_probe=1' '' $root
    }
    if (-not ($props -contains 'nonce' -and [string]$json.nonce -ceq $nonce)) {
        return & $out 'BadResponse' 3 'probe answer nonce does not match the request (replayed or foreign response)' '' $root
    }
    if (-not ($props -contains 'inspected' -and $json.inspected -is [bool] -and $json.inspected)) {
        return & $out 'BadResponse' 3 'probe answer lacks inspected=true' '' $root
    }
    # ca_fp must name the CA that validated this connection (and the expected CA when given).
    $wantFp = if ($ExpectedSha256) { $ExpectedSha256 } else { $root }
    $caFp = if ($props -contains 'ca_fp') { ConvertTo-VopNormalizedFingerprint ([string]$json.ca_fp) } else { $null }
    if (-not $caFp) {
        return & $out 'BadResponse' 3 'probe answer lacks a valid ca_fp' '' $root
    }
    if ($caFp -ne $wantFp) {
        return & $out 'BadResponse' 3 'probe answer reports a different CA fingerprint' '' $root
    }
    if ($r.ProbeHeader -notmatch '^[0-9A-Fa-f]{8,}$') {
        return & $out 'BadResponse' 3 'probe answer lacks a valid X-Vop-Probe header' '' $root
    }
    $hex = $r.ProbeHeader.Substring(0, 8).ToUpperInvariant()
    $code = '{0}-{1}' -f $hex.Substring(0, 4), $hex.Substring(4, 4)
    return & $out 'Pass' 0 'inspected connection through this appliance verified' $code $root
}

function Show-VopApplicationNote {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Platform)
    $note = switch ($Platform) {
        'Ubuntu' { 'Firefox and other NSS applications keep their own trust store. Optional: import the certificate in the application (Firefox: Settings > Privacy & Security > Certificates > Import) or with certutil. This script does not change it.' }
        default { 'Firefox keeps its own trust store. Optional: set security.enterprise_roots.enabled=true in Firefox to use the system roots. This script does not change it.' }
    }
    Show-VopMessage -Message "Note: $note Restart running applications so they load the new trust anchor."
}

function Show-VopProbeResult {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [pscustomobject] $Result)
    if ($Result.ExitCode -eq 0) {
        Show-VopMessage -Level Ok -Message "Trust probe passed: $($Result.Message)."
        Show-VopMessage -Level Ok -Message "Verification code: $($Result.VerificationCode)"
        Show-VopMessage -Message 'Type this code into the vOPNsense GUI to complete enrollment.'
    } else {
        Show-VopMessage -Level Error -Message "Trust probe failed: $($Result.Message)"
    }
}

function Confirm-VopConsent {
    <# Shows what will change and requires YES (or -NonInteractive -Consent). #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string[]] $Lines,
        [switch] $NonInteractive,
        [switch] $Consent
    )
    foreach ($l in $Lines) { Show-VopMessage -Message $l }
    if ($NonInteractive) {
        if ($Consent) { Show-VopMessage -Message 'Consent given with -NonInteractive -Consent.'; return $true }
        Show-VopMessage -Level Error -Message 'Consent is required: pass -Consent together with -NonInteractive, or run interactively. No changes were made.'
        return $false
    }
    $answer = Read-VopHost -Prompt 'Type YES to continue'
    if ($answer -ceq 'YES') { return $true }
    Show-VopMessage -Level Error -Message 'Consent was not given. No changes were made.'
    return $false
}

function Get-VopConsentLine {
    [CmdletBinding()]
    [OutputType([string[]], [object[]])]
    param([Parameter(Mandatory)] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)
    return @(
        'vOPNsense inspection CA to be trusted',
        "  Appliance identity : $($Certificate.Subject)",
        "  Serial number      : $($Certificate.SerialNumber)",
        "  Valid              : $($Certificate.NotBefore.ToUniversalTime().ToString('u')) to $($Certificate.NotAfter.ToUniversalTime().ToString('u'))",
        "  SHA-256            : $(Format-VopFingerprint (ConvertTo-VopSha256Hex -Bytes $Certificate.RawData))",
        '  Scope              : system-wide trusted root (all users and applications that use the system store)',
        '',
        'This appliance will be able to decrypt HTTPS traffic from this device once the device is enrolled by the operator.',
        'Compare the SHA-256 above with the value on the vOPNsense administrator''s screen before you continue.'
    )
}

# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------

function Invoke-VopInstall {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)] [string] $Platform,
        [Parameter(Mandatory)] [hashtable] $Config,
        [AllowEmptyString()] [string] $CertificatePath,
        [Parameter(Mandatory)] [string] $Sha256,
        [Parameter(Mandatory)] [string] $ProbeHost,
        [switch] $SkipProbe,
        [switch] $NonInteractive,
        [switch] $Consent
    )
    if ([string]::IsNullOrWhiteSpace($CertificatePath)) {
        Show-VopMessage -Level Error -Message 'Install requires -CertificatePath <file.crt|file.cer>.'
        return 2
    }
    $read = Read-VopCertificateFile -Path $CertificatePath
    if ($read.Error) {
        Show-VopMessage -Level Error -Message "$($read.Error). No changes were made."
        Write-VopLog -Config $Config -Entry @{ action = 'Install'; result = 'rejected'; reason = $read.Error }
        return 2
    }
    $cert = $read.Certificate
    $check = Test-VopCaCertificate -Certificate $cert -ExpectedSha256 $Sha256
    if (-not $check.Valid) {
        foreach ($e in $check.Errors) { Show-VopMessage -Level Error -Message $e }
        Show-VopMessage -Level Error -Message 'The certificate was rejected. No changes were made.'
        Write-VopLog -Config $Config -Entry @{ action = 'Install'; result = 'rejected'; sha256 = $check.Sha256; reason = ($check.Errors -join '; ') }
        return 2
    }
    Show-VopMessage -Message "Certificate validated: $(Format-VopFingerprint $Sha256)"

    $state = Test-VopStoreTrust -Platform $Platform -Config $Config -Sha256 $Sha256
    if ($state.Present) {
        Show-VopMessage -Level Ok -Message 'Already installed: the exact fingerprint is trusted in the system store. No changes were made.'
    } else {
        if (-not (Confirm-VopConsent -Lines (Get-VopConsentLine -Certificate $cert) -NonInteractive:$NonInteractive -Consent:$Consent)) {
            Write-VopLog -Config $Config -Entry @{ action = 'Install'; result = 'consent-denied'; sha256 = $Sha256 }
            return 5
        }
        $elevation = Request-VopElevation -Platform $Platform -NonInteractive:$NonInteractive
        if (-not $elevation) {
            Write-VopLog -Config $Config -Entry @{ action = 'Install'; result = 'elevation-denied'; sha256 = $Sha256 }
            return 5
        }
        $changes = [System.Collections.Generic.List[object]]::new()
        $failure = $null
        try {
            Install-VopStoreCertificate -Platform $Platform -Config $Config -Elevation $elevation -Certificate $cert -Changes $changes
            $state = Test-VopStoreTrust -Platform $Platform -Config $Config -Sha256 $Sha256
            if (-not $state.Present) { $failure = 'store verification failed after install: ' + ($state.Details -join '; ') }
        } catch {
            $failure = $_.Exception.Message
        }
        if ($failure) {
            Show-VopMessage -Level Error -Message "Install failed: $failure"
            $made = @($changes | ForEach-Object { $_.Location })
            $rollbackErrors = Undo-VopSessionChange -Platform $Platform -Config $Config -Elevation $elevation -Changes $changes
            if ($made.Count -eq 0) {
                Show-VopMessage -Message 'No changes were made.'
            } elseif ($rollbackErrors.Count -eq 0) {
                Show-VopMessage -Level Warn -Message "Rolled back the changes made by this run: $($made -join ', ')."
            } else {
                Show-VopMessage -Level Error -Message "PARTIAL CHANGE: rollback failed ($($rollbackErrors -join '; ')). Remove it with: Install-vOPNsenseCA.ps1 -Action Remove -ExpectedSha256 $Sha256"
            }
            Write-VopLog -Config $Config -Entry @{ action = 'Install'; result = 'failed'; sha256 = $Sha256; reason = $failure; changes = $made; rollback_errors = $rollbackErrors }
            return 1
        }
        Show-VopMessage -Level Ok -Message "Installed and verified in the system trust store: $(($state.Entries | ForEach-Object { $_.Location } | Select-Object -Unique) -join ', ')"
        Write-VopLog -Config $Config -Entry @{ action = 'Install'; result = 'installed'; sha256 = $Sha256 }
    }
    Show-VopApplicationNote -Platform $Platform
    return (Invoke-VopProbeStep -Config $Config -Sha256 $Sha256 -ProbeHost $ProbeHost -SkipProbe:$SkipProbe -ActionName 'Install')
}

function Invoke-VopProbeStep {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)] [hashtable] $Config,
        [Parameter(Mandatory)] [string] $Sha256,
        [Parameter(Mandatory)] [string] $ProbeHost,
        [Parameter(Mandatory)] [string] $ActionName,
        [switch] $SkipProbe
    )
    if ($SkipProbe) {
        Show-VopMessage -Level Warn -Message 'Probe skipped: the trust store is verified, but inspection enrollment is NOT confirmed. Run -Action Verify once the operator starts verification.'
        return 0
    }
    $probe = Invoke-VopProbe -ProbeHost $ProbeHost -ExpectedSha256 $Sha256 -TimeoutSec $Config.ProbeTimeout
    Show-VopProbeResult -Result $probe
    Write-VopLog -Config $Config -Entry @{ action = $ActionName; result = "probe-$($probe.Outcome)"; sha256 = $Sha256; detail = $probe.Message }
    return [int]$probe.ExitCode
}

function Invoke-VopVerify {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)] [string] $Platform,
        [Parameter(Mandatory)] [hashtable] $Config,
        [Parameter(Mandatory)] [string] $Sha256,
        [Parameter(Mandatory)] [string] $ProbeHost,
        [switch] $SkipProbe
    )
    $state = Test-VopStoreTrust -Platform $Platform -Config $Config -Sha256 $Sha256
    if (-not $state.Present) {
        foreach ($d in $state.Details) { Show-VopMessage -Level Error -Message $d }
        Show-VopMessage -Level Error -Message "The certificate $(Format-VopFingerprint $Sha256) is not trusted in the system store. Run -Action Install."
        Write-VopLog -Config $Config -Entry @{ action = 'Verify'; result = 'not-found'; sha256 = $Sha256 }
        return 6
    }
    Show-VopMessage -Level Ok -Message "Trusted in the system store: $(($state.Entries | ForEach-Object { $_.Location } | Select-Object -Unique) -join ', ')"
    return (Invoke-VopProbeStep -Config $Config -Sha256 $Sha256 -ProbeHost $ProbeHost -SkipProbe:$SkipProbe -ActionName 'Verify')
}

function Invoke-VopRemove {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)] [string] $Platform,
        [Parameter(Mandatory)] [hashtable] $Config,
        [Parameter(Mandatory)] [string] $Sha256,
        [switch] $NonInteractive,
        [switch] $Consent
    )
    $all = @(Get-VopStoreEntry -Platform $Platform -Config $Config | Where-Object { $_.Sha256 -eq $Sha256 })
    # On Ubuntu only the local files are removable; the bundle is regenerated from them.
    $local = @($all | Where-Object { $_.Store -ne 'ca-certificates (bundle)' })
    $blocked = @()
    $targets = $local
    if ($Platform -eq 'Ubuntu') {
        # One entry per file; a file that also holds other certificates is never deleted.
        $files = @($local | Group-Object -Property Location | ForEach-Object { $_.Group[0] })
        $targets = @($files | Where-Object { Test-VopSingleCertificateFile -Path $_.Location -Sha256 $Sha256 })
        $blocked = @($files | Where-Object { $targets -notcontains $_ })
    }
    foreach ($b in $blocked) {
        Show-VopMessage -Level Error -Message "SHA-256 $(Format-VopFingerprint $Sha256) is contained in multi-certificate file $($b.Location); edit it manually (it was not changed, other certificates in it stay trusted)."
    }
    if ($targets.Count -eq 0) {
        if ($blocked.Count -gt 0) {
            Show-VopMessage -Level Error -Message 'Nothing was removed.'
            Write-VopLog -Config $Config -Entry @{ action = 'Remove'; result = 'blocked'; sha256 = $Sha256; files = @($blocked | ForEach-Object { $_.Location }) }
            return 1
        }
        $msg = "No removable trust entry with SHA-256 $(Format-VopFingerprint $Sha256) was found."
        if ($all.Count -gt 0) { $msg += " It is still present in $($Config.UbuntuBundle) from another source; run 'sudo update-ca-certificates --fresh'." }
        Show-VopMessage -Level Error -Message $msg
        Write-VopLog -Config $Config -Entry @{ action = 'Remove'; result = 'not-found'; sha256 = $Sha256 }
        return 6
    }
    $lines = @('The following trust entries will be removed (nothing else is touched):') +
        @($targets | ForEach-Object { "  $($_.Store): $($_.Location)  [$($_.Subject)]" })
    if (-not (Confirm-VopConsent -Lines $lines -NonInteractive:$NonInteractive -Consent:$Consent)) {
        Write-VopLog -Config $Config -Entry @{ action = 'Remove'; result = 'consent-denied'; sha256 = $Sha256 }
        return 5
    }
    $elevation = Request-VopElevation -Platform $Platform -NonInteractive:$NonInteractive
    if (-not $elevation) {
        Write-VopLog -Config $Config -Entry @{ action = 'Remove'; result = 'elevation-denied'; sha256 = $Sha256 }
        return 5
    }
    $errors = Uninstall-VopStoreEntry -Platform $Platform -Config $Config -Elevation $elevation -Entries $targets
    $left = @(Get-VopStoreEntry -Platform $Platform -Config $Config | Where-Object { $_.Sha256 -eq $Sha256 })
    $leftTrust = @()
    if ($Platform -eq 'MacOS') {
        $thumbs = @($targets | ForEach-Object { $_.Thumbprint })
        $leftTrust = @(Get-VopMacAdminTrust | Where-Object { $thumbs -contains $_ })
    }
    if ($errors.Count -gt 0 -or $left.Count -gt 0 -or $leftTrust.Count -gt 0) {
        foreach ($e in $errors) { Show-VopMessage -Level Error -Message $e }
        foreach ($l in $left) { Show-VopMessage -Level Error -Message "still present: $($l.Store): $($l.Location)" }
        foreach ($t in $leftTrust) { Show-VopMessage -Level Error -Message "admin trust setting still present for SHA-1 $t" }
        Show-VopMessage -Level Error -Message 'Removal is incomplete. Re-run with administrator rights, or remove the listed entries with the OS tools.'
        Write-VopLog -Config $Config -Entry @{ action = 'Remove'; result = 'failed'; sha256 = $Sha256; errors = $errors; remaining = @($left | ForEach-Object { $_.Location }) }
        return 1
    }
    Show-VopMessage -Level Ok -Message "Removed $(Format-VopFingerprint $Sha256) from the system trust store; verified absent. Other roots were not touched."
    Show-VopMessage -Message 'This does not change enrollment on the appliance; the operator de-enrolls the device separately.'
    Write-VopLog -Config $Config -Entry @{ action = 'Remove'; result = 'removed'; sha256 = $Sha256; removed = @($targets | ForEach-Object { $_.Location }) }
    return 0
}

function Invoke-VopStatus {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)] [string] $Platform,
        [Parameter(Mandatory)] [hashtable] $Config,
        [AllowEmptyString()] [string] $Sha256 = '',
        [Parameter(Mandatory)] [string] $ProbeHost,
        [switch] $SkipProbe
    )
    $entries = @(Get-VopStoreEntry -Platform $Platform -Config $Config | Where-Object {
            $_.CommonName.StartsWith($Config.SubjectPrefix, [StringComparison]::Ordinal) -or ($Sha256 -and $_.Sha256 -eq $Sha256)
        })
    if ($entries.Count -eq 0) {
        Show-VopMessage -Message 'No vOPNsense trust entries are installed in the system store.'
    } else {
        Show-VopMessage -Message 'Installed vOPNsense trust entries:'
        $now = [DateTime]::UtcNow
        foreach ($e in $entries) {
            $flag = if ($e.NotAfter -le $now) { 'EXPIRED' } elseif ($e.NotAfter -le $now.AddDays(30)) { 'expires within 30 days' } else { 'valid' }
            $match = if ($Sha256 -and $e.Sha256 -eq $Sha256) { ' [matches -ExpectedSha256]' } else { '' }
            Show-VopMessage -Message "  $($e.CommonName)$match"
            Show-VopMessage -Message "    SHA-256 $(Format-VopFingerprint $e.Sha256)"
            Show-VopMessage -Message "    store $($e.Store): $($e.Location); expires $($e.NotAfter.ToString('u')) ($flag)"
        }
    }
    if ($SkipProbe) {
        Show-VopMessage -Message 'Probe: skipped.'
    } else {
        $probe = Invoke-VopProbe -ProbeHost $ProbeHost -ExpectedSha256 $Sha256 -TimeoutSec $Config.ProbeTimeout
        $text = switch ($probe.Outcome) {
            'Pass' { 'reachable, inspected by this appliance (status check only; enrollment is completed with -Action Verify)' }
            'TlsFailed' { "reachable, TLS validation failed: $($probe.Message)" }
            'Unreachable' { 'not reachable (not enrolled yet, not armed, or not on a vOPNsense network)' }
            default { "reachable, not verified: $($probe.Message)" }
        }
        Show-VopMessage -Message "Probe $($ProbeHost): $text"
    }
    if ($Sha256 -and -not ($entries | Where-Object { $_.Sha256 -eq $Sha256 })) {
        Show-VopMessage -Level Warn -Message "SHA-256 $(Format-VopFingerprint $Sha256) is not installed."
        return 6
    }
    return 0
}

function Invoke-VopCaTool {
    <# Entry point: validates arguments, detects the OS and dispatches the action. Returns the exit code. #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [ValidateSet('Install', 'Verify', 'Status', 'Remove')]
        [string] $Action = 'Status',
        [string] $CertificatePath,
        [string] $ExpectedSha256,
        [string] $ProbeHost = 'enroll-probe.vopnsense.internal',
        [switch] $SkipProbe,
        [switch] $NonInteractive,
        [switch] $Consent
    )
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    try {
        $config = Get-VopConfig
        $sha = ConvertTo-VopNormalizedFingerprint -Fingerprint $ExpectedSha256
        if ($ExpectedSha256 -and -not $sha) {
            Show-VopMessage -Level Error -Message '-ExpectedSha256 must be a SHA-256 fingerprint (64 hex digits; colons and spaces are allowed).'
            return 2
        }
        if ($Action -ne 'Status' -and -not $sha) {
            Show-VopMessage -Level Error -Message "-Action $Action requires -ExpectedSha256 <fingerprint shown on the vOPNsense administrator's screen>. A fingerprint from the download page or the package itself is not sufficient. No changes were made."
            return 2
        }
        if ($ProbeHost -notmatch '^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?$') {
            Show-VopMessage -Level Error -Message "-ProbeHost '$ProbeHost' is not a host name."
            return 2
        }
        $platform = Get-VopPlatform -OsReleasePath $config.OsReleasePath
        if ($platform.Name -eq 'Unsupported') {
            Show-VopMessage -Level Error -Message "Unsupported system: $($platform.Reason). Supported: Windows, Ubuntu/Debian and macOS with PowerShell 7.2 or later."
            return 1
        }
        switch ($Action) {
            'Install' {
                return Invoke-VopInstall -Platform $platform.Name -Config $config -CertificatePath $CertificatePath -Sha256 $sha -ProbeHost $ProbeHost -SkipProbe:$SkipProbe -NonInteractive:$NonInteractive -Consent:$Consent
            }
            'Verify' { return Invoke-VopVerify -Platform $platform.Name -Config $config -Sha256 $sha -ProbeHost $ProbeHost -SkipProbe:$SkipProbe }
            'Remove' { return Invoke-VopRemove -Platform $platform.Name -Config $config -Sha256 $sha -NonInteractive:$NonInteractive -Consent:$Consent }
            default { return Invoke-VopStatus -Platform $platform.Name -Config $config -Sha256 ([string]$sha) -ProbeHost $ProbeHost -SkipProbe:$SkipProbe }
        }
    } catch {
        Show-VopMessage -Level Error -Message "Unexpected failure: $($_.Exception.Message)"
        return 1
    }
}

# Run only when invoked as a script, not when dot-sourced (tests dot-source this file).
if ($MyInvocation.InvocationName -ne '.') {
    exit (Invoke-VopCaTool @PSBoundParameters)
}
