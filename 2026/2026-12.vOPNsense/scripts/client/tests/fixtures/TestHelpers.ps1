# Test helpers for the vOPNsense client trust utility (CERT-003, CERT-004, CERT-005).
# Every certificate and key is generated in memory at test time; nothing here
# touches a real trust store, sudo or the network beyond 127.0.0.1.

using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates

function New-TestKey {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper; creates in-memory or temporary test objects only.')]
    param()
    return [ECDsa]::Create([ECCurve+NamedCurves]::nistP256)
}

function New-TestCa {
    <# Creates a self-signed CA shaped like the vOPNsense inspection CA (design 16.1). #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper; creates in-memory or temporary test objects only.')]
    param(
        [string] $Subject = 'CN=vOPNsense Inspection CA 1 (test), O=vOPNsense appliance test',
        [DateTimeOffset] $NotBefore = [DateTimeOffset]::UtcNow.AddHours(-1),
        [DateTimeOffset] $NotAfter = [DateTimeOffset]::UtcNow.AddYears(5),
        [bool] $IsCa = $true,
        [bool] $BasicConstraintsCritical = $true,
        [bool] $IncludeBasicConstraints = $true,
        [X509KeyUsageFlags] $KeyUsage = ([X509KeyUsageFlags]::KeyCertSign -bor [X509KeyUsageFlags]::CrlSign),
        [bool] $IncludeKeyUsage = $true,
        [switch] $Rsa
    )
    if ($Rsa) {
        $key = [RSA]::Create(2048)
        $req = [CertificateRequest]::new($Subject, $key, [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1)
    } else {
        $key = New-TestKey
        $req = [CertificateRequest]::new($Subject, $key, [HashAlgorithmName]::SHA256)
    }
    if ($IncludeBasicConstraints) {
        $req.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($IsCa, $IsCa, 0, $BasicConstraintsCritical))
    }
    if ($IncludeKeyUsage) {
        $req.CertificateExtensions.Add([X509KeyUsageExtension]::new($KeyUsage, $true))
    }
    $req.CertificateExtensions.Add([X509SubjectKeyIdentifierExtension]::new($req.PublicKey, $false))
    $cert = $req.CreateSelfSigned($NotBefore, $NotAfter)
    # Keep the signing key reachable for issuing test leaves, but hand out a public-only object.
    $script:TestCaKeys[[X509CertificateLoader]::LoadCertificate($cert.RawData).Thumbprint] = $cert
    return [X509CertificateLoader]::LoadCertificate($cert.RawData)
}

$script:TestCaKeys = @{}

function Get-TestSigningCa {
    param([Parameter(Mandatory)] [X509Certificate2] $Certificate)
    return $script:TestCaKeys[$Certificate.Thumbprint]
}

function New-TestIssuedCertificate {
    <# Creates a certificate signed by $Issuer (a CA created by New-TestCa). #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper; creates in-memory or temporary test objects only.')]
    param(
        [Parameter(Mandatory)] [X509Certificate2] $Issuer,
        [string] $Subject = 'CN=leaf.test',
        [bool] $IsCa = $false,
        [string[]] $DnsNames = @(),
        [string[]] $IpAddresses = @(),
        [switch] $WithPrivateKey
    )
    $key = New-TestKey
    $req = [CertificateRequest]::new($Subject, $key, [HashAlgorithmName]::SHA256)
    $req.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($IsCa, $false, 0, $true))
    $usage = if ($IsCa) { [X509KeyUsageFlags]::KeyCertSign } else { [X509KeyUsageFlags]::DigitalSignature }
    $req.CertificateExtensions.Add([X509KeyUsageExtension]::new($usage, $true))
    if ($DnsNames -or $IpAddresses) {
        $san = [SubjectAlternativeNameBuilder]::new()
        foreach ($d in $DnsNames) { $san.AddDnsName($d) }
        foreach ($i in $IpAddresses) { $san.AddIpAddress([Net.IPAddress]::Parse($i)) }
        $req.CertificateExtensions.Add($san.Build())
        $eku = [OidCollection]::new(); $null = $eku.Add([Oid]::new('1.3.6.1.5.5.7.3.1'))
        $req.CertificateExtensions.Add([X509EnhancedKeyUsageExtension]::new($eku, $false))
    }
    $serial = [byte[]]::new(16); [RandomNumberGenerator]::Fill($serial); $serial[0] = $serial[0] -band 0x7F
    $notAfter = [DateTimeOffset]::new($Issuer.NotAfter.ToUniversalTime()).AddMinutes(-1)
    $signer = Get-TestSigningCa $Issuer
    $cert = $req.Create($signer, [DateTimeOffset]::UtcNow.AddMinutes(-30), $notAfter, $serial)
    if ($WithPrivateKey) {
        $withKey = [ECDsaCertificateExtensions]::CopyWithPrivateKey($cert, $key)
        # Round-trip through PKCS#12 so SslStream can use the key on every platform.
        $pfx = $withKey.Export([X509ContentType]::Pfx, 'test')
        return [X509CertificateLoader]::LoadPkcs12($pfx, 'test', [X509KeyStorageFlags]::Exportable)
    }
    return $cert
}

function ConvertTo-TestPem {
    param([Parameter(Mandatory)] [byte[]] $Der)
    $b64 = [Convert]::ToBase64String($Der)
    $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }
    return "-----BEGIN CERTIFICATE-----`n$($lines -join "`n")`n-----END CERTIFICATE-----`n"
}

function Get-TestSha256 {
    param([Parameter(Mandatory)] [X509Certificate2] $Certificate)
    return [Convert]::ToHexString([SHA256]::HashData($Certificate.RawData))
}

function Save-TestPem {
    param([Parameter(Mandatory)] [X509Certificate2] $Certificate, [Parameter(Mandatory)] [string] $Path)
    [IO.File]::WriteAllText($Path, (ConvertTo-TestPem -Der $Certificate.RawData))
    return $Path
}

function Save-TestDer {
    param([Parameter(Mandatory)] [X509Certificate2] $Certificate, [Parameter(Mandatory)] [string] $Path)
    [IO.File]::WriteAllBytes($Path, $Certificate.RawData)
    return $Path
}

function Start-TestTlsServer {
    <#
    One-shot HTTPS responder on 127.0.0.1 in a thread job. Mode:
      probe      valid probe JSON echoing the nonce, with X-Vop-Probe header
      status404  HTTP 404
    Returns @{ Port; Job; Listener }. Stop it with Stop-TestTlsServer.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper; creates in-memory or temporary test objects only.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseUsingScopeModifierInNewRunspaces', '', Justification = 'Values are passed through -ArgumentList.')]
    param(
        [Parameter(Mandatory)] [X509Certificate2] $ServerCertificate,
        [Parameter(Mandatory)] [string] $CaSha256,
        [X509Certificate2] $ChainCertificate,
        [string] $Mode = 'probe'
    )
    $extra = [X509Certificate2Collection]::new()
    if ($ChainCertificate) { $null = $extra.Add($ChainCertificate) }
    $context = [Net.Security.SslStreamCertificateContext]::Create($ServerCertificate, $extra, $true)
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $job = Start-ThreadJob -ArgumentList $listener, $context, $CaSha256, $Mode -ScriptBlock {
        param($listener, $context, $caSha, $mode)
        $tcp = $null
        try {
            $tcp = $listener.AcceptTcpClient()
            $ssl = [Net.Security.SslStream]::new($tcp.GetStream(), $false)
            $options = [Net.Security.SslServerAuthenticationOptions]::new()
            $options.ServerCertificateContext = $context
            $null = $ssl.AuthenticateAsServerAsync($options).GetAwaiter().GetResult()
            $reader = [IO.StreamReader]::new($ssl)
            $requestLine = $reader.ReadLine()
            while ($reader.ReadLine()) { }
            $nonce = [regex]::Match($requestLine, 'nonce=([0-9a-f]+)').Groups[1].Value
            if ($mode -eq 'status404') {
                $status = '404 Not Found'; $body = 'no'; $extra = ''
            } else {
                $status = '200 OK'
                $body = '{"vop_probe":1,"nonce":"' + $nonce + '","ca_fp":"' + $caSha + '","inspected":true,"client":"127.0.0.1"}'
                $extra = "X-Vop-Probe: 0a1b2c3d4e5f60718293a4b5c6d7e8f9`r`n"
            }
            $bytes = [Text.Encoding]::UTF8.GetBytes($body)
            $head = "HTTP/1.1 $status`r`nContent-Type: application/json`r`nContent-Length: $($bytes.Length)`r`n$extra" + "Connection: close`r`n`r`n"
            $hb = [Text.Encoding]::ASCII.GetBytes($head)
            $ssl.Write($hb, 0, $hb.Length); $ssl.Write($bytes, 0, $bytes.Length); $ssl.Flush()
            $ssl.Dispose()
            return 'served'
        } catch {
            return "server: $($_.Exception.Message)"
        } finally {
            if ($tcp) { $tcp.Dispose() }
            $listener.Stop()
        }
    }
    return [pscustomobject]@{ Port = $listener.LocalEndpoint.Port; Job = $job; Listener = $listener }
}

function Stop-TestTlsServer {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper; creates in-memory or temporary test objects only.')]
    param([Parameter(Mandatory)] $Server)
    $Server.Listener.Stop()
    $null = Wait-Job -Job $Server.Job -Timeout 10
    $out = Receive-Job -Job $Server.Job -ErrorAction SilentlyContinue
    Remove-Job -Job $Server.Job -Force
    return $out
}

function New-FakeStoreState {
    <#
    In-memory state for the mocked OS store commands. UbuntuBase holds an
    unrelated root that must survive every operation.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper; creates in-memory or temporary test objects only.')]
    param([Parameter(Mandatory)] [string] $Root)
    $certDir = Join-Path $Root 'ca-certificates'
    $null = New-Item -ItemType Directory -Path $certDir -Force
    $unrelated = New-TestCa -Subject 'CN=Unrelated Root CA, O=Somebody Else'
    $basePem = ConvertTo-TestPem -Der $unrelated.RawData
    $bundle = Join-Path $Root 'ca-certificates.crt'
    [IO.File]::WriteAllText($bundle, $basePem)
    return [pscustomobject]@{
        Root          = $Root
        Config        = @{
            OsReleasePath = (Join-Path $Root 'os-release')
            UbuntuCertDir = $certDir
            UbuntuBundle  = $bundle
            MacKeychain   = '/Library/Keychains/System.keychain'
            LogFile       = (Join-Path $Root 'log/enrollment.log')
            SubjectPrefix = 'vOPNsense Inspection CA'
            ProbeTimeout  = 5
        }
        BasePem       = $basePem
        Unrelated     = $unrelated
        SudoAllowed   = $true
        FailCommands  = [Collections.Generic.List[string]]::new()
        Commands      = [Collections.Generic.List[string]]::new()
        MacStore      = [Collections.Generic.List[object]]::new()
        MacTrusted    = [Collections.Generic.List[string]]::new()
        MacSkipTrust  = $false
        WinStore      = [Collections.Generic.List[object]]::new()
        UbuntuSkipBundle = $false
        NonPromptingSudo = 0
    }
}

function ConvertTo-TestTrustPlist {
    <# XML plist in the shape written by `security trust-settings-export -d`. #>
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Thumbprints,
        [string[]] $Denied = @()
    )
    $entries = foreach ($t in $Thumbprints) {
        "<key>$t</key><dict><key>issuerName</key><data>AA==</data><key>modDate</key><date>2026-12-01T00:00:00Z</date><key>serialNumber</key><data>AQ==</data><key>trustSettings</key><array/></dict>"
    }
    $entries += foreach ($t in $Denied) {
        "<key>$t</key><dict><key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>3</integer></dict></array></dict>"
    }
    return @"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>trustList</key>
<dict>
$($entries -join "`n")
</dict>
<key>trustVersion</key>
<integer>1</integer>
</dict>
</plist>
"@
}

function Invoke-FakeNative {
    <# Simulates sudo, install, rm, update-ca-certificates and security against a FakeStoreState. #>
    param(
        [Parameter(Mandatory)] $State,
        [Parameter(Mandatory)] [string] $FilePath,
        [string[]] $ArgumentList = @()
    )
    $State.Commands.Add((@($FilePath) + $ArgumentList) -join ' ')
    $ok = [pscustomobject]@{ ExitCode = 0; Output = @() }
    $fail = [pscustomobject]@{ ExitCode = 1; Output = @("$FilePath failed (simulated)") }
    if ($FilePath -eq 'sudo') {
        if ($ArgumentList[0] -eq '-n') {
            $State.NonPromptingSudo++
            $ArgumentList = @($ArgumentList | Select-Object -Skip 1)
        }
        if ($ArgumentList[-1] -eq '-v') {
            if ($State.SudoAllowed) { return $ok } else { return $fail }
        }
        if (-not $State.SudoAllowed) { return $fail }
        return Invoke-FakeNative -State $State -FilePath $ArgumentList[0] -ArgumentList @($ArgumentList | Select-Object -Skip 1)
    }
    if ($State.FailCommands -contains $FilePath) { return $fail }
    switch ($FilePath) {
        'install' {
            Copy-Item -LiteralPath $ArgumentList[2] -Destination $ArgumentList[3] -Force
            return $ok
        }
        'rm' {
            Remove-Item -LiteralPath $ArgumentList[-1] -Force -ErrorAction SilentlyContinue
            return $ok
        }
        'update-ca-certificates' {
            $text = $State.BasePem
            if (-not $State.UbuntuSkipBundle) {
                foreach ($f in Get-ChildItem -LiteralPath $State.Config.UbuntuCertDir -Filter '*.crt' -File) {
                    $text += [IO.File]::ReadAllText($f.FullName)
                }
            }
            [IO.File]::WriteAllText($State.Config.UbuntuBundle, $text)
            return $ok
        }
        'security' {
            switch ($ArgumentList[0]) {
                'find-certificate' {
                    $out = foreach ($c in $State.MacStore) {
                        "SHA-256 hash: $(Get-TestSha256 $c)"
                        "SHA-1 hash: $($c.Thumbprint)"
                        (ConvertTo-TestPem -Der $c.RawData) -split "`n"
                    }
                    return [pscustomobject]@{ ExitCode = 0; Output = @($out) }
                }
                'add-trusted-cert' {
                    $c = [X509CertificateLoader]::LoadCertificateFromFile($ArgumentList[-1])
                    if (-not (@($State.MacStore | Where-Object { $_.Thumbprint -eq $c.Thumbprint }).Count)) { $State.MacStore.Add($c) }
                    if (-not $State.MacSkipTrust -and $State.MacTrusted -notcontains $c.Thumbprint) {
                        $State.MacTrusted.Add($c.Thumbprint)
                    }
                    return $ok
                }
                'remove-trusted-cert' {
                    $c = [X509CertificateLoader]::LoadCertificateFromFile($ArgumentList[-1])
                    if (-not $State.MacTrusted.Remove($c.Thumbprint)) { return $fail }
                    return $ok
                }
                'delete-certificate' {
                    $thumb = $ArgumentList[2]
                    $hit = @($State.MacStore | Where-Object { $_.Thumbprint -eq $thumb })
                    foreach ($h in $hit) { $null = $State.MacStore.Remove($h) }
                    if ($hit.Count -eq 0) { return $fail }
                    return $ok
                }
                'trust-settings-export' {
                    if ($State.MacTrusted.Count -eq 0) {
                        return [pscustomobject]@{ ExitCode = 1; Output = @('SecTrustSettingsCreateExternalRepresentation: No Trust Settings were found.') }
                    }
                    [IO.File]::WriteAllText($ArgumentList[-1], (ConvertTo-TestTrustPlist -Thumbprints $State.MacTrusted))
                    return $ok
                }
            }
        }
    }
    return [pscustomobject]@{ ExitCode = 127; Output = @("unexpected command $FilePath") }
}
