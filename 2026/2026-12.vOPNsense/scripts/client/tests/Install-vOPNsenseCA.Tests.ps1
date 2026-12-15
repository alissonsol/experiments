<#PSScriptInfo
.VERSION 2026.12.15
.GUID 4231ff25-de29-41f8-87fc-db23a4c30e57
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

# Pester tests for Install-vOPNsenseCA.ps1 (CERT-003, CERT-004, CERT-005; AT-35 unit level).
# All trust-store, elevation and external commands are mocked. The real trust
# store is never modified; certificates are generated in memory at test time.

BeforeAll {
    $script:ScriptPath = (Resolve-Path (Join-Path -Path $PSScriptRoot -ChildPath '..' -AdditionalChildPath 'Install-vOPNsenseCA.ps1')).Path
    . $script:ScriptPath
    . (Join-Path -Path $PSScriptRoot -ChildPath 'fixtures' -AdditionalChildPath 'TestHelpers.ps1')

    $script:Work = Join-Path ([IO.Path]::GetTempPath()) ('vop-pester-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $script:Work

    # Certificates used across the suite.
    $script:Ca = New-TestCa
    $script:CaSha = Get-TestSha256 $script:Ca
    $script:Ca2 = New-TestCa -Subject 'CN=vOPNsense Inspection CA 2 (test), O=vOPNsense appliance test'
    $script:Ca2Sha = Get-TestSha256 $script:Ca2
    $script:CaPem = Save-TestPem $script:Ca (Join-Path $script:Work 'ca.crt')
    $script:CaDer = Save-TestDer $script:Ca (Join-Path $script:Work 'ca.cer')

    # Trusted only by child processes started with SSL_CERT_FILE, never in a real store.
    $script:TrustedCa = New-TestCa -Subject 'CN=vOPNsense Inspection CA 9 (probe), O=vOPNsense appliance test'
    $script:TrustedCaSha = Get-TestSha256 $script:TrustedCa
    $script:TrustedBundle = Save-TestPem $script:TrustedCa (Join-Path $script:Work 'trusted.pem')

    function script:Invoke-ChildProbe([int] $Port, [string] $Expected, [switch] $Raw) {
        # .NET reads SSL_CERT_FILE once per process, so the trusted case runs in a child pwsh.
        $call = if ($Raw) { "Invoke-VopHttpsGet -Uri 'https://127.0.0.1:$Port/probe?nonce=ab' -TimeoutSec 10" }
        else { "Invoke-VopProbe -ProbeHost '127.0.0.1:$Port' -ExpectedSha256 '$Expected' -TimeoutSec 10" }
        $saved = $env:SSL_CERT_FILE
        try {
            $env:SSL_CERT_FILE = $script:TrustedBundle
            $json = & ([Diagnostics.Process]::GetCurrentProcess().MainModule.FileName) -NoProfile -NonInteractive -Command ". '$($script:ScriptPath)'; $call | ConvertTo-Json -Compress"
        } finally {
            $env:SSL_CERT_FILE = $saved
        }
        return ($json | Select-Object -Last 1 | ConvertFrom-Json)
    }

    $script:Messages = [Collections.Generic.List[string]]::new()
    function script:Get-MessageText { return ($script:Messages -join "`n") }
}

AfterAll {
    Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'Fingerprint helpers' {
    It 'normalises case, colons, spaces and dashes' {
        $grouped = Format-VopFingerprint $script:CaSha
        $grouped | Should -Match '^([0-9A-F]{2}:){31}[0-9A-F]{2}$'
        ConvertTo-VopNormalizedFingerprint $grouped.ToLowerInvariant() | Should -Be $script:CaSha
        ConvertTo-VopNormalizedFingerprint ($script:CaSha.Insert(8, ' ').Insert(4, '-')) | Should -Be $script:CaSha
    }
    It 'rejects values that are not SHA-256' {
        ConvertTo-VopNormalizedFingerprint 'abc' | Should -BeNullOrEmpty
        ConvertTo-VopNormalizedFingerprint ('Z' * 64) | Should -BeNullOrEmpty
        ConvertTo-VopNormalizedFingerprint '' | Should -BeNullOrEmpty
        ConvertTo-VopNormalizedFingerprint $null | Should -BeNullOrEmpty
    }
    It 'hashes RawData with SHA-256' {
        ConvertTo-VopSha256Hex -Bytes $script:Ca.RawData | Should -Be $script:CaSha
    }
    It 'round-trips PEM' {
        $pem = ConvertTo-VopPem -Der $script:Ca.RawData
        $ders = ConvertFrom-VopPem -Text $pem
        $ders.Count | Should -Be 1
        [Convert]::ToHexString([byte[]]$ders[0]) | Should -Be ([Convert]::ToHexString($script:Ca.RawData))
    }
    It 'skips undecodable PEM blocks' {
        $ders = ConvertFrom-VopPem -Text "-----BEGIN CERTIFICATE-----`nA===`n-----END CERTIFICATE-----"
        $ders.Count | Should -Be 0
    }
    It 'creates nonces of 128 bits' {
        Get-VopNonce | Should -Match '^[0-9a-f]{32}$'
    }
}

Describe 'Get-VopConfig' {
    It 'returns the documented system paths' {
        $c = Get-VopConfig
        $c.UbuntuCertDir | Should -Be '/usr/local/share/ca-certificates'
        $c.UbuntuBundle | Should -Be '/etc/ssl/certs/ca-certificates.crt'
        $c.MacKeychain | Should -Be '/Library/Keychains/System.keychain'
        $c.SubjectPrefix | Should -Be 'vOPNsense Inspection CA'
    }
    It 'places the log under XDG_STATE_HOME when set' -Skip:$IsWindows {
        $saved = $env:XDG_STATE_HOME
        try {
            $env:XDG_STATE_HOME = $script:Work
            (Get-VopConfig).LogFile | Should -Be (Join-Path -Path $script:Work -ChildPath 'vopnsense' -AdditionalChildPath 'enrollment.log')
            $env:XDG_STATE_HOME = ''
            (Get-VopConfig).LogFile | Should -Match 'vopnsense[/\\]enrollment\.log$'
        } finally {
            $env:XDG_STATE_HOME = $saved
        }
    }
}

Describe 'Get-VopPlatform' {
    BeforeAll {
        $script:OsRel = Join-Path $script:Work 'os-release'
    }
    It 'detects Windows and macOS' {
        (Get-VopPlatform -WindowsOS $true -MacOS $false -LinuxOS $false).Name | Should -Be 'Windows'
        (Get-VopPlatform -WindowsOS $false -MacOS $true -LinuxOS $false).Name | Should -Be 'MacOS'
    }
    It 'accepts Ubuntu' {
        Set-Content -LiteralPath $script:OsRel -Value @('NAME="Ubuntu"', 'ID=ubuntu', 'ID_LIKE=debian')
        (Get-VopPlatform -WindowsOS $false -MacOS $false -LinuxOS $true -OsReleasePath $script:OsRel).Name | Should -Be 'Ubuntu'
    }
    It 'accepts the Debian family through ID_LIKE' {
        Set-Content -LiteralPath $script:OsRel -Value @('ID=linuxmint', 'ID_LIKE="ubuntu debian"')
        (Get-VopPlatform -WindowsOS $false -MacOS $false -LinuxOS $true -OsReleasePath $script:OsRel).Name | Should -Be 'Ubuntu'
    }
    It 'refuses other distributions with a clear reason' {
        Set-Content -LiteralPath $script:OsRel -Value @('ID=fedora', 'PRETTY_NAME="Fedora Linux 45"')
        $p = Get-VopPlatform -WindowsOS $false -MacOS $false -LinuxOS $true -OsReleasePath $script:OsRel
        $p.Name | Should -Be 'Unsupported'
        $p.Reason | Should -Match 'Fedora Linux 45'
        Set-Content -LiteralPath $script:OsRel -Value @('ID=arch')
        (Get-VopPlatform -WindowsOS $false -MacOS $false -LinuxOS $true -OsReleasePath $script:OsRel).Reason | Should -Match "'arch'"
    }
    It 'refuses Linux without os-release and unknown systems' {
        (Get-VopPlatform -WindowsOS $false -MacOS $false -LinuxOS $true -OsReleasePath (Join-Path $script:Work 'none')).Reason | Should -Match 'missing'
        (Get-VopPlatform -WindowsOS $false -MacOS $false -LinuxOS $false).Name | Should -Be 'Unsupported'
    }
    It 'detects this host with the default arguments' {
        (Get-VopPlatform).Name | Should -BeIn @('Windows', 'Ubuntu', 'MacOS', 'Unsupported')
    }
}

Describe 'Read-VopCertificateFile' {
    It 'reads PEM and DER' {
        (Read-VopCertificateFile -Path $script:CaPem).Certificate.Thumbprint | Should -Be $script:Ca.Thumbprint
        (Read-VopCertificateFile -Path $script:CaDer).Certificate.Thumbprint | Should -Be $script:Ca.Thumbprint
    }
    It 'rejects a missing, empty or oversized file' {
        (Read-VopCertificateFile -Path (Join-Path $script:Work 'missing.crt')).Error | Should -Match 'not found'
        $empty = Join-Path $script:Work 'empty.crt'; Set-Content -LiteralPath $empty -Value $null -NoNewline
        (Read-VopCertificateFile -Path $empty).Error | Should -Match 'empty'
        $big = Join-Path $script:Work 'big.crt'; [IO.File]::WriteAllBytes($big, [byte[]]::new(1MB + 1))
        (Read-VopCertificateFile -Path $big).Error | Should -Match 'too large'
    }
    It 'rejects PEM with a private key' {
        $f = Join-Path $script:Work 'withkey.pem'
        $key = New-TestKey
        [IO.File]::WriteAllText($f, (ConvertTo-TestPem -Der $script:Ca.RawData) + $key.ExportPkcs8PrivateKeyPem())
        (Read-VopCertificateFile -Path $f).Error | Should -Match 'PRIVATE KEY'
    }
    It 'rejects PKCS#12 even without a password hint' {
        $key = New-TestKey
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=vOPNsense Inspection CA 1 (pfx)', $key, 'SHA256')
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $withKey = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddHours(-1), [DateTimeOffset]::UtcNow.AddYears(1))
        $f = Join-Path $script:Work 'ca.pfx'
        [IO.File]::WriteAllBytes($f, $withKey.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'pw'))
        (Read-VopCertificateFile -Path $f).Error | Should -Match 'PKCS#12|not a certificate'
    }
    It 'rejects files with several certificates' {
        $f = Join-Path $script:Work 'two.pem'
        [IO.File]::WriteAllText($f, (ConvertTo-TestPem -Der $script:Ca.RawData) + (ConvertTo-TestPem -Der $script:Ca2.RawData))
        (Read-VopCertificateFile -Path $f).Error | Should -Match 'exactly one'
    }
    It 'rejects garbage' {
        $f = Join-Path $script:Work 'garbage.cer'
        [IO.File]::WriteAllBytes($f, [byte[]](1..200))
        (Read-VopCertificateFile -Path $f).Error | Should -Match 'not a certificate|malformed'
    }
    It 'rejects a structurally broken DER certificate' {
        $f = Join-Path $script:Work 'broken.cer'
        $bytes = [byte[]]$script:Ca.RawData.Clone()
        $bytes = $bytes[0..($bytes.Length - 20)]
        [IO.File]::WriteAllBytes($f, $bytes)
        (Read-VopCertificateFile -Path $f).Error | Should -Not -BeNullOrEmpty
    }
    It 'reports a loader failure as malformed' {
        Mock ConvertTo-VopCertificate { throw 'bad encoding' }
        (Read-VopCertificateFile -Path $script:CaDer).Error | Should -Match 'malformed: bad encoding'
    }
    It 'rejects a certificate that carries a private key' {
        Mock ConvertTo-VopCertificate { [pscustomobject]@{ HasPrivateKey = $true } }
        (Read-VopCertificateFile -Path $script:CaDer).Error | Should -Match 'private key'
    }
}

Describe 'Test-VopCaCertificate' {
    It 'accepts a valid ECDSA and RSA vOPNsense CA' {
        (Test-VopCaCertificate -Certificate $script:Ca -ExpectedSha256 $script:CaSha).Valid | Should -BeTrue
        $rsa = New-TestCa -Rsa
        (Test-VopCaCertificate -Certificate $rsa -ExpectedSha256 (Get-TestSha256 $rsa)).Valid | Should -BeTrue
    }
    It 'rejects a wrong fingerprint' {
        $r = Test-VopCaCertificate -Certificate $script:Ca -ExpectedSha256 $script:Ca2Sha
        $r.Valid | Should -BeFalse
        $r.Errors -join ' ' | Should -Match 'fingerprint mismatch'
    }
    It 'rejects an expired CA' {
        $c = New-TestCa -NotBefore ([DateTimeOffset]::UtcNow.AddYears(-2)) -NotAfter ([DateTimeOffset]::UtcNow.AddDays(-1))
        (Test-VopCaCertificate -Certificate $c -ExpectedSha256 (Get-TestSha256 $c)).Errors -join ' ' | Should -Match 'expired'
    }
    It 'rejects a CA that is not valid yet' {
        $c = New-TestCa -NotBefore ([DateTimeOffset]::UtcNow.AddDays(2)) -NotAfter ([DateTimeOffset]::UtcNow.AddYears(1))
        (Test-VopCaCertificate -Certificate $c -ExpectedSha256 (Get-TestSha256 $c)).Errors -join ' ' | Should -Match 'not valid yet'
    }
    It 'rejects a non-CA leaf' {
        $leaf = New-TestIssuedCertificate -Issuer $script:Ca
        $r = Test-VopCaCertificate -Certificate $leaf -ExpectedSha256 (Get-TestSha256 $leaf)
        $r.Errors -join ' ' | Should -Match 'CA=false'
        $r.Errors -join ' ' | Should -Match 'subject and issuer differ'
    }
    It 'rejects an intermediate CA (not self-signed)' {
        $int = New-TestIssuedCertificate -Issuer $script:Ca -Subject 'CN=vOPNsense Inspection CA 7 (int)' -IsCa $true
        (Test-VopCaCertificate -Certificate $int -ExpectedSha256 (Get-TestSha256 $int)).Errors -join ' ' | Should -Match 'not a self-signed root'
    }
    It 'rejects non-critical, missing or CA=false BasicConstraints' {
        $c = New-TestCa -BasicConstraintsCritical $false
        (Test-VopCaCertificate -Certificate $c -ExpectedSha256 (Get-TestSha256 $c)).Errors -join ' ' | Should -Match 'not marked critical'
        $c = New-TestCa -IncludeBasicConstraints $false
        (Test-VopCaCertificate -Certificate $c -ExpectedSha256 (Get-TestSha256 $c)).Errors -join ' ' | Should -Match 'BasicConstraints is missing'
        $c = New-TestCa -IsCa $false
        (Test-VopCaCertificate -Certificate $c -ExpectedSha256 (Get-TestSha256 $c)).Errors -join ' ' | Should -Match 'CA=false'
    }
    It 'requires keyCertSign' {
        $c = New-TestCa -IncludeKeyUsage $false
        (Test-VopCaCertificate -Certificate $c -ExpectedSha256 (Get-TestSha256 $c)).Errors -join ' ' | Should -Match 'KeyUsage is missing'
        $c = New-TestCa -KeyUsage ([System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature)
        (Test-VopCaCertificate -Certificate $c -ExpectedSha256 (Get-TestSha256 $c)).Errors -join ' ' | Should -Match 'does not include keyCertSign'
    }
    It 'rejects a tampered signature even when the fingerprint matches the tampered bytes' {
        $bytes = [byte[]]$script:Ca.RawData.Clone()
        $bytes[$bytes.Length - 3] = $bytes[$bytes.Length - 3] -bxor 0x01
        $t = ConvertTo-VopCertificate -Der $bytes
        $r = Test-VopCaCertificate -Certificate $t -ExpectedSha256 (ConvertTo-VopSha256Hex $bytes)
        $r.Valid | Should -BeFalse
        $r.Errors -join ' ' | Should -Match 'self-signature does not verify'
    }
    It 'rejects signature algorithms outside RSA PKCS#1 and ECDSA (e.g. RSA-PSS)' {
        $key = [System.Security.Cryptography.RSA]::Create(2048)
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=vOPNsense Inspection CA 5 (pss)', $key, 'SHA256', [System.Security.Cryptography.RSASignaturePadding]::Pss)
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('KeyCertSign', $true))
        $c = ConvertTo-VopCertificate -Der ($req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddHours(-1), [DateTimeOffset]::UtcNow.AddYears(1))).RawData
        (Test-VopCaCertificate -Certificate $c -ExpectedSha256 (Get-TestSha256 $c)).Errors -join ' ' | Should -Match 'unsupported signature algorithm 1.2.840.113549.1.1.10'
    }
    It 'verifies a genuine self-signature explicitly' {
        Test-VopSelfSignature -Certificate $script:Ca | Should -BeNullOrEmpty
        Test-VopSelfSignature -Certificate (New-TestCa -Rsa) | Should -BeNullOrEmpty
    }
    It 'reports a certificate that carries a private key' {
        $key = New-TestKey
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=vOPNsense Inspection CA 3', $key, 'SHA256')
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('KeyCertSign', $true))
        $c = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddHours(-1), [DateTimeOffset]::UtcNow.AddYears(1))
        (Test-VopCaCertificate -Certificate $c -ExpectedSha256 (Get-TestSha256 $c)).Errors -join ' ' | Should -Match 'private key'
    }
}

Describe 'Actions' {
    BeforeEach {
        $script:Messages.Clear()
        $root = Join-Path $script:Work ('store-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $root
        $script:Fake = New-FakeStoreState -Root $root
        $script:Platform = 'Ubuntu'
        $script:Privileged = $false
        $script:Answer = 'YES'
        $script:ProbeResult = [pscustomobject]@{ Outcome = 'Pass'; ExitCode = 0; Message = 'ok'; VerificationCode = 'ABCD-1234'; RootSha256 = $script:CaSha }

        Mock Show-VopMessage { $script:Messages.Add("$Level|$Message") }
        Mock Get-VopConfig { $script:Fake.Config }
        Mock Get-VopPlatform { [pscustomobject]@{ Name = $script:Platform; Reason = 'test reason' } }
        Mock Invoke-VopNative { Invoke-FakeNative -State $script:Fake -FilePath $FilePath -ArgumentList $ArgumentList }
        Mock Test-VopPrivileged { $script:Privileged }
        Mock Test-VopWindowsAdministrator { $script:Privileged }
        Mock Read-VopHost { $script:Answer }
        Mock Invoke-VopProbe { $script:ProbeResult }
        Mock Get-VopWindowsRootCertificate { $script:Fake.WinStore.ToArray() }
        Mock Import-VopWindowsRoot { $script:Fake.WinStore.Add([System.Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificateFromFile($Path)) }
        Mock Uninstall-VopWindowsRoot {
            $hit = @($script:Fake.WinStore | Where-Object { $_.Thumbprint -eq $Thumbprint })
            foreach ($h in $hit) { $null = $script:Fake.WinStore.Remove($h) }
        }

        function script:Get-LocalCertFile { @(Get-ChildItem -LiteralPath $script:Fake.Config.UbuntuCertDir -Filter '*.crt' -File) }
        function script:Get-BundleSha256 { foreach ($d in (ConvertFrom-VopPem -Text ([IO.File]::ReadAllText($script:Fake.Config.UbuntuBundle)))) { ConvertTo-VopSha256Hex -Bytes $d } }
        function script:Install-Ca([string] $sha = $script:CaSha, [string] $path = $script:CaPem) {
            Invoke-VopCaTool -Action Install -CertificatePath $path -ExpectedSha256 $sha -SkipProbe
        }
    }

    Context 'argument handling' {
        It 'refuses Install, Verify and Remove without -ExpectedSha256 (exit 2)' {
            Invoke-VopCaTool -Action Install -CertificatePath $script:CaPem | Should -Be 2
            Invoke-VopCaTool -Action Verify | Should -Be 2
            Invoke-VopCaTool -Action Remove | Should -Be 2
            Get-MessageText | Should -Match 'requires -ExpectedSha256'
            $script:Fake.Commands.Count | Should -Be 0
        }
        It 'refuses a malformed fingerprint (exit 2)' {
            Invoke-VopCaTool -Action Status -ExpectedSha256 'nothex' | Should -Be 2
        }
        It 'refuses a malformed probe host (exit 2)' {
            Invoke-VopCaTool -Action Status -ProbeHost 'evil/path?x' | Should -Be 2
        }
        It 'accepts host:port and bracketed IPv6 probe hosts' {
            Invoke-VopCaTool -Action Status -ProbeHost 'probe.example:8443' | Should -Be 0
            Invoke-VopCaTool -Action Status -ProbeHost '[::1]:443' | Should -Be 0
        }
        It 'refuses Install without -CertificatePath (exit 2)' {
            Invoke-VopCaTool -Action Install -ExpectedSha256 $script:CaSha | Should -Be 2
        }
        It 'fails clearly on an unsupported OS (exit 1)' {
            $script:Platform = 'Unsupported'
            Invoke-VopCaTool -Action Status | Should -Be 1
            Get-MessageText | Should -Match 'Unsupported system: test reason'
        }
        It 'turns unexpected exceptions into exit 1' {
            Mock Get-VopStoreEntry { throw 'boom' }
            Invoke-VopCaTool -Action Status | Should -Be 1
            Get-MessageText | Should -Match 'Unexpected failure: boom'
        }
    }

    Context 'Install on Ubuntu' {
        It 'installs, verifies the exact fingerprint, probes and prints the verification code (exit 0)' {
            Invoke-VopCaTool -Action Install -CertificatePath $script:CaPem -ExpectedSha256 (Format-VopFingerprint $script:CaSha).ToLowerInvariant() | Should -Be 0
            $files = Get-LocalCertFile
            $files.Count | Should -Be 1
            $files[0].Name | Should -Be ("vopnsense-{0}.crt" -f $script:CaSha.Substring(0, 16).ToLowerInvariant())
            Get-BundleSha256 | Should -Contain $script:CaSha
            Get-BundleSha256 | Should -Contain (Get-TestSha256 $script:Fake.Unrelated)
            $script:Fake.Commands | Should -Contain 'sudo -v'
            Get-MessageText | Should -Match 'Verification code: ABCD-1234'
            Get-MessageText | Should -Match 'Firefox'
            Get-MessageText | Should -Match 'system-wide trusted root'
            Get-MessageText | Should -Match 'decrypt HTTPS traffic'
            Should -Invoke Invoke-VopProbe -Times 1 -Exactly -ParameterFilter { $ExpectedSha256 -eq $script:CaSha }
            Get-Content $script:Fake.Config.LogFile -Raw | Should -Match '"result":"installed"'
        }
        It 'installs from DER as well' {
            Install-Ca -path $script:CaDer | Should -Be 0
            Get-BundleSha256 | Should -Contain $script:CaSha
        }
        It 'is idempotent for a repeated install (no second change, no consent)' {
            Install-Ca | Should -Be 0
            $script:Fake.Commands.Clear()
            $script:Answer = 'no'
            Install-Ca | Should -Be 0
            Get-MessageText | Should -Match 'Already installed'
            $script:Fake.Commands | Should -Not -Contain 'sudo -v'
            @($script:Fake.Commands | Where-Object { $_ -match 'install -m' }).Count | Should -Be 0
            (Get-LocalCertFile).Count | Should -Be 1
        }
        It 'honors denied consent (exit 5, no changes)' {
            $script:Answer = 'yes'
            Install-Ca | Should -Be 5
            (Get-LocalCertFile).Count | Should -Be 0
            $script:Fake.Commands.Count | Should -Be 0
            Get-MessageText | Should -Match 'Consent was not given'
        }
        It 'requires -Consent with -NonInteractive (exit 5)' {
            Invoke-VopCaTool -Action Install -CertificatePath $script:CaPem -ExpectedSha256 $script:CaSha -NonInteractive -SkipProbe | Should -Be 5
            (Get-LocalCertFile).Count | Should -Be 0
            Should -Invoke Read-VopHost -Times 0 -Exactly
        }
        It 'accepts -NonInteractive -Consent and uses non-prompting sudo' {
            Invoke-VopCaTool -Action Install -CertificatePath $script:CaPem -ExpectedSha256 $script:CaSha -NonInteractive -Consent -SkipProbe | Should -Be 0
            $script:Fake.Commands | Should -Contain 'sudo -n -v'
            $script:Fake.Commands | Should -Contain 'sudo -n update-ca-certificates'
            @($script:Fake.Commands | Where-Object { $_ -like 'sudo -n install -m 0644 *' }).Count | Should -Be 1
            @($script:Fake.Commands | Where-Object { $_ -like 'sudo *' -and $_ -notlike 'sudo -n *' }).Count | Should -Be 0
            Should -Invoke Read-VopHost -Times 0 -Exactly
        }
        It 'passes sudo -n to every store command of a non-interactive Remove' {
            Install-Ca | Should -Be 0
            $script:Fake.Commands.Clear()
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha -NonInteractive -Consent | Should -Be 0
            $script:Fake.Commands | Should -Contain 'sudo -n update-ca-certificates --fresh'
            @($script:Fake.Commands | Where-Object { $_ -like 'sudo *' -and $_ -notlike 'sudo -n *' }).Count | Should -Be 0
        }
        It 'honors denied elevation (exit 5, no changes)' {
            $script:Fake.SudoAllowed = $false
            Install-Ca | Should -Be 5
            (Get-LocalCertFile).Count | Should -Be 0
            Get-MessageText | Should -Match 'sudo\) was refused'
        }
        It 'runs without sudo when already privileged' {
            $script:Privileged = $true
            Install-Ca | Should -Be 0
            @($script:Fake.Commands | Where-Object { $_ -like 'sudo*' }).Count | Should -Be 0
        }
        It 'reports a failed copy without changes (exit 1)' {
            $script:Fake.FailCommands.Add('install')
            Install-Ca | Should -Be 1
            Get-MessageText | Should -Match 'No changes were made'
            (Get-LocalCertFile).Count | Should -Be 0
        }
        It 'rolls back its own file when store verification fails (exit 1)' {
            $script:Fake.UbuntuSkipBundle = $true
            Install-Ca | Should -Be 1
            (Get-LocalCertFile).Count | Should -Be 0
            Get-MessageText | Should -Match 'Rolled back the changes made by this run'
            $script:Fake.Commands | Should -Contain 'sudo update-ca-certificates --fresh'
            Get-Content $script:Fake.Config.LogFile -Raw | Should -Match '"result":"failed"'
        }
        It 'reports a partial change when the rollback fails too (exit 1)' {
            $script:Fake.FailCommands.Add('update-ca-certificates')
            Install-Ca | Should -Be 1
            Get-MessageText | Should -Match 'PARTIAL CHANGE'
            Get-MessageText | Should -Match '-Action Remove -ExpectedSha256'
        }
        It 'never rolls back a vopnsense file that existed before the run (stale bundle)' {
            $target = Join-Path $script:Fake.Config.UbuntuCertDir ('vopnsense-{0}.crt' -f $script:CaSha.Substring(0, 16).ToLowerInvariant())
            [IO.File]::WriteAllText($target, (ConvertTo-TestPem -Der $script:Ca.RawData))
            $script:Fake.FailCommands.Add('update-ca-certificates')
            Install-Ca | Should -Be 1
            Test-Path -LiteralPath $target | Should -BeTrue
            @($script:Fake.Commands | Where-Object { $_ -match '^(sudo )?(rm|install) ' }).Count | Should -Be 0
            Get-MessageText | Should -Match 'No changes were made'
        }
        It 'repairs a stale bundle without copying the existing file again' {
            $target = Join-Path $script:Fake.Config.UbuntuCertDir ('vopnsense-{0}.crt' -f $script:CaSha.Substring(0, 16).ToLowerInvariant())
            [IO.File]::WriteAllText($target, (ConvertTo-TestPem -Der $script:Ca.RawData))
            Install-Ca | Should -Be 0
            Get-BundleSha256 | Should -Contain $script:CaSha
            @($script:Fake.Commands | Where-Object { $_ -match 'install -m' }).Count | Should -Be 0
        }
        It 'refuses to overwrite a same-named file with other content (exit 1)' {
            $target = Join-Path $script:Fake.Config.UbuntuCertDir ('vopnsense-{0}.crt' -f $script:CaSha.Substring(0, 16).ToLowerInvariant())
            $other = (ConvertTo-TestPem -Der $script:Ca2.RawData)
            [IO.File]::WriteAllText($target, $other)
            Install-Ca | Should -Be 1
            [IO.File]::ReadAllText($target) | Should -Be $other
            Get-MessageText | Should -Match 'refusing to overwrite'
        }
        It 'leaves other roots untouched when it rolls back' {
            Install-Ca -sha $script:Ca2Sha -path (Save-TestPem $script:Ca2 (Join-Path $script:Work 'ca2.crt')) | Should -Be 0
            $script:Fake.UbuntuSkipBundle = $true
            Install-Ca | Should -Be 1
            (Get-LocalCertFile).Count | Should -Be 1
            (Get-LocalCertFile)[0].Name | Should -Match $script:Ca2Sha.Substring(0, 16).ToLowerInvariant()
        }
        It 'fails when the ca-certificates directory is missing (exit 1)' {
            Remove-Item -LiteralPath $script:Fake.Config.UbuntuCertDir -Recurse
            Install-Ca | Should -Be 1
            Get-MessageText | Should -Match 'ca-certificates package'
        }
        It 'rejects a wrong fingerprint (exit 2, no changes)' {
            Install-Ca -sha $script:Ca2Sha | Should -Be 2
            Get-MessageText | Should -Match 'fingerprint mismatch'
            $script:Fake.Commands.Count | Should -Be 0
            Should -Invoke Read-VopHost -Times 0 -Exactly
        }
        It 'rejects tampered, non-CA, expired and PKCS#12 material (exit 2)' {
            $bytes = [byte[]]$script:Ca.RawData.Clone()
            $bytes[$bytes.Length - 3] = $bytes[$bytes.Length - 3] -bxor 0x01
            $tampered = Join-Path $script:Work 'tampered.cer'; [IO.File]::WriteAllBytes($tampered, $bytes)
            Install-Ca -sha (ConvertTo-VopSha256Hex $bytes) -path $tampered | Should -Be 2
            Install-Ca -path $tampered | Should -Be 2

            $leaf = New-TestIssuedCertificate -Issuer $script:Ca
            Install-Ca -sha (Get-TestSha256 $leaf) -path (Save-TestPem $leaf (Join-Path $script:Work 'leaf.crt')) | Should -Be 2

            $expired = New-TestCa -NotBefore ([DateTimeOffset]::UtcNow.AddYears(-2)) -NotAfter ([DateTimeOffset]::UtcNow.AddDays(-1))
            Install-Ca -sha (Get-TestSha256 $expired) -path (Save-TestPem $expired (Join-Path $script:Work 'expired.crt')) | Should -Be 2

            $pfx = Join-Path $script:Work 'server.pfx'
            $withKey = New-TestIssuedCertificate -Issuer $script:Ca -WithPrivateKey
            [IO.File]::WriteAllBytes($pfx, $withKey.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'x'))
            Install-Ca -path $pfx | Should -Be 2

            $script:Fake.Commands.Count | Should -Be 0
            (Get-LocalCertFile).Count | Should -Be 0
            Get-Content $script:Fake.Config.LogFile -Raw | Should -Match '"result":"rejected"'
        }
        It 'returns 4 when the probe fails TLS validation and 3 when not inspected' {
            $script:ProbeResult = [pscustomobject]@{ Outcome = 'TlsFailed'; ExitCode = 4; Message = 'tls'; VerificationCode = ''; RootSha256 = '' }
            Invoke-VopCaTool -Action Install -CertificatePath $script:CaPem -ExpectedSha256 $script:CaSha | Should -Be 4
            Get-MessageText | Should -Match 'Trust probe failed: tls'
            $script:ProbeResult = [pscustomobject]@{ Outcome = 'Unreachable'; ExitCode = 3; Message = 'down'; VerificationCode = ''; RootSha256 = '' }
            Invoke-VopCaTool -Action Install -CertificatePath $script:CaPem -ExpectedSha256 $script:CaSha | Should -Be 3
        }
        It 'does not claim enrollment when the probe is skipped' {
            Install-Ca | Should -Be 0
            Get-MessageText | Should -Match 'NOT confirmed'
            Should -Invoke Invoke-VopProbe -Times 0 -Exactly
        }
    }

    Context 'Install on Windows' {
        BeforeEach { $script:Platform = 'Windows'; $script:Privileged = $true }
        It 'requires an elevated session (exit 5)' {
            $script:Privileged = $false
            Install-Ca | Should -Be 5
            Get-MessageText | Should -Match 'Run from an elevated PowerShell 7'
            $script:Fake.WinStore.Count | Should -Be 0
        }
        It 'imports into LocalMachine\Root and is idempotent' {
            Install-Ca | Should -Be 0
            $script:Fake.WinStore.Count | Should -Be 1
            Install-Ca | Should -Be 0
            $script:Fake.WinStore.Count | Should -Be 1
            Should -Invoke Import-VopWindowsRoot -Times 1 -Exactly
            Get-MessageText | Should -Match 'security.enterprise_roots.enabled'
        }
        It 'reports an import failure without changes (exit 1)' {
            Mock Import-VopWindowsRoot { throw 'access denied' }
            Install-Ca | Should -Be 1
            Get-MessageText | Should -Match 'access denied'
        }
        It 'rolls back when the store does not show the import' {
            Mock Get-VopWindowsRootCertificate { @() }
            Install-Ca | Should -Be 1
            Should -Invoke Uninstall-VopWindowsRoot -Times 1 -Exactly -ParameterFilter { $Thumbprint -eq $script:Ca.Thumbprint }
        }
        It 'does not import or record a root that already exists' {
            $script:Fake.WinStore.Add($script:Ca)
            $changes = [Collections.Generic.List[object]]::new()
            Install-VopStoreCertificate -Platform Windows -Config $script:Fake.Config -Elevation ([pscustomobject]@{ UseSudo = $false }) -Certificate $script:Ca -Changes $changes
            $changes.Count | Should -Be 0
            Should -Invoke Import-VopWindowsRoot -Times 0 -Exactly
        }
    }

    Context 'Install on macOS' {
        BeforeEach { $script:Platform = 'MacOS' }
        It 'adds a trustRoot setting in the System keychain' {
            Install-Ca | Should -Be 0
            $script:Fake.MacStore.Count | Should -Be 1
            ($script:Fake.Commands -join "`n") | Should -Match 'sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain'
        }
        It 'rolls back when no trust setting appears' {
            $script:Fake.MacSkipTrust = $true
            Install-Ca | Should -Be 1
            $script:Fake.MacStore.Count | Should -Be 0
            ($script:Fake.Commands -join "`n") | Should -Match "delete-certificate -Z $($script:Ca.Thumbprint)"
        }
        It 'rolls back only the trust setting when the certificate was already in the keychain' {
            $script:Fake.MacStore.Add($script:Ca)
            Mock Get-VopMacAdminTrust { @() }
            Install-Ca | Should -Be 1
            $script:Fake.MacStore.Count | Should -Be 1
            $script:Fake.MacTrusted.Count | Should -Be 0
            ($script:Fake.Commands -join "`n") | Should -Match 'sudo security remove-trusted-cert -d '
            ($script:Fake.Commands -join "`n") | Should -Not -Match 'delete-certificate'
            Get-MessageText | Should -Match 'Rolled back'
        }
        It 'reports a partial change when the trust setting cannot be rolled back' {
            $script:Fake.MacStore.Add($script:Ca)
            Mock Get-VopMacAdminTrust { @() }
            Mock Revoke-VopMacTrust { throw 'denied' }
            Install-Ca | Should -Be 1
            Get-MessageText | Should -Match 'PARTIAL CHANGE.*denied'
            $script:Fake.MacStore.Count | Should -Be 1
        }
        It 'does not accept a trust setting of another certificate with the same name' {
            $sameName = New-TestCa
            $script:Fake.MacStore.Add($script:Ca)
            $script:Fake.MacTrusted.Add($sameName.Thumbprint)
            $state = Test-VopStoreTrust -Platform MacOS -Config $script:Fake.Config -Sha256 $script:CaSha
            $state.Present | Should -BeFalse
            $state.Details -join ' ' | Should -Match $script:Ca.Thumbprint
            $script:Fake.MacTrusted.Add($script:Ca.Thumbprint)
            (Test-VopStoreTrust -Platform MacOS -Config $script:Fake.Config -Sha256 $script:CaSha).Present | Should -BeTrue
        }
        It 'reports add-trusted-cert failure' {
            $script:Fake.FailCommands.Add('security')
            Install-Ca | Should -Be 1
        }
        It 'skips unparsable keychain output' {
            Mock Invoke-VopNative { [pscustomobject]@{ ExitCode = 0; Output = @('-----BEGIN CERTIFICATE-----', 'AAAA', '-----END CERTIFICATE-----') } } -ParameterFilter { $ArgumentList[0] -eq 'find-certificate' }
            @(Get-VopStoreEntry -Platform MacOS -Config $script:Fake.Config).Count | Should -Be 0
        }
    }

    Context 'Verify' {
        It 'returns 6 when the fingerprint is not trusted' {
            Invoke-VopCaTool -Action Verify -ExpectedSha256 $script:CaSha | Should -Be 6
            Get-MessageText | Should -Match 'Run -Action Install'
        }
        It 'checks the store and probes (exit 0, 3, 4)' {
            Install-Ca | Should -Be 0
            Invoke-VopCaTool -Action Verify -ExpectedSha256 $script:CaSha | Should -Be 0
            Get-MessageText | Should -Match 'Verification code: ABCD-1234'
            $script:ProbeResult = [pscustomobject]@{ Outcome = 'NotInspected'; ExitCode = 3; Message = 'direct'; VerificationCode = ''; RootSha256 = '' }
            Invoke-VopCaTool -Action Verify -ExpectedSha256 $script:CaSha | Should -Be 3
            $script:ProbeResult = [pscustomobject]@{ Outcome = 'TlsFailed'; ExitCode = 4; Message = 'tls'; VerificationCode = ''; RootSha256 = '' }
            Invoke-VopCaTool -Action Verify -ExpectedSha256 $script:CaSha | Should -Be 4
            Invoke-VopCaTool -Action Verify -ExpectedSha256 $script:CaSha -SkipProbe | Should -Be 0
        }
        It 'detects a stale bundle on Ubuntu' {
            Install-Ca | Should -Be 0
            [IO.File]::WriteAllText($script:Fake.Config.UbuntuBundle, $script:Fake.BasePem)
            Invoke-VopCaTool -Action Verify -ExpectedSha256 $script:CaSha | Should -Be 6
            Get-MessageText | Should -Match 'run update-ca-certificates'
        }
        It 'verifies on Windows and macOS' {
            $script:Platform = 'Windows'; $script:Privileged = $true
            Install-Ca | Should -Be 0
            Invoke-VopCaTool -Action Verify -ExpectedSha256 $script:CaSha -SkipProbe | Should -Be 0
            $script:Platform = 'MacOS'
            Invoke-VopCaTool -Action Verify -ExpectedSha256 $script:CaSha -SkipProbe | Should -Be 6
            Install-Ca | Should -Be 0
            Invoke-VopCaTool -Action Verify -ExpectedSha256 $script:CaSha -SkipProbe | Should -Be 0
        }
    }

    Context 'Remove' {
        BeforeEach {
            $script:Ca2Pem = Save-TestPem $script:Ca2 (Join-Path $script:Work 'ca2.crt')
        }
        It 'removes only the exact fingerprint on Ubuntu (exit 0)' {
            Install-Ca | Should -Be 0
            Install-Ca -sha $script:Ca2Sha -path $script:Ca2Pem | Should -Be 0
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha | Should -Be 0
            $shas = Get-BundleSha256
            $shas | Should -Not -Contain $script:CaSha
            $shas | Should -Contain $script:Ca2Sha
            $shas | Should -Contain (Get-TestSha256 $script:Fake.Unrelated)
            (Get-LocalCertFile).Count | Should -Be 1
            $script:Fake.Commands | Should -Contain 'sudo update-ca-certificates --fresh'
            Get-MessageText | Should -Match 'verified absent'
        }
        It 'returns 6 when nothing matches' {
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha | Should -Be 6
            $script:Fake.Commands.Count | Should -Be 0
        }
        It 'returns 6 and explains a bundle-only entry' {
            [IO.File]::WriteAllText($script:Fake.Config.UbuntuBundle, $script:Fake.BasePem + (ConvertTo-TestPem -Der $script:Ca.RawData))
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha | Should -Be 6
            Get-MessageText | Should -Match 'from another source'
        }
        It 'honors denied consent and denied elevation (exit 5)' {
            Install-Ca | Should -Be 0
            $script:Answer = 'n'
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha | Should -Be 5
            $script:Answer = 'YES'
            $script:Fake.SudoAllowed = $false
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha | Should -Be 5
            (Get-LocalCertFile).Count | Should -Be 1
            Get-Content $script:Fake.Config.LogFile -Raw | Should -Match 'elevation-denied'
        }
        It 'reports an incomplete removal (exit 1)' {
            Install-Ca | Should -Be 0
            $script:Fake.FailCommands.Add('rm')
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha | Should -Be 1
            Get-MessageText | Should -Match 'still present'
            Get-MessageText | Should -Match 'Removal is incomplete'
        }
        It 'removes only the exact thumbprint on Windows' {
            $script:Platform = 'Windows'; $script:Privileged = $true
            Install-Ca | Should -Be 0
            Install-Ca -sha $script:Ca2Sha -path $script:Ca2Pem | Should -Be 0
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha -NonInteractive -Consent | Should -Be 0
            $script:Fake.WinStore.Count | Should -Be 1
            $script:Fake.WinStore[0].Thumbprint | Should -Be $script:Ca2.Thumbprint
            Should -Invoke Uninstall-VopWindowsRoot -Times 1 -Exactly -ParameterFilter { $Thumbprint -eq $script:Ca.Thumbprint }
        }
        It 'refuses to delete a multi-certificate file that holds other roots (exit 1)' {
            $corp = Join-Path $script:Fake.Config.UbuntuCertDir 'corp-bundle.crt'
            $content = (ConvertTo-TestPem -Der $script:Ca2.RawData) + (ConvertTo-TestPem -Der $script:Ca.RawData)
            [IO.File]::WriteAllText($corp, $content)
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha | Should -Be 1
            [IO.File]::ReadAllText($corp) | Should -Be $content
            Get-MessageText | Should -Match 'contained in multi-certificate file .*corp-bundle\.crt; edit it manually'
            @($script:Fake.Commands | Where-Object { $_ -match 'rm ' }).Count | Should -Be 0
            Should -Invoke Read-VopHost -Times 0 -Exactly
            Get-Content $script:Fake.Config.LogFile -Raw | Should -Match '"result":"blocked"'
        }
        It 'removes the dedicated file but reports a mixed file it must leave (exit 1)' {
            Install-Ca | Should -Be 0
            $corp = Join-Path $script:Fake.Config.UbuntuCertDir 'corp-bundle.crt'
            $content = (ConvertTo-TestPem -Der $script:Ca.RawData) + "-----BEGIN CERTIFICATE-----`n!!!!`n-----END CERTIFICATE-----`n"
            [IO.File]::WriteAllText($corp, $content)
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha | Should -Be 1
            Test-Path -LiteralPath $corp | Should -BeTrue
            @(Get-LocalCertFile | Where-Object { $_.Name -like 'vopnsense-*' }).Count | Should -Be 0
            Get-MessageText | Should -Match 'Removal is incomplete'
        }
        It 'deletes a file that holds the same certificate twice' {
            $dup = Join-Path $script:Fake.Config.UbuntuCertDir 'dup.crt'
            [IO.File]::WriteAllText($dup, (ConvertTo-TestPem -Der $script:Ca.RawData) * 2)
            $null = Invoke-FakeNative -State $script:Fake -FilePath 'update-ca-certificates'
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha | Should -Be 0
            Test-Path -LiteralPath $dup | Should -BeFalse
            @($script:Fake.Commands | Where-Object { $_ -match ' rm ' }).Count | Should -Be 1
        }
        It 're-checks the file content before deleting it' {
            $f = Join-Path $script:Fake.Config.UbuntuCertDir 'changed.crt'
            [IO.File]::WriteAllText($f, (ConvertTo-TestPem -Der $script:Ca2.RawData))
            $entry = [pscustomobject]@{ Location = $f; Sha256 = $script:CaSha; Thumbprint = 'x' }
            $errs = Uninstall-VopStoreEntry -Platform Ubuntu -Config $script:Fake.Config -Elevation ([pscustomobject]@{ UseSudo = $false }) -Entries @($entry)
            $errs[0] | Should -Match 'multi-certificate'
            Test-Path -LiteralPath $f | Should -BeTrue
            Test-VopSingleCertificateFile -Path (Join-Path $script:Work 'missing.crt') -Sha256 $script:CaSha | Should -BeFalse
            [IO.File]::WriteAllText($f, 'no pem here')
            Test-VopSingleCertificateFile -Path $f -Sha256 $script:CaSha | Should -BeFalse
        }
        It 'removes the admin trust setting before the certificate on macOS' {
            $script:Platform = 'MacOS'
            Install-Ca | Should -Be 0
            $script:Fake.Commands.Clear()
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha | Should -Be 0
            $removeTrust = [array]::FindIndex([string[]]$script:Fake.Commands.ToArray(), [Predicate[string]] { param($c) $c -like 'sudo security remove-trusted-cert -d *' })
            $delete = [array]::FindIndex([string[]]$script:Fake.Commands.ToArray(), [Predicate[string]] { param($c) $c -like 'sudo security delete-certificate*' })
            $removeTrust | Should -BeGreaterOrEqual 0
            $delete | Should -BeGreaterThan $removeTrust
            $script:Fake.MacTrusted.Count | Should -Be 0
            $script:Fake.MacStore.Count | Should -Be 0
        }
        It 'reports an admin trust setting that survives removal on macOS (exit 1)' {
            $script:Platform = 'MacOS'
            Install-Ca | Should -Be 0
            Mock Revoke-VopMacTrust { }
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha | Should -Be 1
            Get-MessageText | Should -Match "admin trust setting still present for SHA-1 $($script:Ca.Thumbprint)"
        }
        It 'removes by SHA-1 on macOS and reports a failing delete' {
            $script:Platform = 'MacOS'
            Install-Ca | Should -Be 0
            Install-Ca -sha $script:Ca2Sha -path $script:Ca2Pem | Should -Be 0
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:CaSha | Should -Be 0
            $script:Fake.MacStore.Count | Should -Be 1
            $script:Fake.FailCommands.Add('security')
            Invoke-VopCaTool -Action Remove -ExpectedSha256 $script:Ca2Sha | Should -Be 1
        }
        It 'refuses to work on an unknown platform name' {
            { Get-VopStoreEntry -Platform 'Plan9' -Config $script:Fake.Config } | Should -Throw '*unsupported*'
            { Test-VopStoreTrust -Platform 'Plan9' -Config $script:Fake.Config -Sha256 $script:CaSha } | Should -Throw '*unsupported*'
            $changes = [Collections.Generic.List[object]]::new()
            { Install-VopStoreCertificate -Platform 'Plan9' -Config $script:Fake.Config -Elevation ([pscustomobject]@{ UseSudo = $false }) -Certificate $script:Ca -Changes $changes } | Should -Throw '*unsupported*'
            $errs = Uninstall-VopStoreEntry -Platform 'Plan9' -Config $script:Fake.Config -Elevation ([pscustomobject]@{ UseSudo = $false }) -Entries @([pscustomobject]@{ Location = 'x' })
            $errs[0] | Should -Match 'unsupported'
        }
        It 'treats an empty rollback as nothing to do' {
            $changes = [Collections.Generic.List[object]]::new()
            (Undo-VopSessionChange -Platform Ubuntu -Config $script:Fake.Config -Elevation ([pscustomobject]@{ UseSudo = $false }) -Changes $changes).Count | Should -Be 0
        }
    }

    Context 'Status' {
        It 'lists vOPNsense entries only, with expiry state and match marker' {
            Install-Ca | Should -Be 0
            $soon = New-TestCa -Subject 'CN=vOPNsense Inspection CA 4 (soon), O=x' -NotAfter ([DateTimeOffset]::UtcNow.AddDays(10))
            [IO.File]::WriteAllText((Join-Path $script:Fake.Config.UbuntuCertDir 'soon.crt'), (ConvertTo-TestPem -Der $soon.RawData))
            $old = New-TestCa -Subject 'CN=vOPNsense Inspection CA 0 (old), O=x' -NotBefore ([DateTimeOffset]::UtcNow.AddYears(-3)) -NotAfter ([DateTimeOffset]::UtcNow.AddDays(-3))
            [IO.File]::WriteAllText((Join-Path $script:Fake.Config.UbuntuCertDir 'old.crt'), (ConvertTo-TestPem -Der $old.RawData))
            [IO.File]::WriteAllText((Join-Path $script:Fake.Config.UbuntuCertDir 'junk.crt'), "-----BEGIN CERTIFICATE-----`nAAAA`n-----END CERTIFICATE-----`n")
            $script:Messages.Clear()
            Invoke-VopCaTool -Action Status -ExpectedSha256 $script:CaSha | Should -Be 0
            $all = Get-MessageText
            $all | Should -Match 'vOPNsense Inspection CA 1 \(test\) \[matches -ExpectedSha256\]'
            $all | Should -Match 'expires within 30 days'
            $all | Should -Match 'EXPIRED'
            $all | Should -Not -Match 'Unrelated Root'
            $all | Should -Match 'inspected by this appliance'
        }
        It 'reports an empty store and a missing fingerprint (exit 6)' {
            Invoke-VopCaTool -Action Status -SkipProbe | Should -Be 0
            Get-MessageText | Should -Match 'No vOPNsense trust entries'
            Get-MessageText | Should -Match 'Probe: skipped'
            Invoke-VopCaTool -Action Status -ExpectedSha256 $script:CaSha -SkipProbe | Should -Be 6
            $script:Fake.Commands.Count | Should -Be 0
        }
        It 'describes every probe outcome' {
            foreach ($case in @(
                    @{ O = 'TlsFailed'; T = 'TLS validation failed' },
                    @{ O = 'Unreachable'; T = 'not reachable' },
                    @{ O = 'BadResponse'; T = 'reachable, not verified' })) {
                $script:ProbeResult = [pscustomobject]@{ Outcome = $case.O; ExitCode = 3; Message = 'm'; VerificationCode = ''; RootSha256 = '' }
                $script:Messages.Clear()
                Invoke-VopCaTool -Action Status | Should -Be 0
                Get-MessageText | Should -Match $case.T
            }
        }
        It 'lists Windows entries' {
            $script:Platform = 'Windows'
            $script:Fake.WinStore.Add($script:Ca)
            $script:Fake.WinStore.Add($script:Fake.Unrelated)
            Invoke-VopCaTool -Action Status -SkipProbe | Should -Be 0
            Get-MessageText | Should -Match 'LocalMachine\\Root'
            Get-MessageText | Should -Not -Match 'Unrelated'
        }
        It 'surfaces a keychain read failure on macOS (exit 1)' {
            $script:Platform = 'MacOS'
            $script:Fake.FailCommands.Add('security')
            Invoke-VopCaTool -Action Status -SkipProbe | Should -Be 1
            Get-MessageText | Should -Match 'find-certificate failed'
        }
    }
}

Describe 'Invoke-VopProbe decision logic' {
    BeforeEach {
        Mock Get-VopNonce { 'n0nce' }
        $script:Http = @{ Connected = $true; StatusCode = 200; ProbeHeader = 'deadbeefcafe'; Error = ''
            Body = '{"vop_probe":1,"nonce":"n0nce","ca_fp":"' + $script:CaSha + '","inspected":true}'
            TlsInvoked = $true; TlsErrors = 'None'; RootSha256 = $script:CaSha; RootSubject = 'CN=x'; ChainStatus = ''
        }
        Mock Invoke-VopHttpsGet { [pscustomobject]$script:Http }
        function script:Probe { Invoke-VopProbe -ProbeHost 'enroll-probe.vopnsense.internal' -ExpectedSha256 $script:CaSha }
    }
    It 'passes and formats the verification code' {
        $r = Probe
        $r.Outcome | Should -Be 'Pass'
        $r.ExitCode | Should -Be 0
        $r.VerificationCode | Should -Be 'DEAD-BEEF'
        Should -Invoke Invoke-VopHttpsGet -ParameterFilter { $Uri.AbsoluteUri -eq 'https://enroll-probe.vopnsense.internal/probe?nonce=n0nce' }
    }
    It 'returns 4 on TLS validation failure, with a hint when the root is the vOPNsense CA' {
        $script:Http.TlsErrors = 'RemoteCertificateChainErrors'
        $r = Probe
        $r.ExitCode | Should -Be 4
        $r.Message | Should -Match 'does not trust it yet'
        $script:Http.RootSha256 = $script:Ca2Sha
        (Probe).Message | Should -Match "chain root is $($script:Ca2Sha)"
    }
    It 'returns 3 when unreachable' {
        $script:Http.Connected = $false; $script:Http.TlsInvoked = $false; $script:Http.Error = 'Name or service not known'
        $r = Probe
        $r.Outcome | Should -Be 'Unreachable'
        $r.ExitCode | Should -Be 3
    }
    It 'returns 3 when another root validated the connection (direct origin)' {
        $script:Http.RootSha256 = $script:Ca2Sha
        (Probe).Outcome | Should -Be 'NotInspected'
    }
    It 'returns 3 on bad responses' {
        $script:Http.StatusCode = 403
        (Probe).Message | Should -Match 'HTTP 403'
        $script:Http.StatusCode = 200; $script:Http.Body = 'not json'
        (Probe).Message | Should -Match 'not JSON'
        $script:Http.Body = '{"nonce":"n0nce"}'
        (Probe).Message | Should -Match 'vop_probe=1'
        $script:Http.Body = '{"vop_probe":1,"nonce":"other"}'
        (Probe).Message | Should -Match 'nonce does not match'
        $script:Http.Body = '{"vop_probe":1,"nonce":"n0nce","ca_fp":"' + $script:Ca2Sha + '","inspected":true}'
        (Probe).Message | Should -Match 'different CA fingerprint'
        $script:Http.Body = '{"vop_probe":1,"nonce":"n0nce","ca_fp":"' + $script:CaSha + '","inspected":true}'
        $script:Http.ProbeHeader = ''
        (Probe).Message | Should -Match 'X-Vop-Probe'
    }
    It 'requires ca_fp and inspected=true (exit 3)' {
        foreach ($body in @(
                '{"vop_probe":1,"nonce":"n0nce","inspected":true}',
                '{"vop_probe":1,"nonce":"n0nce","ca_fp":"zz","inspected":true}')) {
            $script:Http.Body = $body
            $r = Probe
            $r.Outcome | Should -Be 'BadResponse'
            $r.ExitCode | Should -Be 3
            $r.Message | Should -Match 'lacks a valid ca_fp'
        }
        foreach ($body in @(
                ('{"vop_probe":1,"nonce":"n0nce","ca_fp":"' + $script:CaSha + '"}'),
                ('{"vop_probe":1,"nonce":"n0nce","ca_fp":"' + $script:CaSha + '","inspected":false}'),
                ('{"vop_probe":1,"nonce":"n0nce","ca_fp":"' + $script:CaSha + '","inspected":"true"}'))) {
            $script:Http.Body = $body
            $r = Probe
            $r.Outcome | Should -Be 'BadResponse'
            $r.ExitCode | Should -Be 3
            $r.Message | Should -Match 'inspected=true'
        }
    }
    It 'reports reachability without an expected fingerprint' {
        $script:Http.RootSha256 = $script:Ca2Sha
        $script:Http.Body = '{"vop_probe":1,"nonce":"n0nce","ca_fp":"' + $script:Ca2Sha + '","inspected":true}'
        (Invoke-VopProbe -ProbeHost 'p').Outcome | Should -Be 'Pass'
        $script:Http.Body = '{"vop_probe":1,"nonce":"n0nce","ca_fp":"' + $script:CaSha + '","inspected":true}'
        (Invoke-VopProbe -ProbeHost 'p').Message | Should -Match 'different CA fingerprint'
    }
}

Describe 'Invoke-VopHttpsGet against a local TLS responder (validation stays on)' {
    It 'passes through a chain trusted by the platform and captures the root' -Skip:(-not $IsLinux) {
        $leaf = New-TestIssuedCertificate -Issuer $script:TrustedCa -Subject 'CN=127.0.0.1' -DnsNames 'localhost' -IpAddresses '127.0.0.1' -WithPrivateKey
        $server = Start-TestTlsServer -ServerCertificate $leaf -ChainCertificate $script:TrustedCa -CaSha256 $script:TrustedCaSha
        try {
            $r = Invoke-ChildProbe -Port $server.Port -Expected $script:TrustedCaSha
        } finally {
            $served = Stop-TestTlsServer $server
        }
        $served | Should -Be 'served'
        $r.Outcome | Should -Be 'Pass'
        $r.ExitCode | Should -Be 0
        $r.RootSha256 | Should -Be $script:TrustedCaSha
        $r.VerificationCode | Should -Be '0A1B-2C3D'
    }
    It 'rejects a valid connection whose root is not the expected CA (direct origin)' -Skip:(-not $IsLinux) {
        $leaf = New-TestIssuedCertificate -Issuer $script:TrustedCa -Subject 'CN=127.0.0.1' -IpAddresses '127.0.0.1' -WithPrivateKey
        $server = Start-TestTlsServer -ServerCertificate $leaf -ChainCertificate $script:TrustedCa -CaSha256 $script:TrustedCaSha
        try {
            $r = Invoke-ChildProbe -Port $server.Port -Expected $script:CaSha
        } finally {
            $null = Stop-TestTlsServer $server
        }
        $r.Outcome | Should -Be 'NotInspected'
        $r.ExitCode | Should -Be 3
    }
    It 'reports an HTTP error status' -Skip:(-not $IsLinux) {
        $leaf = New-TestIssuedCertificate -Issuer $script:TrustedCa -Subject 'CN=127.0.0.1' -IpAddresses '127.0.0.1' -WithPrivateKey
        $server = Start-TestTlsServer -ServerCertificate $leaf -ChainCertificate $script:TrustedCa -CaSha256 $script:TrustedCaSha -Mode status404
        try {
            $r = Invoke-ChildProbe -Port $server.Port -Raw
        } finally {
            $null = Stop-TestTlsServer $server
        }
        $r.Connected | Should -BeTrue
        $r.StatusCode | Should -Be 404
        $r.ProbeHeader | Should -Be ''
        $r.TlsErrors | Should -Be 'None'
    }
    It 'fails validation for an untrusted CA and still captures the presented chain (exit 4)' {
        $leaf = New-TestIssuedCertificate -Issuer $script:Ca -Subject 'CN=127.0.0.1' -IpAddresses '127.0.0.1' -WithPrivateKey
        $server = Start-TestTlsServer -ServerCertificate $leaf -ChainCertificate $script:Ca -CaSha256 $script:CaSha
        try {
            $r = Invoke-VopProbe -ProbeHost "127.0.0.1:$($server.Port)" -ExpectedSha256 $script:CaSha -TimeoutSec 10
        } finally {
            $null = Stop-TestTlsServer $server
        }
        $r.Outcome | Should -Be 'TlsFailed'
        $r.ExitCode | Should -Be 4
        # The server omits the self-signed root, so the last chain element is the presented leaf.
        $r.RootSha256 | Should -Be (Get-TestSha256 $leaf)
        $r.Message | Should -Match 'RemoteCertificateChainErrors'
    }
    It 'reports a refused connection as unreachable (exit 3)' {
        $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $l.Start(); $port = $l.LocalEndpoint.Port; $l.Stop()
        $r = Invoke-VopProbe -ProbeHost "127.0.0.1:$port" -ExpectedSha256 $script:CaSha -TimeoutSec 5
        $r.Outcome | Should -Be 'Unreachable'
        $r.ExitCode | Should -Be 3
    }
}

Describe 'Platform seams' {
    It 'runs external commands and reports exit codes' -Skip:$IsWindows {
        (Invoke-VopNative -FilePath 'true').ExitCode | Should -Be 0
        (Invoke-VopNative -FilePath 'false').ExitCode | Should -Be 1
        (Invoke-VopNative -FilePath 'true' -Interactive).ExitCode | Should -Be 0
        $r = Invoke-VopNative -FilePath 'sh' -ArgumentList @('-c', 'echo out; echo err >&2; exit 3')
        $r.ExitCode | Should -Be 3
        $r.Output | Should -Contain 'out'
        $r.Output | Should -Contain 'err'
    }
    It 'returns 127 for a missing program' {
        $r = Invoke-VopNative -FilePath 'vop-no-such-program-xyz'
        $r.ExitCode | Should -Be 127
        $r.Output[0] | Should -Match 'could not be run'
    }
    It 'checks privileges without elevating' -Skip:$IsWindows {
        Test-VopPrivileged -Platform Ubuntu | Should -Be ([Environment]::IsPrivilegedProcess)
        Mock Test-VopWindowsAdministrator { $true }
        Test-VopPrivileged -Platform Windows | Should -BeTrue
    }
    It 'falls back to id -u for the root check' {
        Mock Invoke-VopNative { [pscustomobject]@{ ExitCode = 0; Output = @("0`n") } } -ParameterFilter { $FilePath -eq 'id' }
        Test-VopRootUid | Should -BeTrue
        Mock Invoke-VopNative { [pscustomobject]@{ ExitCode = 0; Output = @('1000') } } -ParameterFilter { $FilePath -eq 'id' }
        Test-VopRootUid | Should -BeFalse
        Mock Invoke-VopNative { [pscustomobject]@{ ExitCode = 127; Output = @('0') } } -ParameterFilter { $FilePath -eq 'id' }
        Test-VopRootUid | Should -BeFalse
        Test-VopRootUid -ErrorAction Stop | Should -BeOfType [bool]
    }
    It 'reads admin trust settings by SHA-1 and ignores denied or malformed entries' {
        $a = 'A' * 40; $b = 'b' * 40; $d = 'D' * 40
        $xml = ConvertTo-TestTrustPlist -Thumbprints @($a, $b, 'not-a-hash') -Denied @($d)
        $xml = $xml.Replace("<key>$a</key><dict>", "<key>$a</key><dict><key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>1</integer></dict></array>")
        $set = ConvertFrom-VopTrustSettingsPlist -Text $xml
        $set | Should -Contain $a
        $set | Should -Contain $b.ToUpperInvariant()
        $set | Should -Not -Contain $d
        $set.Count | Should -Be 2
        @(ConvertFrom-VopTrustSettingsPlist -Text 'not xml <').Count | Should -Be 0
        @(ConvertFrom-VopTrustSettingsPlist -Text '<plist><dict><key>other</key><dict/></dict></plist>').Count | Should -Be 0
        @(ConvertFrom-VopTrustSettingsPlist -Text "<plist><dict><key>trustList</key><dict><key>$a</key><string>x</string></dict></dict></plist>").Count | Should -Be 0
    }
    It 'exports admin trust settings, converting a binary plist' {
        $script:Exported = ConvertTo-TestTrustPlist -Thumbprints @('C' * 40)
        Mock Invoke-VopNative {
            [IO.File]::WriteAllText($ArgumentList[-1], 'bplist00 binary')
            [pscustomobject]@{ ExitCode = 0; Output = @() }
        } -ParameterFilter { $FilePath -eq 'security' }
        Mock Invoke-VopNative {
            [IO.File]::WriteAllText($ArgumentList[-1], $script:Exported)
            [pscustomobject]@{ ExitCode = 0; Output = @() }
        } -ParameterFilter { $FilePath -eq 'plutil' }
        Get-VopMacAdminTrust | Should -Be @('C' * 40)
        Should -Invoke Invoke-VopNative -ParameterFilter { $FilePath -eq 'plutil' -and $ArgumentList[1] -eq 'xml1' } -Times 1 -Exactly
        Mock Invoke-VopNative { [pscustomobject]@{ ExitCode = 1; Output = @('No Trust Settings were found.') } } -ParameterFilter { $FilePath -eq 'security' }
        @(Get-VopMacAdminTrust).Count | Should -Be 0
    }
    It 'uses sudo only when required' {
        Mock Invoke-VopNative { [pscustomobject]@{ ExitCode = 0; Output = @("$FilePath $($ArgumentList -join ' ')") } }
        (Invoke-VopStoreCommand -Elevation ([pscustomobject]@{ UseSudo = $true }) -FilePath 'rm' -ArgumentList @('-f')).Output | Should -Be 'sudo rm -f'
        (Invoke-VopStoreCommand -Elevation ([pscustomobject]@{ UseSudo = $false }) -FilePath 'rm' -ArgumentList @('-f')).Output | Should -Be 'rm -f'
        (Invoke-VopStoreCommand -Elevation ([pscustomobject]@{ UseSudo = $true; SudoArgs = @('-n') }) -FilePath 'rm' -ArgumentList @('-f')).Output | Should -Be 'sudo -n rm -f'
    }
    It 'shows messages at every level' {
        { Show-VopMessage -Message 'info' 6>$null } | Should -Not -Throw
        { Show-VopMessage -Level Ok -Message 'ok' 6>$null } | Should -Not -Throw
        { Show-VopMessage -Level Warn -Message 'warn' 6>$null } | Should -Not -Throw
        { Show-VopMessage -Level Error -Message 'error' 6>$null } | Should -Not -Throw
    }
    It 'never fails an operation because the log cannot be written' {
        Mock Show-VopMessage { $script:Messages.Add("$Level|$Message") }
        $script:Messages.Clear()
        $blocker = Join-Path $script:Work 'blocker'
        Set-Content -LiteralPath $blocker -Value 'file'
        Write-VopLog -Config @{ LogFile = (Join-Path -Path $blocker -ChildPath 'sub' -AdditionalChildPath 'log.txt') } -Entry @{ a = 1 }
        Get-MessageText | Should -Match 'could not write the log'
    }
    It 'prompts through Read-Host' {
        Mock Read-Host { 'YES' }
        Read-VopHost -Prompt 'x' | Should -Be 'YES'
    }
    It 'shows a Linux-specific Firefox note' {
        Mock Show-VopMessage { $script:Messages.Add("$Level|$Message") }
        $script:Messages.Clear()
        Show-VopApplicationNote -Platform Ubuntu
        Show-VopApplicationNote -Platform MacOS
        Get-MessageText | Should -Match 'certutil'
        Get-MessageText | Should -Match 'enterprise_roots'
    }
}

Describe 'Script entry point (read-only on this host)' {
    BeforeAll {
        $script:SavedState = $env:XDG_STATE_HOME
        $env:XDG_STATE_HOME = Join-Path $script:Work 'state'
    }
    AfterAll { $env:XDG_STATE_HOME = $script:SavedState }

    It 'runs -Action Status against the real store without changing anything' {
        & $script:ScriptPath -Action Status -SkipProbe 6>$null
        $LASTEXITCODE | Should -BeIn @(0, 1)
        Test-Path (Join-Path $script:Work 'state') | Should -BeFalse
    }
    It 'exits 2 for Install without -ExpectedSha256' {
        & $script:ScriptPath -Action Install -CertificatePath $script:CaPem 2>$null 6>$null
        $LASTEXITCODE | Should -Be 2
    }
    It 'is executable with a pwsh shebang' -Skip:$IsWindows {
        (Get-Content -LiteralPath $script:ScriptPath -TotalCount 1) | Should -Be '#!/usr/bin/env pwsh'
        ((Get-Item $script:ScriptPath).UnixMode) | Should -Match '^-rwx'
    }
    It 'contains no private key material' {
        Get-Content -LiteralPath $script:ScriptPath -Raw | Should -Not -Match 'BEGIN [A-Z ]*PRIVATE KEY'
    }
}
