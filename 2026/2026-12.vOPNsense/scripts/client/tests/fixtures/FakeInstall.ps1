# Stand-in for Install-vOPNsenseCA.ps1 used by the companion tests: records the
# arguments it received in $env:VOP_FAKE_INSTALL_RECORD and exits with 6.
param(
    [string] $Action,
    [string] $ExpectedSha256,
    [switch] $NonInteractive,
    [switch] $Consent
)
$record = [ordered]@{ Action = $Action; ExpectedSha256 = $ExpectedSha256; NonInteractive = [bool]$NonInteractive; Consent = [bool]$Consent }
Set-Content -LiteralPath $env:VOP_FAKE_INSTALL_RECORD -Value ($record | ConvertTo-Json -Compress)
exit 6
