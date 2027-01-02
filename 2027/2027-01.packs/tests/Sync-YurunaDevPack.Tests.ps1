# Run offline with powershell or pwsh and Git. Repository access and credentials are simulated.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sourcePath = Join-Path (Split-Path $PSScriptRoot) 'Sync-YurunaDevPack.ps1'
$source = [IO.File]::ReadAllText($sourcePath)
$ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$null)
$native = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-PreflightGit'
}, $false)
if (-not $native) { throw 'Cannot isolate the Git process runner.' }

# Both commands exit without reading stdin. Exceed pipe capacity to force a
# failed write even if Git has not yet exited when the parent starts writing.
$runner = $native.Body.GetScriptBlock()
$payload = 'x' * 2MB
$invalid = '--invalid-yuruna-option'
$baseline = & $runner -Arguments $invalid
$result = & $runner -Arguments $invalid -StandardInput $payload
if ($result.ExitCode -eq 0 -or $result.ExitCode -ne $baseline.ExitCode -or -not $result.StdErr.Contains($invalid)) {
    throw 'A closed stdin pipe hid the Git exit code or diagnostic.'
}
$result = & $runner -Arguments '--version' -StandardInput $payload
if ($result.ExitCode -eq 0) { throw 'Git exited successfully without receiving the required input.' }
Write-Output 'PASS ClosedInputPipe'

$urls = [regex]::Matches($source, "(?m)^\s*@\{\s*Url\s*=\s*'([^']+)'") | ForEach-Object { $_.Groups[1].Value }
$testPat = 'dummy-replacement-for-offline-tests'
$encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("x-access-token:$testPat"))
$expectedHelper = if ($env:OS -eq 'Windows_NT') { 'wincred' } elseif ($IsMacOS) { 'osxkeychain' } else { 'libsecret' }
$expectedCommand = "credential-$expectedHelper"

function Read-Host {
    param([string]$Prompt, [switch]$AsSecureString)
    $record.Events += 'prompt'
    if (-not $AsSecureString) { $record.Unsafe = $true }
    if ($scenario -eq 'Cancelled') { return [Security.SecureString]::new() }
    ConvertTo-SecureString $testPat -AsPlainText -Force
}

function Invoke-PreflightGit {
    param([string]$Arguments, [string]$StandardInput, [string]$Authorization)
    $record.Arguments += $Arguments
    $result = [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = '' }
    if ($Arguments -match 'ls-remote.*?(https://github\.com/[^\s"'']+)') {
        $url = $Matches[1]
        if ($Authorization) {
            if ($Authorization -cne "Authorization: Basic $encoded") { $record.Unsafe = $true }
            $record.Events += 'retry'
            $record.Retries += $url
            if ($scenario -eq 'Invalid' -and $url -eq $urls[-1]) {
                $result.StdErr = 'remote: Repository not found.'
            }
        } elseif ($record.Verified.Count) {
            $record.Events += 'recheck'
            $record.Rechecked += $url
            if ($scenario -eq 'HeaderConflict' -and $url -eq $urls[0]) {
                $result.StdErr = 'fatal: Authentication failed'
            }
        } else {
            $record.Events += 'probe'
            $record.Probes += $url
            if ($scenario -ne 'Working' -and $url -eq $urls[0]) {
                $result.StdErr = switch ($scenario) {
                    Cancelled { 'fatal: unable to get password from user' }
                    Invalid   { 'fatal: unable to access repository: The requested URL returned error: 403' }
                    default   { 'fatal: Authentication failed' }
                }
            } elseif ($scenario -eq 'Network' -and $url -eq $urls[1]) {
                $result.StdErr = 'fatal: unable to access repository: Could not resolve host: github.com'
            }
        }
    } elseif ($Arguments -eq "$expectedCommand get") {
        $record.Events += 'storage'
        if ($scenario -eq 'Unavailable') { $result.StdErr = 'could not connect to Secret Service: No such file or directory' }
        if ($scenario -eq 'MissingHelper') { $result.StdErr = "git: 'credential-libsecret' is not a git command." }
    } elseif ($Arguments -eq "$expectedCommand store") {
        $record.Events += 'store'
        if ($StandardInput -notmatch "(?m)^password=$testPat\r?$") { $record.Unsafe = $true }
        if ($scenario -eq 'StoreError') { $result.StdErr = 'credential store unavailable' }
    } elseif ($Arguments -match 'config --global') {
        $record.Events += 'config'
        if ($Arguments -eq "config --global --add credential.https://github.com.helper $expectedHelper") {
            $record.Configured = $true
        }
        if ($scenario -eq 'ConfigError') { $result.StdErr = 'could not lock config file' }
    } elseif ($Arguments -match 'config --get-regexp') {
        $record.Events += 'helpers'
        $key = 'credential.https://github.com.helper'
        $result.StdOut = "credential.helper store`n$key `n$key $expectedHelper`n"
        if ($scenario -eq 'UnsafeHelper') { $result.StdOut += "credential.helper store`n" }
    } elseif ($Arguments -match 'credential fill') {
        $record.Events += 'verify'
        $record.Verified += $StandardInput.Trim() -replace '^url=', ''
        $saved = if ($scenario -eq 'ReadError') { 'obsolete' } else { $testPat }
        $result.StdOut = "username=x-access-token`npassword=$saved`n"
    } else {
        $record.Events += 'unexpected'
        throw "Unexpected Git call in $scenario"
    }
    if ($result.StdErr) { $result.ExitCode = 128 }
    return $result
}

function git {
    $record.Arguments += ($args -join ' ')
    $record.Events += if ($args -contains 'pull') { 'pull' } else { $args[0] }
    Set-Variable LASTEXITCODE 0 -Scope 1
}

function Test-Sync {
    param([string]$Scenario)
    $record = @{ Events = @(); Probes = @(); Retries = @(); Verified = @(); Rechecked = @(); Arguments = @(); Unsafe = $false; Configured = $false }
    $target = Join-Path $scratch $Scenario
    $marker = Join-Path $target 'yuruna/.git'
    $workspace = Join-Path $target 'YurunaDevPack.code-workspace'
    if ($Scenario -ne 'Network') { $null = New-Item -ItemType Directory -Path $marker -Force }
    $failure = $output = $null
    try {
        $output = & $copy -Folder $target -Clean:($Scenario -ne 'Working') *>&1
    } catch {
        $failure = $_
    }

    $events = $record.Events -join ' '
    $success = $Scenario -in 'Working', 'Replace'
    if ($success -ne ($null -eq $failure)) { throw "$Scenario unexpected outcome ($events) $failure" }
    $visible = $record.Arguments + @($output) + @($failure) -join ' '
    if ($record.Unsafe -or $visible.Contains($testPat) -or $visible.Contains($encoded)) { throw "$Scenario exposed or lost the PAT" }
    if (($record.Probes -join ' ') -ne ($urls -join ' ') -or $events -match 'unexpected') { throw "$Scenario incomplete checks ($events)" }
    $expected = 'probe ' * $urls.Count
    if ($Scenario -notin 'Working', 'Network') { $expected += 'storage ' }
    if ($Scenario -notin 'Working', 'Network', 'Unavailable', 'MissingHelper') { $expected += 'prompt ' }
    if ($Scenario -notin 'Working', 'Network', 'Unavailable', 'MissingHelper', 'Cancelled') {
        if (($record.Retries -join ' ') -ne ($urls -join ' ')) { throw "$Scenario incomplete retry ($events)" }
        $expected += 'retry ' * $urls.Count
    }
    switch ($Scenario) {
        Working      { $expected += 'pull ' + 'clone ' * ($urls.Count - 1) }
        MissingHelper {
            if ($failure -notmatch 'sudo make -C') { throw 'Missing Ubuntu helper build instructions' }
        }
        Unavailable {
            if ($expectedHelper -eq 'libsecret' -and $failure -notmatch 'keyring') { throw 'Missing Secret Service guidance' }
        }
        ConfigError  { $expected += 'config ' }
        UnsafeHelper { $expected += '(config )+helpers ' }
        StoreError   { $expected += '(config )+helpers store ' }
        ReadError    { $expected += '(config )+helpers store (verify )+' }
        { $_ -in 'Replace', 'HeaderConflict' } {
            if (-not $record.Configured) { throw 'Git was not configured to reuse the tested helper' }
            if (($record.Verified -join ' ') -ne ($urls -join ' ')) { throw 'Incomplete credential readback' }
            if (($record.Rechecked -join ' ') -ne ($urls -join ' ')) { throw 'Incomplete saved credential checks' }
            $expected += '(config )+helpers store ' + 'verify ' * $urls.Count + 'recheck ' * $urls.Count
            if ($Scenario -eq 'Replace') { $expected += 'clone ' * $urls.Count }
        }
    }
    if ("$events " -notmatch "^$expected$") { throw "$Scenario wrong order ($events)" }
    if ((Test-Path -LiteralPath $workspace) -ne $success) { throw "$Scenario workspace changed unexpectedly" }
    if ($Scenario -eq 'Network') {
        if (Test-Path -LiteralPath $target) { throw 'Created the parent before checking access' }
    } elseif ((Test-Path -LiteralPath $marker) -ne ($Scenario -ne 'Replace')) {
        throw "$Scenario incorrect -Clean behavior"
    }
    Write-Output "PASS $Scenario"
}

$scratch = Join-Path ([IO.Path]::GetTempPath()) ("yuruna-tests-" + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $scratch
try {
    # Removing the native runner lets the disposable copy resolve the mock above.
    $copy = Join-Path $scratch 'Sync-YurunaDevPack.ps1'
    $testBuildDir = Join-Path $scratch 'libsecret'
    $isolated = $source.Replace($native.Extent.Text, '').Replace("'/usr/share/doc/git/contrib/credential/libsecret'", '$testBuildDir')
    [IO.File]::WriteAllText($copy, $isolated)
    foreach ($name in 'Working', 'Replace', 'Invalid', 'Cancelled', 'Network', 'Unavailable', 'StoreError', 'ConfigError',
                        'UnsafeHelper', 'ReadError', 'HeaderConflict') {
        Test-Sync $name
    }

    # Exercise both Ubuntu layouts on every host without touching real helpers.
    $ubuntu = $isolated.Replace('$env:OS', "'Linux'").Replace('$IsMacOS', '$false')
    [IO.File]::WriteAllText($copy, $ubuntu)
    $expectedHelper = 'libsecret'
    $expectedCommand = 'credential-libsecret'
    Test-Sync MissingHelper
    Test-Sync Unavailable
    $null = New-Item -ItemType Directory -Path $testBuildDir
    $expectedHelper = "$testBuildDir/git-credential-libsecret"
    $null = New-Item -ItemType File -Path $expectedHelper
    $expectedCommand = "--exec-path=$testBuildDir credential-libsecret"
    Test-Sync Replace
} finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
