<#
.SYNOPSIS
    Clones or updates the Yuruna development repositories and creates a VS Code workspace.

.DESCRIPTION
    Checks Git read access to every repository before creating or deleting
    anything in Folder. If access is denied, prompts once for a GitHub personal
    access token (PAT) that can read all the repositories. A validated PAT
    becomes the current user's Git HTTPS credential for all of github.com.

    Saving a PAT requires Git 2.31 or later and the wincred (Windows),
    osxkeychain (macOS), or libsecret (Ubuntu) Git credential helper.
    On Ubuntu, Git may ship the helper as source. Build it once with
    sudo apt install build-essential pkg-config libsecret-1-dev
    sudo make -C /usr/share/doc/git/contrib/credential/libsecret
    Run this script as your usual desktop user with the keyring unlocked.

    After a successful sync, replaces the workspace file in the parent folder
    using the configured destinations. For example, Sync-YurunaDevPack.ps1
    writes YurunaDevPack.code-workspace. Manual edits to that file are overwritten.

.PARAMETER Folder
    Parent folder for the checkouts. The script creates it if needed.

.PARAMETER Clean
    Deletes all configured repository directories before cloning. This discards
    local changes, untracked files, and unpushed commits in those directories.

.EXAMPLE
    .\Sync-YurunaDevPack.ps1 -Folder "C:\Dev\Yuruna"

.EXAMPLE
    ./Sync-YurunaDevPack.ps1 -Folder "$HOME/Dev/Yuruna" -Clean
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string]$Folder,

    [switch]$Clean
)

# Add one entry per repository with its clone URL and destination folder.
$repositories = @(
    @{ Url = 'https://github.com/alissonsol/yurunadev';         Folder = 'yuruna' }
    @{ Url = 'https://github.com/alissonsol/yurunadev-project'; Folder = 'yuruna-project' }
    @{ Url = 'https://github.com/alius-git/amisad.dev';         Folder = 'amisad.dev' }
    @{ Url = 'https://github.com/alissonsol/yuruna.link';       Folder = 'yuruna.link' }
#    @{ Url = 'https://github.com/alius-git/kennel';             Folder = 'kennel.dev' }
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-PreflightGit {
    param([string]$Arguments, [string]$StandardInput, [string]$Authorization)

    # Keep Git's prompts and environment changes local to this child process.
    $git = [System.Diagnostics.Process]::new()
    try {
        $start = $git.StartInfo
        $start.FileName = 'git'
        $start.WorkingDirectory = $PWD.ProviderPath
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.EnvironmentVariables['LC_ALL'] = 'C'
        $start.EnvironmentVariables['GIT_TERMINAL_PROMPT'] = '0'
        $start.EnvironmentVariables['GCM_INTERACTIVE'] = '0'
        $start.EnvironmentVariables.Remove('GIT_ASKPASS')
        $start.EnvironmentVariables.Remove('SSH_ASKPASS')
        $start.Arguments = '-c credential.interactive=false -c core.askPass= '
        if ($Authorization) {
            # Test the candidate alone, without sending it to any credential helper
            # or putting it in a URL, command line, or persistent Git configuration.
            $start.EnvironmentVariables['YURUNA_AUTH'] = $Authorization
            $start.Arguments += '-c credential.helper= -c http.https://github.com/.extraHeader= ' +
                '--config-env=http.https://github.com/.extraHeader=YURUNA_AUTH '
        }
        $start.Arguments += $Arguments
        $null = $git.Start()
        $stdout = $git.StandardOutput.ReadToEndAsync()
        $stderr = $git.StandardError.ReadToEndAsync()
        # A helper can exit before reading stdin. Still collect its diagnostic
        # and exit status, and never count a failed credential write as success.
        $inputFailed = $false
        $stdin = $git.StandardInput.BaseStream
        try {
            if ($StandardInput) {
                $bytes = [Text.Encoding]::UTF8.GetBytes($StandardInput)
                $stdin.Write($bytes, 0, $bytes.Length)
            }
        } catch [System.IO.IOException] {
            $inputFailed = $true
        } finally {
            $stdin.Close()
        }
        $git.WaitForExit()
        $exitCode = $git.ExitCode
        if ($inputFailed -and $exitCode -eq 0) { $exitCode = 1 }
        [pscustomobject]@{
            ExitCode = $exitCode
            StdOut   = $stdout.GetAwaiter().GetResult()
            StdErr   = $stderr.GetAwaiter().GetResult()
        }
    } finally {
        $git.Dispose()
    }
}

function Get-DeniedRepositories {
    param([string]$Authorization)

    # GitHub can hide a private repository behind a 404. Unknown failures
    # (including DNS, TLS, and Git errors) must never trigger a PAT prompt.
    $accessError = 'Authentication failed|unable to get password from user|terminal prompts disabled|' +
        'Repository .*not found|requested URL returned error: (401|403|404)\b'
    $failedChecks = @()
    foreach ($repo in $repositories) {
        $result = Invoke-PreflightGit -Arguments "ls-remote -- $($repo.Url) HEAD" -Authorization $Authorization
        if ($result.ExitCode -eq 0) { continue }

        if ($result.StdErr -match $accessError) {
            $repo.Url
        } else {
            $failedChecks += $repo.Url
        }
    }
    if ($failedChecks.Count) {
        throw "Git could not check $($failedChecks -join ', '). Check network connectivity and Git configuration (Git 2.31+ for PAT validation)."
    }
}

function Get-GitHubCredentialStore {
    if ($env:OS -eq 'Windows_NT') {
        $helper = 'wincred'
        $hint = 'Install Git for Windows with git-credential-wincred and enable Windows Credential Manager.'
    } elseif ($IsMacOS) {
        $helper = 'osxkeychain'
        $hint = 'Install the Xcode Command Line Tools and unlock your login keychain.'
    } else {
        $helper = 'libsecret'
        $hint = 'Run as your desktop user with a working D-Bus session and an unlocked Secret Service keyring such as GNOME Keyring.'
    }

    $command = "credential-$helper"
    if ($helper -eq 'libsecret') {
        # Ubuntu's Git package supplies the helper source outside Git's search path.
        # Use the same binary for the probe, the write, and future Git sessions.
        $buildDir = '/usr/share/doc/git/contrib/credential/libsecret'
        if (Test-Path -LiteralPath "$buildDir/git-credential-libsecret" -PathType Leaf) {
            $command = "--exec-path=$buildDir credential-libsecret"
            $helper = "$buildDir/git-credential-libsecret"
        }
    }

    # Check storage before requesting a secret or changing Git settings.
    # A working helper returns success even when there is no matching entry.
    $account = "protocol=https`nhost=github.com`nusername=x-access-token`n"
    $result = Invoke-PreflightGit -Arguments "$command get" -StandardInput "$account`n"
    if ($result.ExitCode -ne 0) {
        if ($helper -eq 'libsecret' -and $result.StdErr -match 'credential-libsecret.*is not a git command') {
            throw "Git cannot find git-credential-libsecret. On Ubuntu, run 'sudo apt install build-essential pkg-config libsecret-1-dev' then 'sudo make -C $buildDir'."
        }
        throw "Could not access secure Git credential storage. $hint"
    }
    [pscustomobject]@{ Helper = $helper; Command = $command; Account = $account; Hint = $hint }
}

function Save-GitHubCredential {
    param([string]$Token, $Store)

    # An empty helper resets the inherited list for this host only. Select a
    # stable username so a stale entry for another account cannot take priority.
    $key = 'credential.https://github.com'
    $helper = $Store.Helper
    foreach ($setting in @(
        ('--replace-all {0}.helper ""' -f $key)
        "--add $key.helper $helper"
        "--replace-all $key.username x-access-token"
        "--replace-all $key.useHttpPath false"
    )) {
        $result = Invoke-PreflightGit -Arguments "config --global $setting"
        if ($result.ExitCode -ne 0) {
            throw "Could not update GitHub credentials in the user's global Git configuration."
        }
    }

    # Git sends successful credentials to *every* helper after the last reset,
    # even if an earlier one supplied the password. Refuse a later fallback.
    $helpers = Invoke-PreflightGit -Arguments 'config --get-regexp "^credential\.(https://github\.com(/.*)?\.)?helper$"'
    $entries = $helpers.StdOut.TrimEnd() -split '\r?\n'
    if ($helpers.ExitCode -ne 0 -or $entries.Count -lt 2 -or
        $entries[-2].TrimEnd() -ne "$key.helper" -or $entries[-1] -ne "$key.helper $helper") {
        throw "Check Git configuration. Move other credential helpers before the github.com helper settings so they cannot also save the PAT."
    }

    # Address the native helper directly. Git credential approve can silently
    # ignore failed writes or forward the PAT to other configured helpers.
    $credential = "$($Store.Account)password=$Token`n`n"
    $result = Invoke-PreflightGit -Arguments "$($Store.Command) store" -StandardInput $credential
    if ($result.ExitCode -ne 0) {
        throw "Could not save the GitHub PAT securely. $($Store.Hint)"
    }

    foreach ($repo in $repositories) {
        $result = Invoke-PreflightGit -Arguments 'credential fill' -StandardInput "url=$($repo.Url)`n`n"
        if ($result.ExitCode -ne 0 -or ($result.StdOut -split '\r?\n') -cnotcontains "password=$Token") {
            throw "Git could not retrieve the saved PAT for $($repo.Url). $($Store.Hint) Check for overriding Git credential settings."
        }
    }
}

function Confirm-RepositoryAccess {
    $denied = @(Get-DeniedRepositories)
    if (-not $denied.Count) { return }

    Write-Warning "GitHub access denied for $($denied -join ', ')."
    $store = Get-GitHubCredentialStore
    $secret = Read-Host 'GitHub PAT for all repositories (saved for github.com, Enter to cancel)' -AsSecureString
    if (-not $secret -or $secret.Length -eq 0) { throw 'GitHub authentication cancelled.' }
    try {
        $token = [PSCredential]::new('x-access-token', $secret).GetNetworkCredential().Password
        if ($token -match '[\s\x00]') { throw 'Invalid GitHub PAT.' }
        $basic = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("x-access-token:$token"))
        $denied = @(Get-DeniedRepositories -Authorization "Authorization: Basic $basic")
        if ($denied.Count) {
            throw "The PAT could not access $($denied -join ', '). No replacement was saved."
        }
        Save-GitHubCredential -Token $token -Store $store

        # A conflicting HTTP header can still prevent Git from using the PAT.
        $denied = @(Get-DeniedRepositories)
        if ($denied.Count) {
            throw "Git still cannot access $($denied -join ', '). Check for conflicting GitHub HTTP headers or credential settings."
        }
    } finally {
        $secret.Dispose()
    }
}

Confirm-RepositoryAccess

$root = New-Item -ItemType Directory -Path $Folder -Force

if ($Clean) {
    foreach ($repo in $repositories) {
        $destination = Join-Path -Path $root.FullName -ChildPath $repo.Folder
        if (Test-Path -LiteralPath $destination -PathType Container) {
            Remove-Item -LiteralPath $destination -Recurse -Force
        }
    }
}

$failed = @()
foreach ($repo in $repositories) {
    $destination = Join-Path -Path $root.FullName -ChildPath $repo.Folder
    try {
        if (-not (Test-Path -LiteralPath $destination)) {
            git clone -- $repo.Url $destination
        } elseif (Test-Path -LiteralPath (Join-Path $destination '.git')) {
            # Only fast-forward the current branch from its configured upstream.
            Write-Output "Syncing $destination"
            git -C $destination pull --ff-only
        } else {
            throw "The destination exists but is not a Git checkout."
        }

        if ($LASTEXITCODE -ne 0) {
            throw "Git exited with code $LASTEXITCODE."
        }
    } catch {
        Write-Warning "Failed to sync '$destination'. $_"
        $failed += $repo.Folder
    }
}

if ($failed.Count -gt 0) {
    throw "Failed to sync the following repositories: $($failed -join ', ')"
}

$workspaceName = [System.IO.Path]::GetFileNameWithoutExtension($PSCommandPath) -replace '^Sync-', ''
$workspacePath = Join-Path -Path $root.FullName -ChildPath "$workspaceName.code-workspace"

# VS Code resolves these portable paths relative to the workspace file.
$workspace = [ordered]@{
    folders = @(
        foreach ($repo in $repositories) {
            @{ path = $repo.Folder.Replace('\', '/') }
        }
    )
    settings = @{}
}

$json = ConvertTo-Json -InputObject $workspace -Depth 4
[System.IO.File]::WriteAllText($workspacePath, $json + [Environment]::NewLine)
Write-Output "Created VS Code workspace $workspacePath"
