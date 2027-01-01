<#
.SYNOPSIS
    Clones or updates the Yuruna development repositories and creates a VS Code workspace.

.DESCRIPTION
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
