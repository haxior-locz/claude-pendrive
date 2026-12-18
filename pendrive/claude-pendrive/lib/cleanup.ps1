# Removes session leftovers. Every deletion is limited to the portable folder.

function Test-PathInsideRoot {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Root
    )

    $fullPath = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    $fullRoot = [System.IO.Path]::GetFullPath($Root).TrimEnd('\')
    # The root itself does not count: deleting it would wipe the whole tool.
    return $fullPath.StartsWith($fullRoot + '\', [System.StringComparison]::OrdinalIgnoreCase)
}

# Returns $true when the folder is gone afterwards.
# A locked file does not stop the deletion: everything else is still removed.
function Remove-PortableDirectory {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$PortableRoot
    )

    if (-not (Test-PathInsideRoot -Path $Path -Root $PortableRoot)) {
        throw "Refusing to delete '$Path': it is not inside '$PortableRoot'"
    }
    if (Test-Path -LiteralPath $Path) {
        # rmdir instead of Remove-Item -Recurse: in Windows PowerShell 5.1 Remove-Item follows
        # junctions and directory symlinks and deletes their targets, which could be the host's files.
        # rmdir /s removes the link itself and does not go inside it.
        # Locked files (e.g. held by a browser opened for login) are skipped, the rest is deleted.
        # Redirection inside cmd: native stderr in PowerShell 5.1 would become a terminating error.
        # The path goes through a variable: cmd expands a variable once, while a path written into
        # the command line would have its own %NAME% parts expanded after the inside-root check above.
        # Full path to cmd.exe: by bare name a cmd.exe planted in the current folder could run instead.
        $env:CLAUDE_PENDRIVE_DELETE_TARGET = $Path
        try {
            & (Join-Path $env:SystemRoot 'System32\cmd.exe') /d /c 'rmdir /s /q "%CLAUDE_PENDRIVE_DELETE_TARGET%" >nul 2>&1'
        }
        finally {
            Remove-Item -LiteralPath 'Env:\CLAUDE_PENDRIVE_DELETE_TARGET' -ErrorAction SilentlyContinue
        }
    }
    return (-not (Test-Path -LiteralPath $Path))
}

# Deletes the guest config and the session temp folder; the trusted config with the saved login stays.
# Returns the folders that could not be fully deleted.
function Remove-SessionLeftovers {
    param([Parameter(Mandatory = $true)][string]$PortableRoot)

    # Guest config first: it holds the guest session history, more sensitive than temp files.
    $leftoverDirectories = @(
        [System.IO.Path]::Combine($PortableRoot, $GuestConfigFolderName),
        [System.IO.Path]::Combine($PortableRoot, $SessionTempFolderName)
    )

    $notRemovedDirectories = @()
    foreach ($directory in $leftoverDirectories) {
        $isRemoved = Remove-PortableDirectory -Path $directory -PortableRoot $PortableRoot
        if (-not $isRemoved) {
            $notRemovedDirectories += $directory
        }
    }
    return , $notRemovedDirectories
}
