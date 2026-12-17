# Packs the trusted config folder into an encrypted file and back.
# Requires settings.ps1 and crypto.ps1 to be dot-sourced first. Keep this file ASCII only.

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Test-IsReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)

    $attributes = [System.IO.File]::GetAttributes($Path)
    return (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

# Own recursion instead of Get-ChildItem -Recurse: in Windows PowerShell 5.1 that walks into
# junctions and symlinks, which could pull the host's files into the archive.
function Get-VaultSourceFiles {
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [string[]]$ExcludedDirectories = @()
    )

    foreach ($filePath in [System.IO.Directory]::GetFiles($Directory)) {
        if (-not (Test-IsReparsePoint -Path $filePath)) {
            $filePath
        }
    }
    foreach ($subdirectory in [System.IO.Directory]::GetDirectories($Directory)) {
        # -contains compares strings case-insensitively, like Windows paths.
        if ((-not (Test-IsReparsePoint -Path $subdirectory)) -and ($ExcludedDirectories -notcontains $subdirectory)) {
            Get-VaultSourceFiles -Directory $subdirectory -ExcludedDirectories $ExcludedDirectories
        }
    }
}

# Files of the config folder that go into config.enc: everything except copies downloaded from the account.
function Get-ConfigFilesToSave {
    param([Parameter(Mandatory = $true)][string]$ConfigDirectory)

    $rootPath = $ConfigDirectory.TrimEnd('\')
    $excludedDirectories = @($VaultExcludedFolders | ForEach-Object { Join-Path $rootPath $_ })
    return @(Get-VaultSourceFiles -Directory $rootPath -ExcludedDirectories $excludedDirectories)
}

# In memory, so no unencrypted archive is ever written to the pendrive.
function ConvertTo-ZipBytes {
    param(
        [Parameter(Mandatory = $true)][string]$SourceDirectory,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$SourceFiles
    )

    $rootPrefix = $SourceDirectory.TrimEnd('\') + '\'
    $memory = New-Object System.IO.MemoryStream
    try {
        $archive = [System.IO.Compression.ZipArchive]::new($memory, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            foreach ($filePath in $SourceFiles) {
                $entryName = $filePath.Substring($rootPrefix.Length).Replace('\', '/')
                [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $archive, $filePath, $entryName, [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
            }
        }
        finally {
            $archive.Dispose()
        }
        return , $memory.ToArray()
    }
    finally {
        $memory.Dispose()
    }
}

function Expand-ZipBytes {
    param(
        [byte[]]$ZipBytes,
        [Parameter(Mandatory = $true)][string]$DestinationDirectory
    )

    $destinationPrefix = [System.IO.Path]::GetFullPath($DestinationDirectory).TrimEnd('\') + '\'
    $memory = New-Object System.IO.MemoryStream (, $ZipBytes)
    try {
        $archive = [System.IO.Compression.ZipArchive]::new($memory, [System.IO.Compression.ZipArchiveMode]::Read)
        try {
            foreach ($entry in $archive.Entries) {
                $targetPath = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($destinationPrefix, $entry.FullName))
                # An entry named like ..\..\file would otherwise be written outside the config folder.
                if (-not $targetPath.StartsWith($destinationPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                    throw "Archive entry points outside the config folder: $($entry.FullName)"
                }
                if ($entry.FullName.EndsWith('/')) {
                    [System.IO.Directory]::CreateDirectory($targetPath) | Out-Null
                    continue
                }
                [System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($targetPath)) | Out-Null
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $targetPath, $true)
            }
        }
        finally {
            $archive.Dispose()
        }
    }
    finally {
        $memory.Dispose()
    }
}

function Save-VaultFile {
    param(
        [byte[]]$VaultBytes,
        [Parameter(Mandatory = $true)][string]$Path
    )

    $pendingPath = $Path + $PendingVaultFileSuffix
    $stream = [System.IO.FileStream]::new($pendingPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $stream.Write($VaultBytes, 0, $VaultBytes.Length)
        # Forces the bytes onto the pendrive before the swap below.
        $stream.Flush($true)
    }
    finally {
        $stream.Dispose()
    }

    if (Test-Path -LiteralPath $Path) {
        # NullString: a plain $null becomes an empty string, which File.Replace rejects.
        [System.IO.File]::Replace($pendingPath, $Path, [NullString]::Value)
    }
    else {
        [System.IO.File]::Move($pendingPath, $Path)
    }
}

# A pending file means the last write was cut off; the previous config.enc is still intact.
function Remove-PendingVaultFile {
    param([Parameter(Mandatory = $true)][string]$VaultPath)

    $pendingPath = $VaultPath + $PendingVaultFileSuffix
    if (Test-Path -LiteralPath $pendingPath) {
        Remove-Item -LiteralPath $pendingPath -Force
    }
}

function Protect-ConfigFolder {
    param(
        [Parameter(Mandatory = $true)][string]$ConfigDirectory,
        [Parameter(Mandatory = $true)][string]$VaultPath,
        [Parameter(Mandatory = $true)][hashtable]$Keys
    )

    $sourceFiles = Get-ConfigFilesToSave -ConfigDirectory $ConfigDirectory
    $zipBytes = ConvertTo-ZipBytes -SourceDirectory $ConfigDirectory -SourceFiles $sourceFiles
    $vaultBytes = Protect-VaultBytes -PlainBytes $zipBytes -Keys $Keys
    Save-VaultFile -VaultBytes $vaultBytes -Path $VaultPath
    # The launcher prints it: a growing count explains a slow start.
    return $sourceFiles.Count
}

function Unprotect-ConfigFolder {
    param(
        [Parameter(Mandatory = $true)][string]$VaultPath,
        [Parameter(Mandatory = $true)][hashtable]$Keys,
        [Parameter(Mandatory = $true)][string]$ConfigDirectory
    )

    $vaultBytes = [System.IO.File]::ReadAllBytes($VaultPath)
    $zipBytes = Unprotect-VaultBytes -VaultBytes $vaultBytes -Keys $Keys
    Expand-ZipBytes -ZipBytes $zipBytes -DestinationDirectory $ConfigDirectory
}

function Get-PlainConfigState {
    param(
        [Parameter(Mandatory = $true)][string]$ConfigDirectory,
        [Parameter(Mandatory = $true)][string]$VaultPath,
        [Parameter(Mandatory = $true)][string]$OpenFlagPath
    )

    if (-not (Test-Path -LiteralPath $ConfigDirectory)) {
        return $PlainConfigMissing
    }
    if ((Test-Path -LiteralPath $OpenFlagPath) -or (-not (Test-Path -LiteralPath $VaultPath))) {
        return $PlainConfigUnsaved
    }
    return $PlainConfigAlreadySaved
}
