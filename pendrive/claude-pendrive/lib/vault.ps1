# Packs the trusted config folder into an encrypted file and back.
# Requires settings.ps1 and crypto.ps1 to be dot-sourced first. Keep this file ASCII only.

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Test-IsReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)

    $attributes = [System.IO.File]::GetAttributes($Path)
    return (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

# A junction or symlink in place of a session file or folder points at the host's files:
# packing it would copy them onto the pendrive, deleting or writing it could change them.
# Reads the attributes of the link itself: Test-Path follows a link and reports a dangling one as missing.
function Test-IsExistingLink {
    param([Parameter(Mandatory = $true)][string]$Path)

    try {
        return (Test-IsReparsePoint -Path $Path)
    }
    catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] {
        return $false
    }
}

# The MAC at the end of config.enc changes with every save (new IV), so a flag signed together
# with it is valid only next to the config.enc it was written for: an old flag recovered from the
# drive cannot be replayed later. Empty when there is no config.enc yet.
function Get-VaultTag {
    param([Parameter(Mandatory = $true)][string]$VaultPath)

    if (-not (Test-Path -LiteralPath $VaultPath -PathType Leaf)) {
        return , ([byte[]]@())
    }
    return , (Get-VaultTagFromBytes -VaultBytes ([System.IO.File]::ReadAllBytes($VaultPath)))
}

function Get-VaultTagFromBytes {
    param([byte[]]$VaultBytes)

    if (($null -eq $VaultBytes) -or ($VaultBytes.Length -lt $HmacSizeBytes)) {
        return , ([byte[]]@())
    }
    $tag = New-Object byte[] $HmacSizeBytes
    [Array]::Copy($VaultBytes, $VaultBytes.Length - $HmacSizeBytes, $tag, 0, $HmacSizeBytes)
    return , $tag
}

# Random nonce + one MAC per vault tag, made with the vault MAC key over label, nonce and tag.
# Only someone who knows the password can make one.
function New-OpenFlagBytes {
    param(
        [byte[]]$CurrentVaultTag,
        [byte[]]$NextVaultTag,
        [Parameter(Mandatory = $true)][hashtable]$Keys
    )

    $nonce = New-RandomBytes -Count $OpenFlagNonceSizeBytes
    $currentMac = Get-OpenFlagMac -Nonce $nonce -VaultTag $CurrentVaultTag -Keys $Keys
    $nextMac = Get-OpenFlagMac -Nonce $nonce -VaultTag $NextVaultTag -Keys $Keys
    return , ([byte[]]($nonce + $currentMac + $nextMac))
}

function Get-OpenFlagMac {
    param(
        [byte[]]$Nonce,
        [byte[]]$VaultTag,
        [Parameter(Mandatory = $true)][hashtable]$Keys
    )

    # The label keeps this MAC from ever matching one computed over config.enc bytes.
    $signedBytes = [byte[]]([System.Text.Encoding]::ASCII.GetBytes($OpenFlagLabel) + $Nonce + $VaultTag)
    return , (Get-VaultMac -Bytes $signedBytes -Count $signedBytes.Length -MacKey $Keys.MacKey)
}

function Test-OpenFlagBytes {
    param(
        [byte[]]$FlagBytes,
        [byte[]]$VaultTag,
        [Parameter(Mandatory = $true)][hashtable]$Keys
    )

    if (($null -eq $FlagBytes) -or ($FlagBytes.Length -ne ($OpenFlagNonceSizeBytes + $OpenFlagMacCount * $HmacSizeBytes))) {
        return $false
    }
    $nonce = New-Object byte[] $OpenFlagNonceSizeBytes
    [Array]::Copy($FlagBytes, 0, $nonce, 0, $OpenFlagNonceSizeBytes)
    $expectedMac = Get-OpenFlagMac -Nonce $nonce -VaultTag $VaultTag -Keys $Keys
    for ($macIndex = 0; $macIndex -lt $OpenFlagMacCount; $macIndex++) {
        $offset = $OpenFlagNonceSizeBytes + $macIndex * $HmacSizeBytes
        if (Test-MacMatches -ExpectedMac $expectedMac -Bytes $FlagBytes -Offset $offset) {
            return $true
        }
    }
    return $false
}

# Without -NextVaultTag the flag is signed twice for the current config.enc (right after unpacking).
function Write-OpenConfigFlag {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$VaultPath,
        [Parameter(Mandatory = $true)][hashtable]$Keys,
        [byte[]]$NextVaultTag
    )

    if (Test-IsExistingLink -Path $Path) {
        throw "Refusing to write $Path`: it is a link to another place."
    }
    $currentVaultTag = Get-VaultTag -VaultPath $VaultPath
    if ($null -eq $NextVaultTag) {
        $NextVaultTag = $currentVaultTag
    }
    $flagBytes = New-OpenFlagBytes -CurrentVaultTag $currentVaultTag -NextVaultTag $NextVaultTag -Keys $Keys
    [System.IO.File]::WriteAllBytes($Path, $flagBytes)
}

# Zeroes the flag before deleting it: on NTFS a file this small lives inside the file table and
# could be recovered after a plain delete, then replayed together with an old copy of config.enc.
function Remove-OpenConfigFlag {
    param([Parameter(Mandatory = $true)][string]$Path)

    # Writing zeros through a link would change a file elsewhere. A link left here makes the next start refuse.
    if ((Test-IsExistingLink -Path $Path) -or (-not (Test-Path -LiteralPath $Path -PathType Leaf))) {
        return
    }
    # Shared: a virus scanner reading the freshly written flag must not make the exit fail.
    $sharing = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $stream = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, $sharing)
    try {
        $zeros = New-Object byte[] $stream.Length
        $stream.Write($zeros, 0, $zeros.Length)
        $stream.Flush($true)
    }
    finally {
        $stream.Dispose()
    }
    Remove-Item -LiteralPath $Path -Force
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
    # Links below the root are skipped by Get-VaultSourceFiles; the root itself is checked here.
    if (Test-IsReparsePoint -Path $rootPath) {
        throw "Refusing to pack $rootPath`: it is a link to another folder."
    }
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
    if (Test-Path -LiteralPath $pendingPath -PathType Leaf) {
        Remove-Item -LiteralPath $pendingPath -Force
    }
}

# With -OpenFlagPath the flag is re-signed for the old and the new config.enc before the swap:
# a session cut between the swap and deleting the flag is then still recognised as interrupted.
function Save-ConfigVault {
    param(
        [Parameter(Mandatory = $true)][byte[]]$ZipBytes,
        [Parameter(Mandatory = $true)][string]$VaultPath,
        [Parameter(Mandatory = $true)][hashtable]$Keys,
        [string]$OpenFlagPath
    )

    $vaultBytes = Protect-VaultBytes -PlainBytes $ZipBytes -Keys $Keys
    if ($OpenFlagPath) {
        Write-OpenConfigFlag -Path $OpenFlagPath -VaultPath $VaultPath -Keys $Keys -NextVaultTag (Get-VaultTagFromBytes -VaultBytes $vaultBytes)
    }
    Save-VaultFile -VaultBytes $vaultBytes -Path $VaultPath
}

function Protect-ConfigFolder {
    param(
        [Parameter(Mandatory = $true)][string]$ConfigDirectory,
        [Parameter(Mandatory = $true)][string]$VaultPath,
        [Parameter(Mandatory = $true)][hashtable]$Keys,
        [string]$OpenFlagPath
    )

    $sourceFiles = Get-ConfigFilesToSave -ConfigDirectory $ConfigDirectory
    $zipBytes = ConvertTo-ZipBytes -SourceDirectory $ConfigDirectory -SourceFiles $sourceFiles
    Save-ConfigVault -ZipBytes $zipBytes -VaultPath $VaultPath -Keys $Keys -OpenFlagPath $OpenFlagPath
    # The launcher prints it: a growing count explains a slow start.
    return $sourceFiles.Count
}

# Paths of the recovered files that config\ holds as plain files (no links).
function Get-RecoveredConfigFiles {
    param([Parameter(Mandatory = $true)][string]$ConfigDirectory)

    $rootPath = $ConfigDirectory.TrimEnd('\')
    if (Test-IsReparsePoint -Path $rootPath) {
        throw "Refusing to read $rootPath`: it is a link to another folder."
    }
    $recoveredFiles = [ordered]@{}
    foreach ($entryName in $RecoveredConfigEntries) {
        $filePath = Join-Path $rootPath ($entryName.Replace('/', '\'))
        if ((Test-Path -LiteralPath $filePath -PathType Leaf) -and (-not (Test-IsReparsePoint -Path $filePath))) {
            $recoveredFiles[$entryName] = $filePath
        }
    }
    return $recoveredFiles
}

# The saved archive with only the recovered files replaced by their copies from config\.
function New-RecoveredZipBytes {
    param(
        [Parameter(Mandatory = $true)][byte[]]$SavedZipBytes,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$RecoveredFiles
    )

    $savedStream = New-Object System.IO.MemoryStream (, $SavedZipBytes)
    $outputStream = New-Object System.IO.MemoryStream
    try {
        $savedArchive = [System.IO.Compression.ZipArchive]::new($savedStream, [System.IO.Compression.ZipArchiveMode]::Read)
        $outputArchive = [System.IO.Compression.ZipArchive]::new($outputStream, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            foreach ($entry in $savedArchive.Entries) {
                # For these names config\ is the truth: a token deleted by /logout must not come back.
                # -contains compares case-insensitively, like Windows file names.
                if ($RecoveredConfigEntries -contains $entry.FullName) {
                    continue
                }
                $copiedEntry = $outputArchive.CreateEntry($entry.FullName, [System.IO.Compression.CompressionLevel]::Optimal)
                $sourceEntryStream = $entry.Open()
                $copiedEntryStream = $copiedEntry.Open()
                try {
                    $sourceEntryStream.CopyTo($copiedEntryStream)
                }
                finally {
                    $copiedEntryStream.Dispose()
                    $sourceEntryStream.Dispose()
                }
            }
            foreach ($entryName in $RecoveredFiles.Keys) {
                [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $outputArchive, $RecoveredFiles[$entryName], $entryName, [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
            }
        }
        finally {
            $outputArchive.Dispose()
            $savedArchive.Dispose()
        }
        return , $outputStream.ToArray()
    }
    finally {
        $outputStream.Dispose()
        $savedStream.Dispose()
    }
}

# Interrupted session: keeps the last config.enc and takes from config\ only the login token and the
# prompt history. Settings, hooks, plugins and MCP servers changed in that session are dropped.
# Returns the names of the files taken from config\.
function Protect-RecoveredConfig {
    param(
        [Parameter(Mandatory = $true)][string]$ConfigDirectory,
        [Parameter(Mandatory = $true)][string]$VaultPath,
        [Parameter(Mandatory = $true)][string]$OpenFlagPath,
        [Parameter(Mandatory = $true)][hashtable]$Keys
    )

    $recoveredFiles = Get-RecoveredConfigFiles -ConfigDirectory $ConfigDirectory
    $savedZipBytes = Unprotect-VaultBytes -VaultBytes ([System.IO.File]::ReadAllBytes($VaultPath)) -Keys $Keys
    $zipBytes = New-RecoveredZipBytes -SavedZipBytes $savedZipBytes -RecoveredFiles $recoveredFiles
    Save-ConfigVault -ZipBytes $zipBytes -VaultPath $VaultPath -Keys $Keys -OpenFlagPath $OpenFlagPath
    return @($recoveredFiles.Keys)
}

# Rewrites config.enc with its own bytes, the same steps as the save on exit. Run before unpacking:
# permissions planted on config.enc or its folder would otherwise surface only on exit, with the
# token already unencrypted on the pendrive. Without config.enc it tries a pending file instead.
# The flag is written on open and before every save, so it is checked the same way; this also deletes
# a stale flag left without config\. Links in place of both files are refused earlier by the launcher.
function Assert-VaultWritable {
    param(
        [Parameter(Mandatory = $true)][string]$VaultPath,
        [Parameter(Mandatory = $true)][string]$OpenFlagPath
    )

    [System.IO.File]::WriteAllBytes($OpenFlagPath, [byte[]]@())
    Remove-OpenConfigFlag -Path $OpenFlagPath
    if (Test-Path -LiteralPath $VaultPath -PathType Leaf) {
        Save-VaultFile -VaultBytes ([System.IO.File]::ReadAllBytes($VaultPath)) -Path $VaultPath
        return
    }
    [System.IO.File]::WriteAllBytes($VaultPath + $PendingVaultFileSuffix, [byte[]]@())
    Remove-PendingVaultFile -VaultPath $VaultPath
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

# Without -Keys and -VaultPath a flag cannot be verified and the folder counts as Untrusted: only the trusted
# start, which knows the password, may decide that config\ is an interrupted session.
function Get-PlainConfigState {
    param(
        [Parameter(Mandatory = $true)][string]$ConfigDirectory,
        [Parameter(Mandatory = $true)][string]$OpenFlagPath,
        [string]$VaultPath,
        [hashtable]$Keys
    )

    if (-not (Test-Path -LiteralPath $ConfigDirectory)) {
        return $PlainConfigMissing
    }
    if (-not (Test-Path -LiteralPath $OpenFlagPath)) {
        return $PlainConfigAlreadySaved
    }
    $isFlagUsable = (Test-Path -LiteralPath $OpenFlagPath -PathType Leaf) -and (-not (Test-IsReparsePoint -Path $OpenFlagPath))
    if ($isFlagUsable -and ($null -ne $Keys) -and $VaultPath) {
        $flagBytes = [System.IO.File]::ReadAllBytes($OpenFlagPath)
        $vaultTag = Get-VaultTag -VaultPath $VaultPath
        if (Test-OpenFlagBytes -FlagBytes $flagBytes -VaultTag $vaultTag -Keys $Keys) {
            return $PlainConfigUnsaved
        }
    }
    return $PlainConfigUntrusted
}
