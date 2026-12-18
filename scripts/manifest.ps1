# Lists the tool files on the pendrive and compares their SHA-256 hashes with the ones saved at deploy time.
# The reference hashes live on the home computer: a copy on the pendrive could be swapped together with the scripts.

$ClaudeExecutableRelativePath = 'claude-pendrive\claude.exe'

# Expected to change between deploys: the encrypted saved login, and the Windows system folder.
$IgnoredRelativePaths = @(
    'claude-pendrive\config.enc',
    'System Volume Information'
)

# Readable only by the system, so not listed and not checked at all. Nothing runs from it.
$SystemRelativePaths = @('System Volume Information')

$DriveRootDisplayName = '(drive root)'
$UnreadableHashValue = 'UNREADABLE'

# Written only while a session runs and deleted when it ends cleanly. Found at home, each one
# means an interrupted session or a planted file (e.g. a config\ with hooks), so it is reported.
$SessionRelativePaths = @(
    'claude-pendrive\config',
    'claude-pendrive\config-guest',
    'claude-pendrive\tmp',
    'claude-pendrive\config.enc.new',
    'claude-pendrive\config.open',
    'claude-pendrive\session.lock'
)

function Get-RelativePath {
    param(
        [Parameter(Mandatory = $true)][string]$FullPath,
        [Parameter(Mandatory = $true)][string]$Root
    )

    $normalizedRoot = $Root.TrimEnd('\') + '\'
    return $FullPath.Substring($normalizedRoot.Length)
}

# Session files and a claude.exe left in the source folder (e.g. after a test run there) are not tool files:
# deploying them would put a test login or an unchecked executable on the pendrive.
function Get-ManagedRelativePaths {
    param([Parameter(Mandatory = $true)][string]$SourceDirectory)

    $relativePaths = @(Get-ChildItem -LiteralPath $SourceDirectory -Recurse -File | ForEach-Object {
        Get-RelativePath -FullPath $_.FullName -Root $SourceDirectory
    } | Where-Object {
        (-not (Test-IsSessionPath -RelativePath $_)) -and (-not (Test-IsUnderPath -RelativePath $_ -Path $IgnoredRelativePaths)) -and
        ($_ -ne $ClaudeExecutableRelativePath)
    })
    return $relativePaths + $ClaudeExecutableRelativePath
}

function Get-ManagedFileHashes {
    param(
        [Parameter(Mandatory = $true)][string]$DriveRoot,
        [Parameter(Mandatory = $true)][string[]]$RelativePaths
    )

    $hashes = [ordered]@{}
    foreach ($relativePath in $RelativePaths) {
        $fullPath = Join-Path $DriveRoot $relativePath
        if (Test-Path -LiteralPath $fullPath -PathType Leaf) {
            try {
                $hashes[$relativePath] = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256 -ErrorAction Stop).Hash
            }
            catch {
                # A file that cannot be read counts as changed, not as a crash of the check.
                $hashes[$relativePath] = $UnreadableHashValue
            }
        }
        else {
            $hashes[$relativePath] = $null
        }
    }
    return $hashes
}

function Compare-FileHashes {
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Expected,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Actual
    )

    foreach ($relativePath in $Expected.Keys) {
        $status = 'OK'
        if ($null -eq $Actual[$relativePath]) {
            $status = 'MISSING'
        }
        elseif (($Actual[$relativePath] -eq $UnreadableHashValue) -or ($Actual[$relativePath] -ne $Expected[$relativePath])) {
            $status = 'MODIFIED'
        }
        [pscustomobject]@{ RelativePath = $relativePath; Status = $status }
    }
}

# True when $RelativePath is one of $Path or lies inside one of them.
function Test-IsUnderPath {
    param(
        [Parameter(Mandatory = $true)][string]$RelativePath,
        [Parameter(Mandatory = $true)][string[]]$Path
    )

    foreach ($candidate in $Path) {
        if ($RelativePath -eq $candidate -or $RelativePath.StartsWith($candidate + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Test-IsSessionPath {
    param([Parameter(Mandatory = $true)][string]$RelativePath)
    return (Test-IsUnderPath -RelativePath $RelativePath -Path $SessionRelativePaths)
}

# One row per session file or folder that exists, without listing what is inside.
function Find-SessionLeftovers {
    param([Parameter(Mandatory = $true)][string]$DriveRoot)

    foreach ($relativePath in $SessionRelativePaths) {
        if (Test-Path -LiteralPath (Join-Path $DriveRoot $relativePath)) {
            [pscustomobject]@{ RelativePath = $relativePath; Status = 'LEFTOVER' }
        }
    }
}

# The tool never sets permissions, so every entry below the drive root only inherits them.
# A deny entry anywhere (also on the root) or an own entry below the root was set on purpose:
# it can hide files from this check or stop config.enc from being saved.
# Returns the finding status, or $null when the permissions look like a fresh copy.
function Get-PermissionStatus {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [bool]$IsDriveRoot = $false
    )

    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    }
    catch {
        return 'UNREADABLE'
    }
    if ((-not $IsDriveRoot) -and $acl.AreAccessRulesProtected) {
        return 'PERMISSIONS'
    }
    foreach ($rule in $acl.Access) {
        if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Deny) {
            return 'PERMISSIONS'
        }
        if ((-not $IsDriveRoot) -and (-not $rule.IsInherited)) {
            return 'PERMISSIONS'
        }
    }
    return $null
}

function New-Finding {
    param(
        [Parameter(Mandatory = $true)][string]$RelativePath,
        [Parameter(Mandatory = $true)][string]$Status
    )
    return [pscustomobject]@{ RelativePath = $RelativePath; Status = $Status }
}

# Own recursion instead of Get-ChildItem -Recurse -ErrorAction SilentlyContinue: a folder that cannot
# be listed must be a finding, not silently skipped, and links must be reported, not followed.
function Find-UnexpectedEntries {
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][string]$DriveRoot,
        [Parameter(Mandatory = $true)][string[]]$ManagedRelativePaths
    )

    try {
        $entryPaths = [System.IO.Directory]::GetFileSystemEntries($Directory)
    }
    catch {
        $relativeDirectory = Get-RelativePath -FullPath ($Directory.TrimEnd('\') + '\') -Root $DriveRoot
        if (-not $relativeDirectory) {
            $relativeDirectory = $DriveRootDisplayName
        }
        New-Finding -RelativePath $relativeDirectory.TrimEnd('\') -Status 'UNREADABLE'
        return
    }
    foreach ($entryPath in $entryPaths) {
        $relativePath = Get-RelativePath -FullPath $entryPath -Root $DriveRoot
        if (Test-IsUnderPath -RelativePath $relativePath -Path $SystemRelativePaths) {
            continue
        }
        try {
            $attributes = [System.IO.File]::GetAttributes($entryPath)
        }
        catch {
            New-Finding -RelativePath $relativePath -Status 'UNREADABLE'
            continue
        }
        # Checked also for config.enc and session paths, whose content is not listed.
        $permissionStatus = Get-PermissionStatus -Path $entryPath
        if ($null -ne $permissionStatus) {
            New-Finding -RelativePath $relativePath -Status $permissionStatus
        }
        if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            New-Finding -RelativePath $relativePath -Status 'LINK'
            continue
        }
        # Session paths are reported once by Find-SessionLeftovers.
        if ((Test-IsUnderPath -RelativePath $relativePath -Path $IgnoredRelativePaths) -or (Test-IsSessionPath -RelativePath $relativePath)) {
            continue
        }
        if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
            Find-UnexpectedEntries -Directory $entryPath -DriveRoot $DriveRoot -ManagedRelativePaths $ManagedRelativePaths
            continue
        }
        if ($ManagedRelativePaths -notcontains $relativePath) {
            New-Finding -RelativePath $relativePath -Status 'UNEXPECTED'
        }
    }
}

# Reports files that should not be there, links, unreadable folders and changed permissions.
function Find-UnexpectedFiles {
    param(
        [Parameter(Mandatory = $true)][string]$DriveRoot,
        [Parameter(Mandatory = $true)][string[]]$ManagedRelativePaths
    )

    $rootStatus = Get-PermissionStatus -Path $DriveRoot -IsDriveRoot $true
    if ($null -ne $rootStatus) {
        New-Finding -RelativePath $DriveRootDisplayName -Status $rootStatus
    }
    Find-UnexpectedEntries -Directory $DriveRoot -DriveRoot $DriveRoot -ManagedRelativePaths $ManagedRelativePaths
}
