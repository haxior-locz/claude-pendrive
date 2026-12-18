# Lists the tool files on the pendrive and compares their SHA-256 hashes with the ones saved at deploy time.
# The reference hashes live on the home computer: a copy on the pendrive could be swapped together with the scripts.

$ClaudeExecutableRelativePath = 'claude-pendrive\claude.exe'

# Expected to change between deploys: the encrypted saved login, and the Windows system folder.
$IgnoredRelativePaths = @(
    'claude-pendrive\config.enc',
    'System Volume Information'
)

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
            $hashes[$relativePath] = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash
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
        elseif ($Actual[$relativePath] -ne $Expected[$relativePath]) {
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

function Find-UnexpectedFiles {
    param(
        [Parameter(Mandatory = $true)][string]$DriveRoot,
        [Parameter(Mandatory = $true)][string[]]$ManagedRelativePaths
    )

    # SilentlyContinue: System Volume Information is not readable without admin rights.
    $allFiles = Get-ChildItem -LiteralPath $DriveRoot -Recurse -Force -File -ErrorAction SilentlyContinue
    foreach ($file in $allFiles) {
        $relativePath = Get-RelativePath -FullPath $file.FullName -Root $DriveRoot
        # Session paths are reported once by Find-SessionLeftovers.
        if ((Test-IsUnderPath -RelativePath $relativePath -Path $IgnoredRelativePaths) -or
            (Test-IsSessionPath -RelativePath $relativePath) -or
            ($ManagedRelativePaths -contains $relativePath)) {
            continue
        }
        [pscustomobject]@{ RelativePath = $relativePath; Status = 'UNEXPECTED' }
    }
}
