# Lists the tool files on the pendrive and compares their SHA-256 hashes with the ones saved at deploy time.
# The reference hashes live on the home computer: a copy on the pendrive could be swapped together with the scripts.

$ClaudeExecutableRelativePath = 'claude-pendrive\claude.exe'

# Folders the tool itself writes to during a session, plus the Windows system folder.
$IgnoredRelativeFolders = @(
    'claude-pendrive\config',
    'claude-pendrive\config-guest',
    'claude-pendrive\tmp',
    # Single files, matched exactly: the encrypted saved login, its pending write and the open-session flag.
    'claude-pendrive\config.enc',
    'claude-pendrive\config.enc.new',
    'claude-pendrive\config.open',
    'System Volume Information',
    # Claude Code runs with the pendrive root as working directory and may keep project settings here.
    '.claude'
)

function Get-RelativePath {
    param(
        [Parameter(Mandatory = $true)][string]$FullPath,
        [Parameter(Mandatory = $true)][string]$Root
    )

    $normalizedRoot = $Root.TrimEnd('\') + '\'
    return $FullPath.Substring($normalizedRoot.Length)
}

function Get-ManagedRelativePaths {
    param([Parameter(Mandatory = $true)][string]$SourceDirectory)

    $relativePaths = @(Get-ChildItem -LiteralPath $SourceDirectory -Recurse -File | ForEach-Object {
        Get-RelativePath -FullPath $_.FullName -Root $SourceDirectory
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

function Test-IsIgnoredPath {
    param([Parameter(Mandatory = $true)][string]$RelativePath)

    foreach ($folder in $IgnoredRelativeFolders) {
        if ($RelativePath -eq $folder -or $RelativePath.StartsWith($folder + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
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
        if ((Test-IsIgnoredPath -RelativePath $relativePath) -or ($ManagedRelativePaths -contains $relativePath)) {
            continue
        }
        [pscustomobject]@{ RelativePath = $relativePath; Status = 'UNEXPECTED' }
    }
}
