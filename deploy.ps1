# Copies the tool and the local, signature-checked claude.exe to a removable drive,
# then saves reference hashes on this computer for check-pendrive.ps1.
# Usage: .\deploy.ps1 -DriveLetter D

param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z]$')][string]$DriveLetter,
    [string]$ClaudeExecutableSource = (Join-Path $env:USERPROFILE '.local\bin\claude.exe')
)

$ErrorActionPreference = 'Stop'

$sourceDirectory = Join-Path $PSScriptRoot 'pendrive'
$expectedHashesFile = Join-Path $PSScriptRoot 'integrity\expected-hashes.json'
$driveRoot = "$($DriveLetter.ToUpper()):\"

. (Join-Path $sourceDirectory 'claude-pendrive\lib\settings.ps1')
. (Join-Path $sourceDirectory 'claude-pendrive\lib\integrity.ps1')
. (Join-Path $PSScriptRoot 'scripts\manifest.ps1')

function Assert-RemovableDrive {
    param([Parameter(Mandatory = $true)][string]$Letter)

    $volume = Get-Volume -DriveLetter $Letter -ErrorAction SilentlyContinue
    if ($null -eq $volume) {
        throw "Drive $Letter`: not found"
    }
    # Guards against deploying onto the system disk by a typo in the drive letter.
    if ($volume.DriveType -ne 'Removable') {
        throw "Drive $Letter`: is $($volume.DriveType), expected Removable"
    }
}

function Assert-TrustedSourceExecutable {
    param([Parameter(Mandatory = $true)][string]$Path)

    $check = Test-ClaudeBinarySignature -ExecutablePath $Path -ExpectedSignerName $ExpectedSignerName
    if (-not $check.IsTrusted) {
        throw "Source claude.exe is not trusted: $($check.Reason)"
    }
}

# Copies the managed files one by one, so nothing else lying in the source folder reaches the pendrive.
function Copy-ToolFiles {
    param([Parameter(Mandatory = $true)][string[]]$RelativePaths)

    foreach ($relativePath in $RelativePaths) {
        if ($relativePath -eq $ClaudeExecutableRelativePath) {
            continue
        }
        $targetPath = Join-Path $driveRoot $relativePath
        $targetDirectory = Split-Path $targetPath -Parent
        if (-not (Test-Path -LiteralPath $targetDirectory)) {
            New-Item -ItemType Directory -Path $targetDirectory | Out-Null
        }
        Copy-Item -LiteralPath (Join-Path $sourceDirectory $relativePath) -Destination $targetPath -Force
    }
    Copy-Item -LiteralPath $ClaudeExecutableSource -Destination (Join-Path $driveRoot $ClaudeExecutableRelativePath) -Force
}

function Save-ExpectedHashes {
    param([Parameter(Mandatory = $true)][string[]]$RelativePaths)

    # Hashes are read from the drive, so a broken copy shows up right away as MISSING.
    $hashes = Get-ManagedFileHashes -DriveRoot $driveRoot -RelativePaths $RelativePaths
    $missing = @($hashes.Keys | Where-Object { $null -eq $hashes[$_] })
    if ($missing.Count -gt 0) {
        throw "Copy incomplete, missing on drive: $($missing -join ', ')"
    }
    # A reference value of UNREADABLE would later match an unreadable file on the drive and pass the check.
    $unreadable = @($hashes.Keys | Where-Object { $hashes[$_] -eq $UnreadableHashValue })
    if ($unreadable.Count -gt 0) {
        throw "Could not read on drive (another program may hold them, try again): $($unreadable -join ', ')"
    }

    $hashesDirectory = Split-Path $expectedHashesFile -Parent
    if (-not (Test-Path -LiteralPath $hashesDirectory)) {
        New-Item -ItemType Directory -Path $hashesDirectory | Out-Null
    }
    $hashes | ConvertTo-Json | Set-Content -LiteralPath $expectedHashesFile -Encoding UTF8
}

Assert-RemovableDrive -Letter $DriveLetter
Assert-TrustedSourceExecutable -Path $ClaudeExecutableSource
$managedPaths = Get-ManagedRelativePaths -SourceDirectory $sourceDirectory
Write-Host "Copying tool files and claude.exe to $driveRoot ..."
Copy-ToolFiles -RelativePaths $managedPaths
Save-ExpectedHashes -RelativePaths $managedPaths
Write-Host "Done. Reference hashes saved to $expectedHashesFile"
