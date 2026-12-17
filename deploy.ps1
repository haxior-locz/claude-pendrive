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

function Copy-ToolFiles {
    Copy-Item -Path (Join-Path $sourceDirectory '*') -Destination $driveRoot -Recurse -Force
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

    $hashesDirectory = Split-Path $expectedHashesFile -Parent
    if (-not (Test-Path -LiteralPath $hashesDirectory)) {
        New-Item -ItemType Directory -Path $hashesDirectory | Out-Null
    }
    $hashes | ConvertTo-Json | Set-Content -LiteralPath $expectedHashesFile -Encoding UTF8
}

Assert-RemovableDrive -Letter $DriveLetter
Assert-TrustedSourceExecutable -Path $ClaudeExecutableSource
Write-Host "Copying tool files and claude.exe to $driveRoot ..."
Copy-ToolFiles
Save-ExpectedHashes -RelativePaths (Get-ManagedRelativePaths -SourceDirectory $sourceDirectory)
Write-Host "Done. Reference hashes saved to $expectedHashesFile"
