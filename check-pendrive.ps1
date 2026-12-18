# Run at home after using the pendrive on another computer.
# Reports tool files that were changed or removed and any file that should not be there.
# Usage: .\check-pendrive.ps1 -DriveLetter D

param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z]$')][string]$DriveLetter
)

$ErrorActionPreference = 'Stop'

$sourceDirectory = Join-Path $PSScriptRoot 'pendrive'
$expectedHashesFile = Join-Path $PSScriptRoot 'integrity\expected-hashes.json'
$driveRoot = "$($DriveLetter.ToUpper()):\"

. (Join-Path $PSScriptRoot 'scripts\manifest.ps1')

function Read-ExpectedHashes {
    if (-not (Test-Path -LiteralPath $expectedHashesFile)) {
        throw "No reference hashes at $expectedHashesFile. Run deploy.ps1 first."
    }
    $hashes = [ordered]@{}
    $parsed = Get-Content -LiteralPath $expectedHashesFile -Raw | ConvertFrom-Json
    foreach ($property in $parsed.PSObject.Properties) {
        $hashes[$property.Name] = $property.Value
    }
    return $hashes
}

$expectedHashes = Read-ExpectedHashes
$managedPaths = [string[]]@($expectedHashes.Keys)
$actualHashes = Get-ManagedFileHashes -DriveRoot $driveRoot -RelativePaths $managedPaths

$findings = @(Compare-FileHashes -Expected $expectedHashes -Actual $actualHashes | Where-Object { $_.Status -ne 'OK' })
$findings += @(Find-SessionLeftovers -DriveRoot $driveRoot)
$findings += @(Find-UnexpectedFiles -DriveRoot $driveRoot -ManagedRelativePaths $managedPaths)

if ($findings.Count -eq 0) {
    Write-Host 'Pendrive OK: all tool files match, no session leftovers, no unexpected files, links or changed permissions.' -ForegroundColor Green
    exit 0
}

Write-Host 'Pendrive needs attention:' -ForegroundColor Red
$findings | Format-Table -AutoSize | Out-String | Write-Host
if (@($findings | Where-Object { $_.Status -eq 'LEFTOVER' }).Count -gt 0) {
    Write-Host 'LEFTOVER: a session was cut off or the file was planted. Look at it and delete it before the next start.cmd.' -ForegroundColor Yellow
}
if (@($findings | Where-Object { @('LINK', 'PERMISSIONS', 'UNREADABLE') -contains $_.Status }).Count -gt 0) {
    Write-Host 'LINK, PERMISSIONS, UNREADABLE: the tool never creates links or sets permissions, so another computer did this on purpose.' -ForegroundColor Yellow
    Write-Host 'Such changes can hide files from this check. Copy nothing from the pendrive, format it and run deploy.ps1 again (you will log in again).' -ForegroundColor Yellow
}
exit 1
