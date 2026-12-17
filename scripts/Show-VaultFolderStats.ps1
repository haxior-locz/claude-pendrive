# Lists which folders inside config.enc hold the most files, to find what slows down unpacking.
# Decrypts in memory only: nothing is written to disk and no file content is printed.
# Run in Windows PowerShell 5.1 on the home computer. Keep this file ASCII only.

param(
    [Parameter(Mandatory = $true)][string]$VaultPath,
    [int]$FolderDepth = 2,
    [int]$TopCount = 20
)

$ErrorActionPreference = 'Stop'
$libDirectory = Join-Path $PSScriptRoot '..\pendrive\claude-pendrive\lib'
. (Join-Path $libDirectory 'settings.ps1')
. (Join-Path $libDirectory 'crypto.ps1')
. (Join-Path $libDirectory 'vault.ps1')

function Get-EntryFolder {
    param([Parameter(Mandatory = $true)][string]$EntryName, [Parameter(Mandatory = $true)][int]$Depth)

    $folderParts = @($EntryName.Split('/') | Select-Object -SkipLast 1)
    if ($folderParts.Count -eq 0) {
        return '(config root)'
    }
    return (($folderParts | Select-Object -First $Depth) -join '\')
}

$vaultBytes = [System.IO.File]::ReadAllBytes($VaultPath)
$password = Read-Host -Prompt 'Password for the saved login' -AsSecureString
$keys = Get-VaultKeysForPassword -VaultBytes $vaultBytes -Password $password
if ($null -eq $keys) {
    Write-Host 'Wrong password.' -ForegroundColor Red
    exit 1
}

$zipBytes = Unprotect-VaultBytes -VaultBytes $vaultBytes -Keys $keys
$memory = New-Object System.IO.MemoryStream (, $zipBytes)
try {
    $archive = [System.IO.Compression.ZipArchive]::new($memory, [System.IO.Compression.ZipArchiveMode]::Read)
    try {
        $fileEntries = @($archive.Entries | Where-Object { -not $_.FullName.EndsWith('/') })
        Write-Host "Files in config.enc: $($fileEntries.Count)"
        $fileEntries |
            Group-Object -Property { Get-EntryFolder -EntryName $_.FullName -Depth $FolderDepth } |
            ForEach-Object {
                [pscustomobject]@{
                    Folder = $_.Name
                    Files  = $_.Count
                    SizeKB = [math]::Round((($_.Group | Measure-Object -Property Length -Sum).Sum) / 1KB)
                }
            } |
            Sort-Object -Property Files -Descending |
            Select-Object -First $TopCount |
            Format-Table -AutoSize
    }
    finally {
        $archive.Dispose()
    }
}
finally {
    $memory.Dispose()
    # The archive holds the login token: do not leave it in memory longer than needed.
    [Array]::Clear($zipBytes, 0, $zipBytes.Length)
}
