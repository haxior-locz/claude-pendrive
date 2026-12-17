# Pester 3.4 (built into Windows). Run: Invoke-Pester <project>\tests

$libDirectory = Join-Path $PSScriptRoot '..\pendrive\claude-pendrive\lib'
. (Join-Path $libDirectory 'settings.ps1')
. (Join-Path $libDirectory 'crypto.ps1')
. (Join-Path $libDirectory 'vault.ps1')

$TestIterations = 1000

function New-TestKeys {
    $password = ConvertTo-SecureString -String 'correct horse battery' -AsPlainText -Force
    return (New-VaultKeysForNewPassword -Password $password -Iterations $TestIterations)
}

function New-TestConfigFolder {
    param([Parameter(Mandatory = $true)][string]$Path)
    New-Item -ItemType Directory -Path (Join-Path $Path 'projects\D--') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $Path '.credentials.json') -Value 'token'
    Set-Content -LiteralPath (Join-Path $Path 'projects\D--\session.jsonl') -Value 'conversation'
}

Describe 'Protect-ConfigFolder and Unprotect-ConfigFolder' {
    It 'restores every file with its content' {
        $source = Join-Path $TestDrive 'roundtrip-source'
        $restored = Join-Path $TestDrive 'roundtrip-restored'
        $vaultPath = Join-Path $TestDrive 'roundtrip.enc'
        New-TestConfigFolder -Path $source
        $keys = New-TestKeys

        Protect-ConfigFolder -ConfigDirectory $source -VaultPath $vaultPath -Keys $keys
        Unprotect-ConfigFolder -VaultPath $vaultPath -Keys $keys -ConfigDirectory $restored

        Get-Content -LiteralPath (Join-Path $restored '.credentials.json') | Should Be 'token'
        Get-Content -LiteralPath (Join-Path $restored 'projects\D--\session.jsonl') | Should Be 'conversation'
    }

    It 'replaces an existing encrypted file and leaves no pending file' {
        $source = Join-Path $TestDrive 'replace-source'
        $restored = Join-Path $TestDrive 'replace-restored'
        $vaultPath = Join-Path $TestDrive 'replace.enc'
        New-TestConfigFolder -Path $source
        $keys = New-TestKeys
        Protect-ConfigFolder -ConfigDirectory $source -VaultPath $vaultPath -Keys $keys
        Set-Content -LiteralPath (Join-Path $source '.credentials.json') -Value 'refreshed token'

        Protect-ConfigFolder -ConfigDirectory $source -VaultPath $vaultPath -Keys $keys
        Unprotect-ConfigFolder -VaultPath $vaultPath -Keys $keys -ConfigDirectory $restored

        Get-Content -LiteralPath (Join-Path $restored '.credentials.json') | Should Be 'refreshed token'
        Test-Path -LiteralPath ($vaultPath + $PendingVaultFileSuffix) | Should Be $false
    }

    It 'does not pack the files behind a junction' {
        $source = Join-Path $TestDrive 'junction-source'
        $restored = Join-Path $TestDrive 'junction-restored'
        $vaultPath = Join-Path $TestDrive 'junction.enc'
        New-TestConfigFolder -Path $source
        # Stands in for a host folder such as Documents.
        $hostFolder = Join-Path $TestDrive 'host-documents'
        New-Item -ItemType Directory -Path $hostFolder | Out-Null
        Set-Content -LiteralPath (Join-Path $hostFolder 'private.txt') -Value 'host data'
        & cmd.exe /d /c "mklink /J `"$(Join-Path $source 'link-to-host')`" `"$hostFolder`" >nul 2>&1"
        $keys = New-TestKeys

        Protect-ConfigFolder -ConfigDirectory $source -VaultPath $vaultPath -Keys $keys
        Unprotect-ConfigFolder -VaultPath $vaultPath -Keys $keys -ConfigDirectory $restored

        Test-Path -LiteralPath (Join-Path $restored 'link-to-host\private.txt') | Should Be $false
    }

    It 'does not pack skills and plugins downloaded from the account' {
        $source = Join-Path $TestDrive 'synced-source'
        $restored = Join-Path $TestDrive 'synced-restored'
        $vaultPath = Join-Path $TestDrive 'synced.enc'
        New-TestConfigFolder -Path $source
        foreach ($excludedFolder in $VaultExcludedFolders) {
            New-Item -ItemType Directory -Path (Join-Path $source $excludedFolder) -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $source "$excludedFolder\SKILL.md") -Value 'downloaded copy'
        }
        $keys = New-TestKeys

        Protect-ConfigFolder -ConfigDirectory $source -VaultPath $vaultPath -Keys $keys | Out-Null
        Unprotect-ConfigFolder -VaultPath $vaultPath -Keys $keys -ConfigDirectory $restored

        @(Get-ChildItem -LiteralPath $restored -Recurse -Filter 'SKILL.md').Count | Should Be 0
    }

    It 'does not pack the downloaded plugin catalog' {
        $source = Join-Path $TestDrive 'marketplace-source'
        $restored = Join-Path $TestDrive 'marketplace-restored'
        $vaultPath = Join-Path $TestDrive 'marketplace.enc'
        New-TestConfigFolder -Path $source
        New-Item -ItemType Directory -Path (Join-Path $source 'plugins\marketplaces\official') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $source 'plugins\marketplaces\official\marketplace.json') -Value 'catalog'
        $keys = New-TestKeys

        Protect-ConfigFolder -ConfigDirectory $source -VaultPath $vaultPath -Keys $keys | Out-Null
        Unprotect-ConfigFolder -VaultPath $vaultPath -Keys $keys -ConfigDirectory $restored

        Test-Path -LiteralPath (Join-Path $restored 'plugins\marketplaces') | Should Be $false
    }

    It 'keeps own skills that sit next to the downloaded ones' {
        $source = Join-Path $TestDrive 'own-skill-source'
        $restored = Join-Path $TestDrive 'own-skill-restored'
        $vaultPath = Join-Path $TestDrive 'own-skill.enc'
        New-TestConfigFolder -Path $source
        New-Item -ItemType Directory -Path (Join-Path $source 'skills\my-skill') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $source 'skills\my-skill\SKILL.md') -Value 'own skill'
        $keys = New-TestKeys

        Protect-ConfigFolder -ConfigDirectory $source -VaultPath $vaultPath -Keys $keys | Out-Null
        Unprotect-ConfigFolder -VaultPath $vaultPath -Keys $keys -ConfigDirectory $restored

        Get-Content -LiteralPath (Join-Path $restored 'skills\my-skill\SKILL.md') | Should Be 'own skill'
    }

    It 'returns the number of packed files' {
        $source = Join-Path $TestDrive 'count-source'
        $vaultPath = Join-Path $TestDrive 'count.enc'
        New-TestConfigFolder -Path $source
        $keys = New-TestKeys

        Protect-ConfigFolder -ConfigDirectory $source -VaultPath $vaultPath -Keys $keys | Should Be 2
    }
}

Describe 'Expand-ZipBytes' {
    It 'refuses an entry that points outside the destination folder' {
        $memory = New-Object System.IO.MemoryStream
        $archive = [System.IO.Compression.ZipArchive]::new($memory, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        $archive.CreateEntry('../escaped.txt') | Out-Null
        $archive.Dispose()
        $destination = Join-Path $TestDrive 'zip-slip\config'

        { Expand-ZipBytes -ZipBytes $memory.ToArray() -DestinationDirectory $destination } | Should Throw 'outside the config folder'
        Test-Path -LiteralPath (Join-Path $TestDrive 'zip-slip\escaped.txt') | Should Be $false
    }
}

Describe 'Remove-PendingVaultFile' {
    It 'deletes a pending file left by a cut-off write and keeps the real one' {
        $vaultPath = Join-Path $TestDrive 'pending.enc'
        Set-Content -LiteralPath $vaultPath -Value 'complete'
        Set-Content -LiteralPath ($vaultPath + $PendingVaultFileSuffix) -Value 'half written'

        Remove-PendingVaultFile -VaultPath $vaultPath

        Test-Path -LiteralPath ($vaultPath + $PendingVaultFileSuffix) | Should Be $false
        Get-Content -LiteralPath $vaultPath | Should Be 'complete'
    }
}

Describe 'Get-PlainConfigState' {
    It 'is Missing when there is no plain config folder' {
        $root = Join-Path $TestDrive 'state-missing'
        New-Item -ItemType Directory -Path $root | Out-Null

        Get-PlainConfigState -ConfigDirectory (Join-Path $root 'config') -VaultPath (Join-Path $root 'config.enc') -OpenFlagPath (Join-Path $root 'config.open') |
            Should Be $PlainConfigMissing
    }

    It 'is Unsaved when the session flag is still there' {
        $root = Join-Path $TestDrive 'state-flag'
        New-Item -ItemType Directory -Path (Join-Path $root 'config') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $root 'config.enc') -Value 'vault'
        Set-Content -LiteralPath (Join-Path $root 'config.open') -Value ''

        Get-PlainConfigState -ConfigDirectory (Join-Path $root 'config') -VaultPath (Join-Path $root 'config.enc') -OpenFlagPath (Join-Path $root 'config.open') |
            Should Be $PlainConfigUnsaved
    }

    It 'is Unsaved when no encrypted file exists yet (first start after stage 1)' {
        $root = Join-Path $TestDrive 'state-stage1'
        New-Item -ItemType Directory -Path (Join-Path $root 'config') -Force | Out-Null

        Get-PlainConfigState -ConfigDirectory (Join-Path $root 'config') -VaultPath (Join-Path $root 'config.enc') -OpenFlagPath (Join-Path $root 'config.open') |
            Should Be $PlainConfigUnsaved
    }

    It 'is AlreadySaved when only deleting the plain folder failed' {
        $root = Join-Path $TestDrive 'state-saved'
        New-Item -ItemType Directory -Path (Join-Path $root 'config') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $root 'config.enc') -Value 'vault'

        Get-PlainConfigState -ConfigDirectory (Join-Path $root 'config') -VaultPath (Join-Path $root 'config.enc') -OpenFlagPath (Join-Path $root 'config.open') |
            Should Be $PlainConfigAlreadySaved
    }
}
