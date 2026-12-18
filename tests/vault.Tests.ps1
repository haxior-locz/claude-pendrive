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
    # Each root gets a config\ folder and a config.enc made from a real encryption,
    # so the flag can be bound to that config.enc's MAC.
    function New-StateRoot {
        param([string]$Name, [hashtable]$Keys)
        $root = Join-Path $TestDrive $Name
        New-TestConfigFolder -Path (Join-Path $root 'config')
        Protect-ConfigFolder -ConfigDirectory (Join-Path $root 'config') -VaultPath (Join-Path $root 'config.enc') -Keys $Keys | Out-Null
        return $root
    }

    function Get-TestState {
        param([string]$Root, [hashtable]$Keys)
        return (Get-PlainConfigState -ConfigDirectory (Join-Path $Root 'config') -OpenFlagPath (Join-Path $Root 'config.open') -VaultPath (Join-Path $Root 'config.enc') -Keys $Keys)
    }

    $keys = New-TestKeys

    It 'is Missing when there is no plain config folder' {
        $root = Join-Path $TestDrive 'state-missing'
        New-Item -ItemType Directory -Path $root | Out-Null

        Get-TestState -Root $root -Keys $keys | Should Be $PlainConfigMissing
    }

    It 'is Unsaved when the flag is signed with the same password for the same config.enc' {
        $root = New-StateRoot -Name 'state-signed' -Keys $keys
        Write-OpenConfigFlag -Path (Join-Path $root 'config.open') -VaultPath (Join-Path $root 'config.enc') -Keys $keys

        Get-TestState -Root $root -Keys $keys | Should Be $PlainConfigUnsaved
    }

    It 'is Untrusted when an old valid flag is replayed after config.enc was saved again' {
        $root = New-StateRoot -Name 'state-replay' -Keys $keys
        Write-OpenConfigFlag -Path (Join-Path $root 'config.open') -VaultPath (Join-Path $root 'config.enc') -Keys $keys
        # A later session saves config.enc again with the same password.
        Protect-ConfigFolder -ConfigDirectory (Join-Path $root 'config') -VaultPath (Join-Path $root 'config.enc') -Keys $keys | Out-Null

        Get-TestState -Root $root -Keys $keys | Should Be $PlainConfigUntrusted
    }

    It 'is Untrusted when the flag is an empty file planted by another computer' {
        $root = New-StateRoot -Name 'state-planted' -Keys $keys
        Set-Content -LiteralPath (Join-Path $root 'config.open') -Value ''

        Get-TestState -Root $root -Keys $keys | Should Be $PlainConfigUntrusted
    }

    It 'is Untrusted when the flag was signed with another password' {
        $root = New-StateRoot -Name 'state-other-password' -Keys $keys
        $otherPassword = ConvertTo-SecureString -String 'another password' -AsPlainText -Force
        $otherKeys = New-VaultKeysForNewPassword -Password $otherPassword -Iterations $TestIterations
        Write-OpenConfigFlag -Path (Join-Path $root 'config.open') -VaultPath (Join-Path $root 'config.enc') -Keys $otherKeys

        Get-TestState -Root $root -Keys $keys | Should Be $PlainConfigUntrusted
    }

    It 'is Untrusted when a flag exists but no keys are given' {
        $root = New-StateRoot -Name 'state-no-keys' -Keys $keys
        Write-OpenConfigFlag -Path (Join-Path $root 'config.open') -VaultPath (Join-Path $root 'config.enc') -Keys $keys

        Get-PlainConfigState -ConfigDirectory (Join-Path $root 'config') -OpenFlagPath (Join-Path $root 'config.open') |
            Should Be $PlainConfigUntrusted
    }

    It 'is Untrusted when the flag is a folder' {
        $root = New-StateRoot -Name 'state-flag-folder' -Keys $keys
        New-Item -ItemType Directory -Path (Join-Path $root 'config.open') | Out-Null

        Get-TestState -Root $root -Keys $keys | Should Be $PlainConfigUntrusted
    }

    It 'is AlreadySaved when there is no flag' {
        $root = New-StateRoot -Name 'state-saved' -Keys $keys

        Get-TestState -Root $root -Keys $keys | Should Be $PlainConfigAlreadySaved
    }

    It 'is Unsaved when the session was cut right after config.enc was saved with the flag path' {
        $root = New-StateRoot -Name 'state-cut-after-save' -Keys $keys
        Write-OpenConfigFlag -Path (Join-Path $root 'config.open') -VaultPath (Join-Path $root 'config.enc') -Keys $keys
        Protect-ConfigFolder -ConfigDirectory (Join-Path $root 'config') -VaultPath (Join-Path $root 'config.enc') -Keys $keys -OpenFlagPath (Join-Path $root 'config.open') | Out-Null

        Get-TestState -Root $root -Keys $keys | Should Be $PlainConfigUnsaved
    }
}

Describe 'Test-OpenFlagBytes' {
    $keys = New-TestKeys
    $currentTag = [byte[]](1..32)
    $nextTag = [byte[]](33..64)

    It 'rejects a signed flag with one changed byte' {
        $flagBytes = New-OpenFlagBytes -CurrentVaultTag $currentTag -NextVaultTag $currentTag -Keys $keys
        $flagBytes[0] = $flagBytes[0] -bxor 1

        Test-OpenFlagBytes -FlagBytes $flagBytes -VaultTag $currentTag -Keys $keys | Should Be $false
    }

    It 'rejects a flag of the wrong length' {
        Test-OpenFlagBytes -FlagBytes ([byte[]](1, 2, 3)) -VaultTag $currentTag -Keys $keys | Should Be $false
    }

    It 'accepts the next vault tag it was signed for' {
        $flagBytes = New-OpenFlagBytes -CurrentVaultTag $currentTag -NextVaultTag $nextTag -Keys $keys

        Test-OpenFlagBytes -FlagBytes $flagBytes -VaultTag $nextTag -Keys $keys | Should Be $true
    }

    It 'rejects a vault tag it was not signed for' {
        $flagBytes = New-OpenFlagBytes -CurrentVaultTag $currentTag -NextVaultTag $currentTag -Keys $keys

        Test-OpenFlagBytes -FlagBytes $flagBytes -VaultTag $nextTag -Keys $keys | Should Be $false
    }
}

Describe 'Protect-RecoveredConfig' {
    $keys = New-TestKeys
    $root = Join-Path $TestDrive 'recovery'
    $config = Join-Path $root 'config'
    $vaultPath = Join-Path $root 'config.enc'
    $restored = Join-Path $root 'restored'
    New-TestConfigFolder -Path $config
    Set-Content -LiteralPath (Join-Path $config 'settings.json') -Value 'saved settings'
    Protect-ConfigFolder -ConfigDirectory $config -VaultPath $vaultPath -Keys $keys | Out-Null
    # The interrupted session refreshed the token; someone also planted hooks and a new file.
    Set-Content -LiteralPath (Join-Path $config '.credentials.json') -Value 'refreshed token'
    Set-Content -LiteralPath (Join-Path $config 'settings.json') -Value 'planted hooks'
    Set-Content -LiteralPath (Join-Path $config 'planted.json') -Value 'planted'

    $recoveredNames = Protect-RecoveredConfig -ConfigDirectory $config -VaultPath $vaultPath -OpenFlagPath (Join-Path $root 'config.open') -Keys $keys
    Unprotect-ConfigFolder -VaultPath $vaultPath -Keys $keys -ConfigDirectory $restored

    It 'keeps the refreshed token from config' {
        Get-Content -LiteralPath (Join-Path $restored '.credentials.json') | Should Be 'refreshed token'
    }

    It 'keeps settings from the saved config.enc' {
        Get-Content -LiteralPath (Join-Path $restored 'settings.json') | Should Be 'saved settings'
    }

    It 'drops files that are only in config' {
        Test-Path -LiteralPath (Join-Path $restored 'planted.json') | Should Be $false
    }

    It 'keeps saved files that config does not override' {
        Get-Content -LiteralPath (Join-Path $restored 'projects\D--\session.jsonl') | Should Be 'conversation'
    }

    It 'returns the names of the files taken from config' {
        $recoveredNames | Should Be '.credentials.json'
    }
}

Describe 'Protect-RecoveredConfig after /logout' {
    It 'does not bring back a token deleted in the interrupted session' {
        $keys = New-TestKeys
        $root = Join-Path $TestDrive 'logout'
        $config = Join-Path $root 'config'
        $vaultPath = Join-Path $root 'config.enc'
        $restored = Join-Path $root 'restored'
        New-TestConfigFolder -Path $config
        Protect-ConfigFolder -ConfigDirectory $config -VaultPath $vaultPath -Keys $keys | Out-Null
        Remove-Item -LiteralPath (Join-Path $config '.credentials.json')

        Protect-RecoveredConfig -ConfigDirectory $config -VaultPath $vaultPath -OpenFlagPath (Join-Path $root 'config.open') -Keys $keys | Out-Null
        Unprotect-ConfigFolder -VaultPath $vaultPath -Keys $keys -ConfigDirectory $restored

        Test-Path -LiteralPath (Join-Path $restored '.credentials.json') | Should Be $false
    }
}

Describe 'Remove-OpenConfigFlag' {
    It 'deletes the flag file' {
        $flagPath = Join-Path $TestDrive 'remove.open'
        [System.IO.File]::WriteAllBytes($flagPath, [byte[]](1..96))

        Remove-OpenConfigFlag -Path $flagPath

        Test-Path -LiteralPath $flagPath | Should Be $false
    }

    It 'does nothing when there is no flag' {
        { Remove-OpenConfigFlag -Path (Join-Path $TestDrive 'no-flag.open') } | Should Not Throw
    }

    It 'deletes the flag while another program has it open for reading' {
        $flagPath = Join-Path $TestDrive 'scanned.open'
        [System.IO.File]::WriteAllBytes($flagPath, [byte[]](1..96))
        # Like a virus scanner reading the fresh file.
        $sharing = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $scanner = [System.IO.FileStream]::new($flagPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $sharing)
        try {
            { Remove-OpenConfigFlag -Path $flagPath } | Should Not Throw
        }
        finally {
            $scanner.Dispose()
        }
        Test-Path -LiteralPath $flagPath | Should Be $false
    }
}

Describe 'Assert-VaultWritable' {
    $keys = New-TestKeys

    It 'leaves a writable config.enc byte for byte unchanged' {
        $root = Join-Path $TestDrive 'writable'
        New-TestConfigFolder -Path (Join-Path $root 'config')
        $vaultPath = Join-Path $root 'config.enc'
        Protect-ConfigFolder -ConfigDirectory (Join-Path $root 'config') -VaultPath $vaultPath -Keys $keys | Out-Null
        $hashBefore = (Get-FileHash -LiteralPath $vaultPath).Hash

        Assert-VaultWritable -VaultPath $vaultPath -OpenFlagPath (Join-Path $root 'config.open')

        (Get-FileHash -LiteralPath $vaultPath).Hash | Should Be $hashBefore
    }

    It 'throws when a read-only config.open was left on the drive' {
        $flagPath = Join-Path $TestDrive 'stale.open'
        [System.IO.File]::WriteAllBytes($flagPath, [byte[]]@())
        Set-ItemProperty -LiteralPath $flagPath -Name IsReadOnly -Value $true
        try {
            { Assert-VaultWritable -VaultPath (Join-Path $TestDrive 'stale.enc') -OpenFlagPath $flagPath } | Should Throw
        }
        finally {
            Set-ItemProperty -LiteralPath $flagPath -Name IsReadOnly -Value $false
        }
    }

    It 'deletes a stale config.open' {
        $flagPath = Join-Path $TestDrive 'old.open'
        [System.IO.File]::WriteAllBytes($flagPath, [byte[]](1..64))

        Assert-VaultWritable -VaultPath (Join-Path $TestDrive 'old.enc') -OpenFlagPath $flagPath

        Test-Path -LiteralPath $flagPath | Should Be $false
    }

    It 'throws when config.enc cannot be replaced' {
        $root = Join-Path $TestDrive 'read-only'
        New-TestConfigFolder -Path (Join-Path $root 'config')
        $vaultPath = Join-Path $root 'config.enc'
        Protect-ConfigFolder -ConfigDirectory (Join-Path $root 'config') -VaultPath $vaultPath -Keys $keys | Out-Null
        Set-ItemProperty -LiteralPath $vaultPath -Name IsReadOnly -Value $true
        try {
            { Assert-VaultWritable -VaultPath $vaultPath -OpenFlagPath (Join-Path $root 'config.open') } | Should Throw
        }
        finally {
            Set-ItemProperty -LiteralPath $vaultPath -Name IsReadOnly -Value $false
            Remove-PendingVaultFile -VaultPath $vaultPath
        }
    }

    It 'leaves no pending file when there is no config.enc yet' {
        $vaultPath = Join-Path $TestDrive 'first-use.enc'

        Assert-VaultWritable -VaultPath $vaultPath -OpenFlagPath (Join-Path $TestDrive 'first-use.open')

        Test-Path -LiteralPath ($vaultPath + $PendingVaultFileSuffix) | Should Be $false
    }
}

Describe 'Test-IsExistingLink' {
    It 'is false for a path that does not exist' {
        Test-IsExistingLink -Path (Join-Path $TestDrive 'nothing-here') | Should Be $false
    }

    It 'is true for a junction whose target was deleted' {
        $target = Join-Path $TestDrive 'gone-target'
        $link = Join-Path $TestDrive 'dangling-link'
        New-Item -ItemType Directory -Path $target | Out-Null
        New-Item -ItemType Junction -Path $link -Value $target | Out-Null
        [System.IO.Directory]::Delete($target)

        Test-IsExistingLink -Path $link | Should Be $true
        [System.IO.Directory]::Delete($link)
    }
}

Describe 'Protect-ConfigFolder with a linked root' {
    It 'refuses to pack a config folder that is a junction' {
        $target = Join-Path $TestDrive 'host-files'
        $link = Join-Path $TestDrive 'linked-config'
        New-TestConfigFolder -Path $target
        New-Item -ItemType Junction -Path $link -Value $target | Out-Null

        { Protect-ConfigFolder -ConfigDirectory $link -VaultPath (Join-Path $TestDrive 'linked.enc') -Keys (New-TestKeys) } |
            Should Throw 'link'
        # Removes only the junction itself, never the target's files.
        [System.IO.Directory]::Delete($link)
    }
}
