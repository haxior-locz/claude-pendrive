# Pester 3.4 (built into Windows). Run: Invoke-Pester <project>\tests

. (Join-Path $PSScriptRoot '..\scripts\manifest.ps1')

Describe 'Compare-FileHashes' {
    It 'reports OK when the hash matches' {
        $result = Compare-FileHashes -Expected @{ 'start.cmd' = 'AAA' } -Actual @{ 'start.cmd' = 'AAA' }
        $result.Status | Should Be 'OK'
    }

    It 'reports MODIFIED when the hash differs' {
        $result = Compare-FileHashes -Expected @{ 'start.cmd' = 'AAA' } -Actual @{ 'start.cmd' = 'BBB' }
        $result.Status | Should Be 'MODIFIED'
    }

    It 'reports MISSING when the file is gone' {
        $result = Compare-FileHashes -Expected @{ 'start.cmd' = 'AAA' } -Actual @{ 'start.cmd' = $null }
        $result.Status | Should Be 'MISSING'
    }

    It 'reports MODIFIED for an unreadable file even if the reference says UNREADABLE too' {
        $result = Compare-FileHashes -Expected @{ 'start.cmd' = $UnreadableHashValue } -Actual @{ 'start.cmd' = $UnreadableHashValue }
        $result.Status | Should Be 'MODIFIED'
    }
}

Describe 'Find-UnexpectedFiles' {
    $driveRoot = Join-Path $TestDrive 'drive'
    New-Item -ItemType Directory -Path (Join-Path $driveRoot 'claude-pendrive\tmp') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $driveRoot '.claude') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $driveRoot 'start.cmd') -Value 'tool'
    Set-Content -LiteralPath (Join-Path $driveRoot 'claude-pendrive\config.enc') -Value 'vault'
    Set-Content -LiteralPath (Join-Path $driveRoot 'claude-pendrive\tmp\session.txt') -Value 'session'
    Set-Content -LiteralPath (Join-Path $driveRoot '.claude\settings.json') -Value 'planted'

    $result = @(Find-UnexpectedFiles -DriveRoot $driveRoot -ManagedRelativePaths @('start.cmd'))

    It 'reports a file in .claude at the drive root' {
        $result.RelativePath | Should Be '.claude\settings.json'
    }

    It 'skips managed files, config.enc and session paths' {
        $result.Count | Should Be 1
    }
}

Describe 'Find-UnexpectedFiles with links and permissions' {
    $everyone = New-Object System.Security.Principal.SecurityIdentifier ([System.Security.Principal.WellKnownSidType]::WorldSid, $null)

    It 'reports a junction as LINK without listing its target' {
        $driveRoot = Join-Path $TestDrive 'link-drive'
        $target = Join-Path $TestDrive 'link-target'
        New-Item -ItemType Directory -Path $driveRoot, $target -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $target 'host.txt') -Value 'host'
        New-Item -ItemType Junction -Path (Join-Path $driveRoot 'linked') -Value $target | Out-Null
        try {
            $result = @(Find-UnexpectedFiles -DriveRoot $driveRoot -ManagedRelativePaths @('start.cmd'))

            ($result | ForEach-Object { "$($_.RelativePath)=$($_.Status)" }) -join ';' | Should Be 'linked=LINK'
        }
        finally {
            [System.IO.Directory]::Delete((Join-Path $driveRoot 'linked'))
        }
    }

    It 'reports a folder that denies listing instead of skipping it' {
        $driveRoot = Join-Path $TestDrive 'deny-drive'
        $hidden = Join-Path $driveRoot 'hidden'
        New-Item -ItemType Directory -Path $hidden -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $hidden 'planted.dll') -Value 'planted'
        $denyRule = New-Object System.Security.AccessControl.FileSystemAccessRule ($everyone, 'ListDirectory', 'Deny')
        $acl = Get-Acl -LiteralPath $hidden
        $acl.AddAccessRule($denyRule)
        Set-Acl -LiteralPath $hidden -AclObject $acl
        try {
            $statuses = @(Find-UnexpectedFiles -DriveRoot $driveRoot -ManagedRelativePaths @('start.cmd') | ForEach-Object { $_.Status })

            ($statuses -contains 'PERMISSIONS') -and ($statuses -contains 'UNREADABLE') | Should Be $true
        }
        finally {
            $acl = Get-Acl -LiteralPath $hidden
            $acl.RemoveAccessRule($denyRule) | Out-Null
            Set-Acl -LiteralPath $hidden -AclObject $acl
        }
    }

    It 'reports a deny entry on config.enc, whose content is otherwise skipped' {
        $driveRoot = Join-Path $TestDrive 'deny-vault-drive'
        $vaultPath = Join-Path $driveRoot 'claude-pendrive\config.enc'
        New-Item -ItemType Directory -Path (Split-Path $vaultPath) -Force | Out-Null
        Set-Content -LiteralPath $vaultPath -Value 'vault'
        $denyRule = New-Object System.Security.AccessControl.FileSystemAccessRule ($everyone, 'Delete', 'Deny')
        $acl = Get-Acl -LiteralPath $vaultPath
        $acl.AddAccessRule($denyRule)
        Set-Acl -LiteralPath $vaultPath -AclObject $acl
        try {
            $result = @(Find-UnexpectedFiles -DriveRoot $driveRoot -ManagedRelativePaths @('start.cmd'))

            ($result | ForEach-Object { "$($_.RelativePath)=$($_.Status)" }) -join ';' | Should Be 'claude-pendrive\config.enc=PERMISSIONS'
        }
        finally {
            $acl = Get-Acl -LiteralPath $vaultPath
            $acl.RemoveAccessRule($denyRule) | Out-Null
            Set-Acl -LiteralPath $vaultPath -AclObject $acl
        }
    }
}

Describe 'Find-SessionLeftovers' {
    $driveRoot = Join-Path $TestDrive 'leftover-drive'
    New-Item -ItemType Directory -Path (Join-Path $driveRoot 'claude-pendrive\config\hooks') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $driveRoot 'claude-pendrive\config\hooks\a.json') -Value 'hook'
    Set-Content -LiteralPath (Join-Path $driveRoot 'claude-pendrive\config.open') -Value ''
    Set-Content -LiteralPath (Join-Path $driveRoot 'claude-pendrive\config.enc') -Value 'vault'

    $result = @(Find-SessionLeftovers -DriveRoot $driveRoot)

    It 'reports a planted config folder once, without its contents' {
        @($result | Where-Object { $_.RelativePath -eq 'claude-pendrive\config' }).Count | Should Be 1
    }

    It 'reports the open flag' {
        @($result | Where-Object { $_.RelativePath -eq 'claude-pendrive\config.open' }).Count | Should Be 1
    }

    It 'does not report the encrypted saved login' {
        $result.Count | Should Be 2
    }
}

Describe 'Get-ManagedRelativePaths' {
    $sourceDirectory = Join-Path $TestDrive 'source'
    New-Item -ItemType Directory -Path (Join-Path $sourceDirectory 'claude-pendrive\config') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $sourceDirectory 'start.cmd') -Value 'tool'
    Set-Content -LiteralPath (Join-Path $sourceDirectory 'claude-pendrive\launcher.ps1') -Value 'tool'
    Set-Content -LiteralPath (Join-Path $sourceDirectory 'claude-pendrive\config\.credentials.json') -Value 'token'
    Set-Content -LiteralPath (Join-Path $sourceDirectory 'claude-pendrive\config.enc') -Value 'vault'
    Set-Content -LiteralPath (Join-Path $sourceDirectory 'claude-pendrive\claude.exe') -Value 'unchecked'

    $result = @(Get-ManagedRelativePaths -SourceDirectory $sourceDirectory)

    It 'leaves out session files and the saved login of a test run in the source folder' {
        ($result -contains 'claude-pendrive\config\.credentials.json') -or ($result -contains 'claude-pendrive\config.enc') | Should Be $false
    }

    It 'lists the tool files and claude.exe exactly once' {
        ($result | Sort-Object) -join ',' | Should Be 'claude-pendrive\claude.exe,claude-pendrive\launcher.ps1,start.cmd'
    }
}
