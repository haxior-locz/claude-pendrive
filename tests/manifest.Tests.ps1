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
