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
    Set-Content -LiteralPath (Join-Path $driveRoot 'start.cmd') -Value 'tool'
    Set-Content -LiteralPath (Join-Path $driveRoot 'claude-pendrive\tmp\session.txt') -Value 'session'
    Set-Content -LiteralPath (Join-Path $driveRoot 'Photos.lnk') -Value 'worm'

    $result = @(Find-UnexpectedFiles -DriveRoot $driveRoot -ManagedRelativePaths @('start.cmd'))

    It 'reports a file that is neither managed nor in an ignored folder' {
        $result.RelativePath | Should Be 'Photos.lnk'
    }

    It 'ignores managed files and session folders' {
        $result.Count | Should Be 1
    }
}
