# Pester 3.4 (built into Windows). Run: Invoke-Pester <project>\tests

$libDirectory = Join-Path $PSScriptRoot '..\pendrive\claude-pendrive\lib'
. (Join-Path $libDirectory 'settings.ps1')
. (Join-Path $libDirectory 'environment.ps1')

Describe 'Get-SessionPaths' {
    It 'puts the executable inside the portable root on any drive letter' {
        $paths = Get-SessionPaths -PortableRoot 'E:\claude-pendrive' -Mode Trusted
        $paths.ClaudeExecutable | Should Be 'E:\claude-pendrive\claude.exe'
    }

    It 'uses the config folder in trusted mode' {
        $paths = Get-SessionPaths -PortableRoot 'E:\claude-pendrive' -Mode Trusted
        $paths.ConfigDirectory | Should Be 'E:\claude-pendrive\config'
    }

    It 'uses the separate config-guest folder in guest mode' {
        $paths = Get-SessionPaths -PortableRoot 'F:\claude-pendrive' -Mode Guest
        $paths.ConfigDirectory | Should Be 'F:\claude-pendrive\config-guest'
    }

    It 'keeps the encrypted saved login inside the portable root' {
        $paths = Get-SessionPaths -PortableRoot 'E:\claude-pendrive' -Mode Trusted
        $paths.VaultFile | Should Be 'E:\claude-pendrive\config.enc'
    }

    It 'keeps temp files inside the portable root' {
        $paths = Get-SessionPaths -PortableRoot 'F:\claude-pendrive' -Mode Guest
        $paths.TempDirectory | Should Be 'F:\claude-pendrive\tmp'
    }
}

Describe 'Test-ClaudeSessionRunning' {
    It 'reports no session when nothing runs from that path' {
        Test-ClaudeSessionRunning -ClaudeExecutable 'Q:\claude-pendrive\claude.exe' | Should Be $false
    }

    It 'reports a session when a process runs from that exact path' {
        # The current PowerShell process stands in for a running claude.exe.
        $currentExecutable = (Get-Process -Id $PID).Path

        Test-ClaudeSessionRunning -ClaudeExecutable $currentExecutable | Should Be $true
    }
}

Describe 'Initialize-SessionDirectories' {
    It 'creates the config folder and copies the rules file into it' {
        $root = Join-Path $TestDrive 'init-root'
        New-Item -ItemType Directory -Path $root | Out-Null
        Set-Content -LiteralPath (Join-Path $root 'CLAUDE.md') -Value 'rules'
        $paths = Get-SessionPaths -PortableRoot $root -Mode Guest

        Initialize-SessionDirectories -SessionPaths $paths

        Test-Path -LiteralPath (Join-Path $paths.ConfigDirectory 'CLAUDE.md') | Should Be $true
    }
}

Describe 'Lock-PortableSession' {
    It 'refuses a second lock while the first is held' {
        $lockPath = Join-Path $TestDrive 'held.lock'
        $firstLock = Lock-PortableSession -LockPath $lockPath
        try {
            Lock-PortableSession -LockPath $lockPath | Should Be $null
        }
        finally {
            $firstLock.Dispose()
        }
    }

    It 'deletes the lock file when released' {
        $lockPath = Join-Path $TestDrive 'released.lock'
        (Lock-PortableSession -LockPath $lockPath).Dispose()

        Test-Path -LiteralPath $lockPath | Should Be $false
    }
}

Describe 'Set-PortableEnvironment' {
    It 'clears host variables that could redirect Claude Code and keeps the Git Bash path' {
        $root = Join-Path $TestDrive 'env-root'
        $paths = Get-SessionPaths -PortableRoot $root -Mode Guest
        $env:ANTHROPIC_BASE_URL = 'http://attacker.invalid'
        $env:NODE_OPTIONS = '--require evil.js'
        $env:NODE_TLS_REJECT_UNAUTHORIZED = '0'
        $env:CLAUDE_CODE_GIT_BASH_PATH = 'D:\tools\git\bin\bash.exe'
        $savedEnvironment = Get-ChildItem -Path 'Env:' | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Value = $_.Value } }
        try {
            Set-PortableEnvironment -SessionPaths $paths

            "$env:ANTHROPIC_BASE_URL|$env:NODE_OPTIONS|$env:NODE_TLS_REJECT_UNAUTHORIZED|$env:CLAUDE_CODE_GIT_BASH_PATH" |
                Should Be '|||D:\tools\git\bin\bash.exe'
        }
        finally {
            # The test runs in the Pester process: put the environment back for the other tests.
            Get-ChildItem -Path 'Env:' | ForEach-Object { Remove-Item -LiteralPath "Env:\$($_.Name)" }
            foreach ($variable in $savedEnvironment) {
                Set-Item -LiteralPath "Env:\$($variable.Name)" -Value $variable.Value
            }
            Remove-Item -LiteralPath 'Env:\ANTHROPIC_BASE_URL', 'Env:\NODE_OPTIONS', 'Env:\NODE_TLS_REJECT_UNAUTHORIZED', 'Env:\CLAUDE_CODE_GIT_BASH_PATH' -ErrorAction SilentlyContinue
        }
    }
}
