# Path calculation and process environment for one portable session.
# Requires settings.ps1 to be dot-sourced first.

function Get-SessionPaths {
    param(
        [Parameter(Mandatory = $true)][string]$PortableRoot,
        [Parameter(Mandatory = $true)][ValidateSet('Trusted', 'Guest')][string]$Mode
    )

    $configFolderName = $TrustedConfigFolderName
    if ($Mode -eq $GuestMode) {
        $configFolderName = $GuestConfigFolderName
    }

    # Path.Combine instead of Join-Path: in PowerShell 5.1 Join-Path fails when the drive is not mounted.
    return @{
        PortableRoot     = $PortableRoot
        ClaudeExecutable = [System.IO.Path]::Combine($PortableRoot, $ClaudeExecutableName)
        ConfigDirectory  = [System.IO.Path]::Combine($PortableRoot, $configFolderName)
        TempDirectory    = [System.IO.Path]::Combine($PortableRoot, $SessionTempFolderName)
        RulesFile        = [System.IO.Path]::Combine($PortableRoot, $RulesFileName)
        VaultFile        = [System.IO.Path]::Combine($PortableRoot, $EncryptedConfigFileName)
        OpenConfigFlag   = [System.IO.Path]::Combine($PortableRoot, $OpenConfigFlagFileName)
        SessionLockFile  = [System.IO.Path]::Combine($PortableRoot, $SessionLockFileName)
    }
}

# Returns the open lock file, or $null when another launcher from this pendrive holds it.
# The caller keeps the returned stream until the end: Windows releases it when the process ends,
# also after a crash, and DeleteOnClose removes the file then.
function Lock-PortableSession {
    param([Parameter(Mandatory = $true)][string]$LockPath)

    try {
        return [System.IO.FileStream]::new($LockPath, [System.IO.FileMode]::OpenOrCreate,
            [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None, 1, [System.IO.FileOptions]::DeleteOnClose)
    }
    catch [System.IO.IOException] {
        return $null
    }
}

function Test-ClaudeSessionRunning {
    param([Parameter(Mandatory = $true)][string]$ClaudeExecutable)

    # Only claude.exe started from this pendrive counts, not a Claude Code installed on the host.
    $runningFromPendrive = @(Get-Process -Name ([System.IO.Path]::GetFileNameWithoutExtension($ClaudeExecutable)) -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $ClaudeExecutable })
    return ($runningFromPendrive.Count -gt 0)
}

function Initialize-SessionDirectories {
    param([Parameter(Mandatory = $true)][hashtable]$SessionPaths)

    foreach ($directory in @($SessionPaths.ConfigDirectory, $SessionPaths.TempDirectory)) {
        if (-not (Test-Path -LiteralPath $directory)) {
            New-Item -ItemType Directory -Path $directory | Out-Null
        }
    }

    # Copied on every start so an edited rules file reaches both modes.
    Copy-Item -LiteralPath $SessionPaths.RulesFile -Destination $SessionPaths.ConfigDirectory -Force
}

function Clear-HostEnvironmentOverrides {
    foreach ($pattern in $ClearedEnvironmentVariablePatterns) {
        Get-ChildItem -Path 'Env:' | Where-Object { ($_.Name -like $pattern) -and ($KeptEnvironmentVariableNames -notcontains $_.Name) } | ForEach-Object {
            Remove-Item -LiteralPath "Env:\$($_.Name)"
        }
    }
}

function Set-PortableEnvironment {
    param([Parameter(Mandatory = $true)][hashtable]$SessionPaths)

    # Process-level variables only: nothing is written to the host's user or machine environment.
    Clear-HostEnvironmentOverrides
    $env:CLAUDE_CONFIG_DIR = $SessionPaths.ConfigDirectory
    $env:TEMP = $SessionPaths.TempDirectory
    $env:TMP = $SessionPaths.TempDirectory
    # Without this Claude Code may download an update into the host's user profile.
    $env:DISABLE_AUTOUPDATER = '1'
    # Stops downloading skills and plugins from the claude.ai account (about 1400 files that made
    # unpacking and encryption slow), plus feature flags and other non-essential traffic.
    $env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1'
}
