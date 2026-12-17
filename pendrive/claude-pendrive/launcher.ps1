# Starts Claude Code from the pendrive so that no config, token or temp file lands on the host.
# Trusted mode: saved login kept password-encrypted in config.enc, unpacked to config\ only for the session.
# Guest mode: fresh login in config-guest\, deleted on exit.
# Keep this file ASCII only: Windows PowerShell 5.1 reads BOM-less scripts as ANSI.

param(
    [Parameter(Mandatory = $true)][ValidateSet('Trusted', 'Guest')][string]$Mode
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'lib\settings.ps1')
. (Join-Path $PSScriptRoot 'lib\environment.ps1')
. (Join-Path $PSScriptRoot 'lib\integrity.ps1')
. (Join-Path $PSScriptRoot 'lib\cleanup.ps1')
. (Join-Path $PSScriptRoot 'lib\crypto.ps1')
. (Join-Path $PSScriptRoot 'lib\vault.ps1')

function Write-LauncherError {
    param([string]$Message)
    Write-Host "[claude-pendrive] ERROR: $Message" -ForegroundColor Red
}

function Write-LauncherInfo {
    param([string]$Message)
    Write-Host "[claude-pendrive] $Message" -ForegroundColor Cyan
}

function Write-LauncherWarning {
    param([string]$Message)
    Write-Host "[claude-pendrive] WARNING: $Message" -ForegroundColor Yellow
}

# Shown after the slow steps, so a slow computer or pendrive can be told apart from a config that grew too many files.
function Format-ElapsedSeconds {
    param([Parameter(Mandatory = $true)][System.Diagnostics.Stopwatch]$Stopwatch)
    return ('{0:N1} s' -f $Stopwatch.Elapsed.TotalSeconds)
}

# Returns $true when nothing is left behind.
function Invoke-SessionCleanup {
    param([Parameter(Mandatory = $true)][string]$PortableRoot)

    $notRemovedDirectories = Remove-SessionLeftovers -PortableRoot $PortableRoot
    if ($notRemovedDirectories.Count -eq 0) {
        return $true
    }
    Write-LauncherWarning "Could not fully delete: $($notRemovedDirectories -join ', ')"
    Write-LauncherWarning 'A program started during the session still uses these files, usually the web browser opened for login. Close that browser completely; the next start deletes the rest.'
    return $false
}

function Read-VaultPassword {
    param([Parameter(Mandatory = $true)][string]$Prompt)
    return (Read-Host -Prompt $Prompt -AsSecureString)
}

# Exits the launcher after too many wrong passwords.
function Request-ExistingVaultKeys {
    param([Parameter(Mandatory = $true)][string]$VaultPath)

    $vaultBytes = [System.IO.File]::ReadAllBytes($VaultPath)
    for ($attempt = 1; $attempt -le $MaxPasswordAttempts; $attempt++) {
        $password = Read-VaultPassword -Prompt 'Password for the saved login'
        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $keys = Get-VaultKeysForPassword -VaultBytes $vaultBytes -Password $password
        if ($null -ne $keys) {
            Write-LauncherInfo "Password checked in $(Format-ElapsedSeconds -Stopwatch $stopwatch)."
            return $keys
        }
        Write-LauncherWarning "Wrong password ($attempt of $MaxPasswordAttempts)."
    }
    Write-LauncherError "Too many wrong passwords, not starting. Forgot it? Delete $VaultPath and log in again."
    exit 1
}

# Returns $null when the user leaves the password empty, i.e. cancels.
function Request-NewVaultKeys {
    Write-LauncherInfo "Set a password for the saved login, at least $MinPasswordLength characters. It cannot be recovered if forgotten."
    while ($true) {
        $password = Read-VaultPassword -Prompt 'New password (empty = cancel)'
        if ($password.Length -eq 0) {
            return $null
        }
        if ($password.Length -lt $MinPasswordLength) {
            Write-LauncherWarning "Too short, use at least $MinPasswordLength characters."
            continue
        }
        $repeatedPassword = Read-VaultPassword -Prompt 'Repeat the password'
        if (-not (Test-PasswordsEqual -First $password -Second $repeatedPassword)) {
            Write-LauncherWarning 'The passwords differ, try again.'
            continue
        }
        Write-LauncherInfo 'Deriving the key from the password, this takes a moment...'
        return (New-VaultKeysForNewPassword -Password $password)
    }
}

# Returns $true when config\ is encrypted (or absent) and deleted, $false when unencrypted files remain.
# Never asks for input: it also runs in the finally block after Ctrl+C, where a prompt could be cut off.
function Close-TrustedConfig {
    param(
        [Parameter(Mandatory = $true)][hashtable]$SessionPaths,
        [Parameter(Mandatory = $true)][hashtable]$Keys
    )

    if (-not (Test-Path -LiteralPath $SessionPaths.ConfigDirectory)) {
        return $true
    }
    try {
        Write-LauncherInfo 'Encrypting the saved login...'
        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $savedFileCount = Protect-ConfigFolder -ConfigDirectory $SessionPaths.ConfigDirectory -VaultPath $SessionPaths.VaultFile -Keys $Keys
        Write-LauncherInfo "Encrypted $savedFileCount files in $(Format-ElapsedSeconds -Stopwatch $stopwatch)."
    }
    catch {
        Write-LauncherError "Could not encrypt the saved login: $($_.Exception.Message) It stays unencrypted until the next start."
        return $false
    }
    # From here config.enc is the complete copy, so leftovers of config\ may simply be deleted.
    if (Test-Path -LiteralPath $SessionPaths.OpenConfigFlag) {
        Remove-Item -LiteralPath $SessionPaths.OpenConfigFlag -Force
    }
    if (-not (Remove-PortableDirectory -Path $SessionPaths.ConfigDirectory -PortableRoot $SessionPaths.PortableRoot)) {
        Write-LauncherWarning "Encrypted, but some unencrypted files in $($SessionPaths.ConfigDirectory) are still in use. The next start deletes them."
        return $false
    }
    return $true
}

# Runs before the signature check: an unencrypted config\ left by an interrupted session
# must not stay on the pendrive even when the launcher stops there.
# The password is always asked here, before Claude starts, so the exit path never needs input.
# Returns the keys for this session; exits the launcher when config\ cannot be secured.
function Initialize-TrustedVault {
    param([Parameter(Mandatory = $true)][hashtable]$SessionPaths)

    if (-not (Test-KeyDerivationSupported)) {
        Write-LauncherError 'Trusted mode needs .NET Framework 4.7.2 or newer (Windows 10 1803 or later). Use start-guest.cmd on this computer.'
        exit 1
    }

    Remove-PendingVaultFile -VaultPath $SessionPaths.VaultFile
    $plainConfigState = Get-PlainConfigState -ConfigDirectory $SessionPaths.ConfigDirectory -VaultPath $SessionPaths.VaultFile -OpenFlagPath $SessionPaths.OpenConfigFlag

    if (Test-Path -LiteralPath $SessionPaths.VaultFile) {
        $keys = Request-ExistingVaultKeys -VaultPath $SessionPaths.VaultFile
    }
    else {
        if ($plainConfigState -eq $PlainConfigUnsaved) {
            Write-LauncherInfo 'Found an unencrypted saved login from an older version. It gets encrypted with the new password.'
        }
        else {
            Write-LauncherInfo 'First use: set a password now, then log in to Claude.'
        }
        $keys = Request-NewVaultKeys
        if ($null -eq $keys) {
            Write-LauncherError 'Trusted mode needs a password, not starting.'
            exit 1
        }
    }

    if ($plainConfigState -eq $PlainConfigAlreadySaved) {
        Write-LauncherInfo 'Deleting unencrypted leftovers of the last session (config.enc already holds them).'
        Remove-PortableDirectory -Path $SessionPaths.ConfigDirectory -PortableRoot $SessionPaths.PortableRoot | Out-Null
    }
    elseif ($plainConfigState -eq $PlainConfigUnsaved) {
        Write-LauncherInfo 'Found an unencrypted saved login from an interrupted session. Encrypting it now.'
        Close-TrustedConfig -SessionPaths $SessionPaths -Keys $keys | Out-Null
    }

    # Unpacking over leftovers would mix old and new files, and an unsaved folder would be overwritten.
    if (Test-Path -LiteralPath $SessionPaths.ConfigDirectory) {
        Write-LauncherError "Could not secure the unencrypted files in $($SessionPaths.ConfigDirectory), not starting. Close programs that may use them and start again."
        exit 1
    }
    return $keys
}

# Unpacks config.enc into config\. The open flag is set only after a complete unpack:
# a flag next to a half-unpacked folder would make the next start encrypt it over the good config.enc.
function Open-TrustedConfig {
    param(
        [Parameter(Mandatory = $true)][hashtable]$SessionPaths,
        [Parameter(Mandatory = $true)][hashtable]$Keys
    )

    if (Test-Path -LiteralPath $SessionPaths.VaultFile) {
        try {
            Write-LauncherInfo 'Unpacking the saved login...'
            $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
            Unprotect-ConfigFolder -VaultPath $SessionPaths.VaultFile -Keys $Keys -ConfigDirectory $SessionPaths.ConfigDirectory
            Write-LauncherInfo "Unpacked in $(Format-ElapsedSeconds -Stopwatch $stopwatch)."
        }
        catch {
            Write-LauncherError "Could not unpack the saved login: $($_.Exception.Message) config.enc is unchanged, not starting."
            Remove-PortableDirectory -Path $SessionPaths.ConfigDirectory -PortableRoot $SessionPaths.PortableRoot | Out-Null
            exit 1
        }
    }
    New-Item -ItemType File -Path $SessionPaths.OpenConfigFlag -Force | Out-Null
}

# Guest mode never decrypts config.enc, so an unencrypted trusted login must not sit next to it on a foreign computer.
function Assert-NoPlainTrustedConfig {
    param([Parameter(Mandatory = $true)][hashtable]$TrustedPaths)

    $plainConfigState = Get-PlainConfigState -ConfigDirectory $TrustedPaths.ConfigDirectory -VaultPath $TrustedPaths.VaultFile -OpenFlagPath $TrustedPaths.OpenConfigFlag
    if ($plainConfigState -eq $PlainConfigAlreadySaved) {
        Remove-PortableDirectory -Path $TrustedPaths.ConfigDirectory -PortableRoot $TrustedPaths.PortableRoot | Out-Null
    }
    if (Test-Path -LiteralPath $TrustedPaths.ConfigDirectory) {
        Write-LauncherError 'An unencrypted saved login from an interrupted trusted session is on the pendrive. Run start.cmd on a trusted computer first, not starting.'
        exit 1
    }
}

$sessionPaths = Get-SessionPaths -PortableRoot $PSScriptRoot -Mode $Mode

# The cleanup below would delete the config and temp files of a session that is still running.
if (Test-ClaudeSessionRunning -ClaudeExecutable $sessionPaths.ClaudeExecutable) {
    Write-LauncherError 'Claude Code from this pendrive is already running in another window. Exit it first.'
    exit 1
}

# Leftovers of an interrupted session (pendrive pulled out, locked files) go before anything else,
# also when the signature check below fails: a guest token must not stay on the pendrive.
Invoke-SessionCleanup -PortableRoot $sessionPaths.PortableRoot | Out-Null

$vaultKeys = $null
if ($Mode -eq $TrustedMode) {
    $vaultKeys = Initialize-TrustedVault -SessionPaths $sessionPaths
}
else {
    Assert-NoPlainTrustedConfig -TrustedPaths (Get-SessionPaths -PortableRoot $PSScriptRoot -Mode $TrustedMode)
}

$signatureCheck = Test-ClaudeBinarySignature -ExecutablePath $sessionPaths.ClaudeExecutable -ExpectedSignerName $ExpectedSignerName
if (-not $signatureCheck.IsTrusted) {
    Write-LauncherError "claude.exe failed the signature check, not starting. $($signatureCheck.Reason)"
    exit 1
}
Write-LauncherInfo "claude.exe signature OK. $($signatureCheck.Reason)"

if ($Mode -eq $TrustedMode) {
    Open-TrustedConfig -SessionPaths $sessionPaths -Keys $vaultKeys
}

Initialize-SessionDirectories -SessionPaths $sessionPaths
Set-PortableEnvironment -SessionPaths $sessionPaths

if ($Mode -eq $GuestMode) {
    # Logging in through the host's browser would leave a claude.ai session cookie on this computer.
    Write-LauncherInfo 'Guest mode: do NOT log in in this computer''s browser. If a browser tab opens, close it.'
    Write-LauncherInfo 'Open the login link shown below on your PHONE, then type the code from the phone here.'
    Write-LauncherInfo 'Type /logout before you exit.'
    # /logout only deletes the local token; a copy taken during the session stays valid until the session is revoked on claude.ai.
    Write-LauncherInfo 'After the session, on your phone: claude.ai > Settings > Account > Where you''re logged in > log out this Claude Code session.'
}
else {
    Write-LauncherInfo 'Exit with /exit, not by closing the window: only then is the saved login encrypted again.'
}

$claudeExitCode = 1
$isCleanupComplete = $false
$isConfigSecured = $true
# Working directory is the empty session temp folder: files Claude writes stay on the pendrive
# and are deleted on exit, and config\ with the login token lies outside the project,
# so Claude cannot read the token without asking.
Push-Location $sessionPaths.TempDirectory
try {
    & $sessionPaths.ClaudeExecutable
    $claudeExitCode = $LASTEXITCODE
}
finally {
    Pop-Location
    # Runs even after Ctrl+C or a crash, so leftovers do not wait for the next start.
    if ($Mode -eq $TrustedMode) {
        $isConfigSecured = Close-TrustedConfig -SessionPaths $sessionPaths -Keys $vaultKeys
    }
    $isCleanupComplete = Invoke-SessionCleanup -PortableRoot $sessionPaths.PortableRoot
    if ($isCleanupComplete -and $isConfigSecured) {
        Write-LauncherInfo 'Session files cleaned up. You can unplug the pendrive.'
    }
}

if (-not ($isCleanupComplete -and $isConfigSecured)) {
    exit $IncompleteCleanupExitCode
}
exit $claudeExitCode
