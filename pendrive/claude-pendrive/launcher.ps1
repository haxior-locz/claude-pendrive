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
    param(
        [Parameter(Mandatory = $true)][string]$VaultPath,
        [Parameter(Mandatory = $true)][string]$ConfigDirectory
    )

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
    if (Test-Path -LiteralPath $ConfigDirectory) {
        Write-LauncherWarning "$ConfigDirectory still holds unencrypted files of an earlier session. Start again with the right password, or delete that folder."
    }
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
# -IsRecovery: config\ is left by an interrupted session, so only the token and history are taken from it.
function Close-TrustedConfig {
    param(
        [Parameter(Mandatory = $true)][hashtable]$SessionPaths,
        [Parameter(Mandatory = $true)][hashtable]$Keys,
        [switch]$IsRecovery
    )

    if (-not (Test-Path -LiteralPath $SessionPaths.ConfigDirectory)) {
        return $true
    }
    try {
        Write-LauncherInfo 'Encrypting the saved login...'
        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        if ($IsRecovery) {
            $recoveredNames = Protect-RecoveredConfig -ConfigDirectory $SessionPaths.ConfigDirectory -VaultPath $SessionPaths.VaultFile -OpenFlagPath $SessionPaths.OpenConfigFlag -Keys $Keys
            Write-LauncherInfo "Kept from the interrupted session: $(@($recoveredNames) -join ', '). Other changes made in it (settings, plugins) were dropped."
        }
        else {
            $savedFileCount = Protect-ConfigFolder -ConfigDirectory $SessionPaths.ConfigDirectory -VaultPath $SessionPaths.VaultFile -Keys $Keys -OpenFlagPath $SessionPaths.OpenConfigFlag
            Write-LauncherInfo "Encrypted $savedFileCount files in $(Format-ElapsedSeconds -Stopwatch $stopwatch)."
        }
    }
    catch {
        Write-LauncherError "Could not encrypt the saved login: $($_.Exception.Message) It stays unencrypted on the pendrive. See 'Could not encrypt the saved login' in README.md."
        return $false
    }
    # From here config.enc is the complete copy, so leftovers of config\ may simply be deleted.
    # A flag that cannot be deleted stays valid for the new config.enc, so the next start recovers cleanly.
    try {
        Remove-OpenConfigFlag -Path $SessionPaths.OpenConfigFlag
    }
    catch {
        Write-LauncherWarning "Could not delete $($SessionPaths.OpenConfigFlag): $($_.Exception.Message) The next start deletes it."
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

    Assert-NoLinkedVaultPaths -SessionPaths $SessionPaths
    Remove-PendingVaultFile -VaultPath $SessionPaths.VaultFile

    if (Test-Path -LiteralPath $SessionPaths.VaultFile) {
        $keys = Request-ExistingVaultKeys -VaultPath $SessionPaths.VaultFile -ConfigDirectory $SessionPaths.ConfigDirectory
        $plainConfigState = Get-PlainConfigState -ConfigDirectory $SessionPaths.ConfigDirectory -OpenFlagPath $SessionPaths.OpenConfigFlag -VaultPath $SessionPaths.VaultFile -Keys $keys
    }
    else {
        # Without config.enc no flag can be checked, so a config\ here may come from anyone.
        # The only honest case is a first session cut off before its first save; its login is lost either way.
        if (Test-Path -LiteralPath $SessionPaths.ConfigDirectory) {
            Write-LauncherError "Found $($SessionPaths.ConfigDirectory) but no config.enc, not starting. If the first session was cut off, delete that folder and config.open and log in again. Otherwise it was not made by this tool: run check-pendrive.ps1 at home."
            exit 1
        }
        Write-LauncherInfo 'First use: set a password now, then log in to Claude.'
        $keys = Request-NewVaultKeys
        if ($null -eq $keys) {
            Write-LauncherError 'Trusted mode needs a password, not starting.'
            exit 1
        }
        $plainConfigState = $PlainConfigMissing
    }

    if ($plainConfigState -eq $PlainConfigUntrusted) {
        # Encrypting this folder would put files from another computer (hooks, settings) into the saved login.
        Write-LauncherError "$($SessionPaths.ConfigDirectory) was not unpacked by this tool with your password, not starting. Look at it, delete it together with config.open, and run check-pendrive.ps1 at home: someone may have tampered with the pendrive."
        exit 1
    }
    if ($plainConfigState -eq $PlainConfigAlreadySaved) {
        Write-LauncherInfo 'Deleting unencrypted leftovers of the last session (config.enc already holds them).'
        Remove-PortableDirectory -Path $SessionPaths.ConfigDirectory -PortableRoot $SessionPaths.PortableRoot | Out-Null
    }
    elseif ($plainConfigState -eq $PlainConfigUnsaved) {
        Write-LauncherInfo 'Found an unencrypted saved login from an interrupted session. Encrypting it now.'
        Close-TrustedConfig -SessionPaths $SessionPaths -Keys $keys -IsRecovery | Out-Null
    }

    # Unpacking over leftovers would mix old and new files, and an unsaved folder would be overwritten.
    if (Test-Path -LiteralPath $SessionPaths.ConfigDirectory) {
        Write-LauncherError "Could not secure the unencrypted files in $($SessionPaths.ConfigDirectory), not starting. Close programs that may use them and start again."
        exit 1
    }
    try {
        Assert-VaultWritable -VaultPath $SessionPaths.VaultFile -OpenFlagPath $SessionPaths.OpenConfigFlag
    }
    catch {
        Write-LauncherError "Cannot write $($SessionPaths.VaultFile) ($($_.Exception.Message)), not starting: the login could not be encrypted again on exit. Run check-pendrive.ps1 at home, its permissions may have been changed."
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
    try {
        Write-OpenConfigFlag -Path $SessionPaths.OpenConfigFlag -VaultPath $SessionPaths.VaultFile -Keys $Keys
    }
    catch {
        # Without a flag the unpacked token could not be recovered, so it must not stay on the pendrive.
        Write-LauncherError "Could not write $($SessionPaths.OpenConfigFlag): $($_.Exception.Message) config.enc is unchanged, not starting."
        Remove-PortableDirectory -Path $SessionPaths.ConfigDirectory -PortableRoot $SessionPaths.PortableRoot | Out-Null
        exit 1
    }
}

# A junction or symlink in place of config\, config.enc, config.open or config.enc.new would make
# the launcher read, pack or delete files elsewhere on the host.
function Assert-NoLinkedVaultPaths {
    param([Parameter(Mandatory = $true)][hashtable]$SessionPaths)

    $checkedPaths = @(
        $SessionPaths.ConfigDirectory,
        $SessionPaths.VaultFile,
        $SessionPaths.OpenConfigFlag,
        ($SessionPaths.VaultFile + $PendingVaultFileSuffix)
    )
    foreach ($path in $checkedPaths) {
        if (Test-IsExistingLink -Path $path) {
            Write-LauncherError "$path is a link to another place, not starting. Delete it and run check-pendrive.ps1 at home."
            exit 1
        }
    }
    foreach ($filePath in @($SessionPaths.VaultFile, $SessionPaths.OpenConfigFlag, ($SessionPaths.VaultFile + $PendingVaultFileSuffix))) {
        if (Test-Path -LiteralPath $filePath -PathType Container) {
            Write-LauncherError "$filePath is a folder instead of a file, not starting. Delete it and run check-pendrive.ps1 at home."
            exit 1
        }
    }
}

# Guest mode never decrypts config.enc, so an unencrypted trusted login must not sit next to it on a foreign computer.
function Assert-NoPlainTrustedConfig {
    param([Parameter(Mandatory = $true)][hashtable]$TrustedPaths)

    # Without the password a flag cannot be checked, so only a folder without a flag may be deleted here.
    $plainConfigState = Get-PlainConfigState -ConfigDirectory $TrustedPaths.ConfigDirectory -OpenFlagPath $TrustedPaths.OpenConfigFlag
    if (($plainConfigState -eq $PlainConfigAlreadySaved) -and (-not (Test-IsReparsePoint -Path $TrustedPaths.ConfigDirectory))) {
        Remove-PortableDirectory -Path $TrustedPaths.ConfigDirectory -PortableRoot $TrustedPaths.PortableRoot | Out-Null
    }
    if (Test-Path -LiteralPath $TrustedPaths.ConfigDirectory) {
        Write-LauncherError 'An unencrypted config folder of trusted mode is on the pendrive. Run start.cmd on a trusted computer first, not starting.'
        exit 1
    }
}

$sessionPaths = Get-SessionPaths -PortableRoot $PSScriptRoot -Mode $Mode

# The cleanup below would delete the config and temp files of a session that is still running.
# The lock also covers the launcher's own steps before and after claude.exe (unpacking, encrypting);
# the process check also catches a claude.exe started from the pendrive without the launcher.
# The stream stays open until this process ends.
# A link in place of session.lock would make DeleteOnClose delete a file on the host.
if (Test-IsExistingLink -Path $sessionPaths.SessionLockFile) {
    Write-LauncherError "$($sessionPaths.SessionLockFile) is a link to another place, not starting. Delete it and run check-pendrive.ps1 at home."
    exit 1
}
if (Test-Path -LiteralPath $sessionPaths.SessionLockFile -PathType Container) {
    Write-LauncherError "$($sessionPaths.SessionLockFile) is a folder instead of a file, not starting. Delete it and run check-pendrive.ps1 at home."
    exit 1
}
try {
    $sessionLock = Lock-PortableSession -LockPath $sessionPaths.SessionLockFile
}
catch [System.UnauthorizedAccessException] {
    Write-LauncherError "No permission to write $($sessionPaths.SessionLockFile), not starting. Run check-pendrive.ps1 at home: its permissions may have been changed."
    exit 1
}
if (($null -eq $sessionLock) -or (Test-ClaudeSessionRunning -ClaudeExecutable $sessionPaths.ClaudeExecutable)) {
    Write-LauncherError 'Claude Code from this pendrive is already running in another window. Exit it first.'
    exit 1
}

# Leftovers of an interrupted session (pendrive pulled out, locked files) go before anything else,
# also when the signature check below fails: a guest token must not stay on the pendrive.
if (-not (Invoke-SessionCleanup -PortableRoot $sessionPaths.PortableRoot)) {
    # A session folder that cannot be deleted right after a start, with no session running,
    # is either still held by a browser or was protected on purpose by another computer.
    Write-LauncherError 'Leftovers of an earlier session could not be deleted, not starting. Close all browser windows and try again; if it keeps failing, run check-pendrive.ps1 at home: the pendrive may have been tampered with.'
    exit 1
}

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
    # Closing deletes session.lock (DeleteOnClose).
    $sessionLock.Dispose()
}

if (-not ($isCleanupComplete -and $isConfigSecured)) {
    exit $IncompleteCleanupExitCode
}
exit $claudeExitCode
