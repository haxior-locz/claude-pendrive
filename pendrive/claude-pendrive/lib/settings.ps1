# Constants shared by the launcher, its helpers and the tests.
# Keep this file ASCII only: Windows PowerShell 5.1 reads BOM-less scripts as ANSI.

$ClaudeExecutableName = 'claude.exe'
$TrustedConfigFolderName = 'config'
$GuestConfigFolderName = 'config-guest'
$SessionTempFolderName = 'tmp'
$RulesFileName = 'CLAUDE.md'

# Simple name of the certificate that signs official Claude Code builds.
$ExpectedSignerName = 'Anthropic, PBC'

$TrustedMode = 'Trusted'
$GuestMode = 'Guest'

# Non-zero so start*.cmd pauses and the warning stays on screen.
$IncompleteCleanupExitCode = 2

# Encrypted trusted config (stage 2). The plain config\ folder exists only during a session.
$EncryptedConfigFileName = 'config.enc'
# Written first and then swapped in, so a pendrive pulled out mid-write keeps the previous file.
$PendingVaultFileSuffix = '.new'
# Exists while config\ holds changes that are not encrypted yet; deleted right after a successful encryption.
$OpenConfigFlagFileName = 'config.open'

$VaultMagic = 'CPENC'
$VaultFormatVersion = 1
# OWASP 2023 recommendation for PBKDF2-HMAC-SHA256. Stored in the file, so it can be raised later.
$KeyDerivationIterations = 600000
# Upper bound for the count read from config.enc before its MAC can be checked:
# a tampered file must not make every password attempt run for hours.
$MaxKeyDerivationIterations = 10 * $KeyDerivationIterations
# Not saved into config.enc: copies downloaded from the internet, not user data.
# synced and .trash hold skills and plugins synced from the claude.ai account; marketplaces is the
# plugin catalog (installed plugins live elsewhere). Together about 2000 small files, and writing
# that many files to a USB drive made every start take from one to several minutes.
$VaultExcludedFolders = @('skills\synced', 'skills\.trash', 'plugins\synced', 'plugins\.trash', 'plugins\marketplaces')
$SaltSizeBytes = 16
$AesKeySizeBytes = 32
$HmacKeySizeBytes = 32
$IvSizeBytes = 16
$HmacSizeBytes = 32

$MaxPasswordAttempts = 3
# Kept low so the password is quick to type on every start. Anyone holding config.enc can guess
# passwords offline without a limit, so the README recommends a passphrase of 3-4 words.
$MinPasswordLength = 6

# What a plain config\ folder found at start means.
$PlainConfigMissing = 'Missing'
# Interrupted session or first start after stage 1: config\ is newer than config.enc.
$PlainConfigUnsaved = 'Unsaved'
# config.enc was written, only deleting config\ failed: config.enc is the complete copy.
$PlainConfigAlreadySaved = 'AlreadySaved'
