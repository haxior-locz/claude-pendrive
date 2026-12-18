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
# Holds a random value signed with the key from the password, so a config\ planted by another computer
# is never taken for an interrupted session and encrypted over the real saved login.
$OpenConfigFlagFileName = 'config.open'
$OpenFlagLabel = 'claude-pendrive config.open v2'
$OpenFlagNonceSizeBytes = 32
# One MAC for the config.enc that was unpacked and one for the config.enc about to replace it,
# so a session cut right after the save is still recognised as interrupted.
$OpenFlagMacCount = 2

# The only files taken from config\ when an interrupted session is recovered; everything else comes
# from the last config.enc. An old config.enc with its old config.open can be put back on the drive,
# so config\ next to a valid flag may still hold planted settings, hooks, plugins or MCP servers
# (.claude.json holds MCP servers too). Zip entry names, with forward slashes.
$RecoveredConfigEntries = @('.credentials.json', 'history.jsonl')
# Held open with no sharing for the whole launcher run: a second launcher started while the first
# is still encrypting on exit would otherwise delete its half-written config.enc.new.
$SessionLockFileName = 'session.lock'

# Host variables that could redirect Claude Code's traffic or token, load extra code into it,
# or weaken certificate checks. Cleared for the session; proxy settings are kept so company networks
# work, which is safe only while certificates are still checked.
$ClearedEnvironmentVariablePatterns = @(
    'ANTHROPIC_*', 'CLAUDE_*', 'NODE_OPTIONS', 'NODE_EXTRA_CA_CERTS', 'NODE_TLS_REJECT_UNAUTHORIZED',
    'SSL_CERT_FILE', 'SSL_CERT_DIR'
)
# Kept although they match a pattern above: Claude Code on Windows needs this one to find Git Bash
# installed outside the default location.
$KeptEnvironmentVariableNames = @('CLAUDE_CODE_GIT_BASH_PATH')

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
# Interrupted session: the signed flag proves config\ was unpacked by this tool with this password
# (from this or an older config.enc), so only the token and history are taken from it.
$PlainConfigUnsaved = 'Unsaved'
# No flag: config.enc was written and only deleting config\ failed, so config.enc is the complete copy.
$PlainConfigAlreadySaved = 'AlreadySaved'
# A flag that the password does not sign: config\ did not come from this tool and must not be used.
$PlainConfigUntrusted = 'Untrusted'
