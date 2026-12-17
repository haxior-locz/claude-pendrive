# claude-pendrive

Run Claude Code from a USB drive on any Windows PC. The login token, settings, history and temporary files stay on the drive; nothing of yours is left on the host.

> Unofficial project, not affiliated with or endorsed by Anthropic. Claude Code itself is not included: `deploy.ps1` copies the `claude.exe` from your own installation.

## How it works
- `start.cmd` (trusted mode): your saved login lives on the drive in `claude-pendrive\config.enc`, encrypted with a password (AES-256-CBC + HMAC-SHA256, key from PBKDF2-SHA256 with 600,000 iterations). It is unpacked to `config\` only for the session and encrypted again on exit.
- `start-guest.cmd` (guest mode): a fresh, empty login folder that is deleted on exit. `config.enc` is never decrypted, so the saved login cannot leak on an untrusted PC.
- Both modes point `CLAUDE_CONFIG_DIR`, `TEMP` and `TMP` at the drive, only for the launched process. Auto-update and non-essential traffic are turned off, so nothing is downloaded into the host's user profile.
- Before every start the launcher checks that `claude.exe` carries a valid Authenticode signature from "Anthropic, PBC". A modified or replaced file is not run.
- Claude works in an empty folder, `claude-pendrive\tmp`, that is deleted on exit. A `CLAUDE.md` on the drive tells it to stay read-only on the host unless you approve a specific change.

## Requirements
- Windows 10 or 11. Trusted mode needs .NET Framework 4.7.2 (Windows 10 1803 or later); guest mode runs without it.
- On the computer you deploy from: Claude Code installed with the native installer (`%USERPROFILE%\.local\bin\claude.exe`).
- A USB drive used only for this tool, formatted as NTFS (journaling makes an interrupted write less likely to corrupt `config.enc`). About 300 MB free.
- Internet access. Git is not needed on the host.

## Deploy (on your own computer)
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy.ps1 -DriveLetter D
```
Checks that `D:` is a removable drive and that the local `claude.exe` is signed by Anthropic, copies the tool, then saves reference hashes in `integrity\expected-hashes.json` on this computer. Deploy again after every Claude Code update.

## Usage
### Trusted computer: `start.cmd`
- First start: set a password (at least 6 characters, typed twice) and log in once. Later starts ask only for the password.
- Use a passphrase of 3-4 ordinary words. Anyone who has `config.enc` can guess passwords offline without any attempt limit, so a short password falls in hours or days.
- Exit with `/exit`, not by closing the window: only then is `config\` encrypted again. After an interrupted session, the next `start.cmd` encrypts the leftover folder first, and `start-guest.cmd` refuses to start until that has happened.
- Forgotten password: it cannot be recovered. Delete `claude-pendrive\config.enc` and log in again.

### Untrusted computer: `start-guest.cmd`
1. Do not log in through this computer's browser: the claude.ai session would stay there. Close the tab Claude Code opens.
2. Open the login link from the terminal on your phone and type the code from the phone into the terminal.
3. Before exiting, type `/logout`. The `config-guest` folder is deleted on exit.
4. `/logout` only deletes the local token. Right after the session, on your phone, open claude.ai **Settings > Account > Where you're logged in** and log out that Claude Code session (if it is not listed: **Settings > Claude Code**, trash icon).

### Both modes
- Wait for `You can unplug the pendrive`, then eject the drive safely.
- If no browser was running, Claude Code starts one that uses the temp folder on the drive. Close the whole browser before unplugging; the launcher warns about files it could not delete and removes them on the next start. Simplest: open the browser before running `start*.cmd`.
- Files Claude saves in its work folder are deleted with it. Copy results elsewhere, with the owner's consent.
- Only one session from the drive runs at a time.
- When the drive gets a different letter, Claude Code asks once whether you trust the work folder (`<letter>:\claude-pendrive\tmp`). Confirm.
- Use it on someone else's computer only with the owner's consent: Claude sends the contents of files it reads to Anthropic.

## After using an untrusted computer
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File check-pendrive.ps1 -DriveLetter D
Start-MpScan -ScanType CustomScan -ScanPath D:\
```
The first command lists changed, missing and unexpected files on the drive, compared with the hashes saved on your computer. The second scans the drive with Microsoft Defender. If anything is `MODIFIED` or `UNEXPECTED`, do not run the drive: format it and deploy again.

## If you lose the drive
1. In a browser, on claude.ai **Settings > Account**, log out of all sessions (this includes Claude Code; the mobile app does not offer it). Users have reported Claude Code tokens working for days after such a logout, so do step 2 as well.
2. Check the security of the account you log in to Claude with: password and two-factor authentication.
3. The finder has only the encrypted `config.enc`, but can guess passwords offline without limit, and if the drive was lost during a session, `config\` was in plain form. That is why step 1 is not optional.

## Threat model and limitations
Protects against:
- your token and history being left on a host (config, temp files and work folder all live on the drive),
- a lost drive exposing your saved login (encrypted at rest, as strong as your password),
- a tampered or replaced `claude.exe` (signature check on every start),
- tampered scripts going unnoticed (reference hashes are kept on your computer, not on the drive, where malware could rewrite them together with the scripts).

Does not protect against:
- **Malware on the host during a trusted session.** `config\` is in plain form while Claude Code runs, and the password is typed on that computer's keyboard. Use guest mode on any computer you do not fully trust.
- **A token stolen during a guest session.** `/logout` only deletes the local copy; the server keeps it valid until you revoke it on claude.ai. Malware running as the same user can also read the token from Claude Code's memory. The tool cannot detect a file being copied, and only Anthropic's server can invalidate a token.
- **Weak passwords.** The minimum is 6 characters for convenience; the encryption is only as strong as the password.
- **Traces Windows itself writes.** Windows PowerShell keeps its own technical files in `%LOCALAPPDATA%\Microsoft\Windows\PowerShell` (no personal data); this cannot be turned off.
- **Recovered deleted files.** Flash memory often keeps deleted data. A drive that once held a plain `config\` should be fully formatted (`Format-Volume -Full`) before it is trusted again.
- School and company computers may block running programs from USB drives.

## Tests
Unit tests use Pester 3.4, which ships with Windows. Run them in Windows PowerShell 5.1:
```powershell
powershell.exe -NoProfile -Command "Invoke-Pester tests -EnableExit"
```
When starting from PowerShell 7, set the module path first, otherwise Windows PowerShell inherits PowerShell 7's modules and fails:
```powershell
$env:PSModulePath = "$env:ProgramFiles\WindowsPowerShell\Modules;$env:SystemRoot\system32\WindowsPowerShell\v1.0\Modules"
```

Manual end-to-end check:
1. List the files with their dates in `%USERPROFILE%\.claude\`, `%USERPROFILE%\.claude.json` and `%TEMP%`.
2. Deploy, run `start.cmd`, set a password, log in, ask something, `/exit`.
3. Run `start.cmd` again: only the password is asked.
4. Run `start-guest.cmd`: log in on the phone, `/logout`, `/exit`. `config-guest` is gone.
5. Compare with step 1: no new or changed files. `claude-pendrive\tmp` on the drive is empty.
6. Replace `claude.exe` on a test copy with a modified file: the launcher refuses to start it.

## License
MIT, see [LICENSE](LICENSE).
