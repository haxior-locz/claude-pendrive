# claude-pendrive

Run Claude Code from a USB drive on any Windows PC. The login token, settings, history and temporary files stay on the drive, not on the host. Windows itself still records a few traces (see [limitations](#threat-model-and-limitations)).

> Unofficial project, not affiliated with or endorsed by Anthropic. Claude Code itself is not included: `deploy.ps1` copies the `claude.exe` from your own installation.

## How it works
- `start.cmd` (trusted mode): your saved login lives on the drive in `claude-pendrive\config.enc`, encrypted with a password (AES-256-CBC + HMAC-SHA256, key from PBKDF2-SHA256 with 600,000 iterations). It is unpacked to `config\` only for the session and encrypted again on exit.
- `start-guest.cmd` (guest mode): a fresh, empty login folder that is deleted on exit. `config.enc` is never decrypted, so the saved login cannot leak on an untrusted PC.
- Both modes point `CLAUDE_CONFIG_DIR`, `TEMP` and `TMP` at the drive, only for the launched process. Auto-update and non-essential traffic are turned off, so nothing is downloaded into the host's user profile.
- Before every start the launcher checks that `claude.exe` carries a valid Authenticode signature from "Anthropic, PBC". A modified or replaced `claude.exe` is not run. The scripts doing that check are not signed, so they are checked at home with `check-pendrive.ps1` (see below).
- Variables on the host that could redirect Claude Code or load extra code into it (`ANTHROPIC_*`, `CLAUDE_*` except `CLAUDE_CODE_GIT_BASH_PATH`, `NODE_OPTIONS`, `NODE_EXTRA_CA_CERTS`, `NODE_TLS_REJECT_UNAUTHORIZED`, `SSL_CERT_FILE`, `SSL_CERT_DIR`) are cleared for the session.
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
- Exit with `/exit`, not by closing the window: only then is `config\` encrypted again. After an interrupted session, the next `start.cmd` asks for the password and encrypts the leftover folder first; `start-guest.cmd` refuses to start until that has happened.
- While `config\` is unpacked, `config.open` next to it holds a value signed with your password and tied to the current `config.enc`. A `config\` without a valid signature (for example one planted by another computer) is never encrypted into your saved login: `start.cmd` refuses to start and tells you to inspect it. The signature does not stop someone who kept an old `config.enc` together with its `config.open` and puts both back. That is why recovering an interrupted session takes only the login token (`.credentials.json`) and the prompt history (`history.jsonl`) from `config\`; everything else, including settings, hooks, plugins and MCP servers, comes from the last `config.enc`. Changes to those made in the interrupted session are lost.
- Before unpacking, `start.cmd` rewrites `config.enc` once to check that it can be saved on exit.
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
- Only one session from the drive runs at a time (`claude-pendrive\session.lock` exists while one runs).
- When the drive gets a different letter, Claude Code asks once whether you trust the work folder (`<letter>:\claude-pendrive\tmp`). Confirm.
- Use it on someone else's computer only with the owner's consent: Claude sends the contents of files it reads to Anthropic.

## After using an untrusted computer
Run this at home **before the next `start.cmd`**, after every use on an untrusted computer and after leaving the drive unattended:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File check-pendrive.ps1 -DriveLetter D
Start-MpScan -ScanType CustomScan -ScanPath D:\
```
The first command lists changed, missing and unexpected files on the drive, compared with the hashes saved on your computer. The second scans the drive with Microsoft Defender. If anything is `MODIFIED`, `UNEXPECTED`, `LINK`, `PERMISSIONS` or `UNREADABLE`, do not run the drive: format it and deploy again. The tool never creates links or sets permissions, so the last three were done by another computer, and they can hide files from the check. `LEFTOVER` marks a session file or folder (`config`, `config-guest`, `tmp`, `config.open`, `config.enc.new`, `session.lock`): after a session you cut off yourself it is expected; otherwise treat it as tampering.

### "Could not encrypt the saved login"
The token from the session is still unencrypted in `claude-pendrive\config\`, and every next `start.cmd` refuses to start. Usually another computer changed the permissions of the drive (`check-pendrive.ps1` shows `PERMISSIONS`). Copy nothing from the drive: delete `config\` and `config.open` on it (or format it), deploy again, and log out of all sessions on claude.ai as described below, because the token lay unencrypted on a computer you did not control.

## If you lose the drive
1. In a browser, on claude.ai **Settings > Account**, log out of all sessions (this includes Claude Code; the mobile app does not offer it). Users have reported Claude Code tokens working for days after such a logout, so do step 2 as well.
2. Check the security of the account you log in to Claude with: password and two-factor authentication.
3. The finder has only the encrypted `config.enc`, but can guess passwords offline without limit, and if the drive was lost during a session, `config\` was in plain form. That is why step 1 is not optional.

## Threat model and limitations
Protects against:
- your token and history being left on a host (config, temp files and work folder all live on the drive),
- a lost drive exposing your saved login (encrypted while no trusted session runs, as strong as your password),
- a replaced `claude.exe` (signature check on every start; the check does not cover the scripts themselves),
- tampered scripts going unnoticed (reference hashes are kept on your computer, not on the drive, where malware could rewrite them together with the scripts).

Does not protect against:
- **Malware on the host during a trusted session.** During every trusted session the token is written in plain form to `config\` on the drive, and the password is typed on that computer's keyboard. Use guest mode on any computer you do not fully trust. The real protection for a leaked token is revoking sessions on claude.ai. Such malware can also add hooks, plugins or MCP servers to `config\`; after a clean `/exit` they are saved into `config.enc` and run on your own computer at every later trusted start, where `check-pendrive.ps1` cannot see them because `config.enc` is encrypted. If a trusted session ran on a computer you no longer trust, delete `config.enc` and log in again.
- **Scripts tampered on an untrusted computer.** The launcher checks `claude.exe`, not itself. A changed `start.cmd` or launcher could capture your password on the next trusted start; only `check-pendrive.ps1` run at home catches that.
- **A token stolen during a guest session.** `/logout` only deletes the local copy; the server keeps it valid until you revoke it on claude.ai. Malware running as the same user can also read the token from Claude Code's memory. The tool cannot detect a file being copied, and only Anthropic's server can invalidate a token.
- **Weak passwords.** The minimum is 6 characters for convenience; the encryption is only as strong as the password.
- **Traces Windows itself writes.** Windows PowerShell keeps its own technical files in `%LOCALAPPDATA%\Microsoft\Windows\PowerShell`, and Windows records that `claude.exe` ran (Prefetch, USB device history). None of it holds your token or conversations; it cannot be turned off.
- **Memory and clipboard on the host.** Windows may write the session's memory, token included, to the page file or hibernation file. Anything you copy stays in the clipboard, and in clipboard history or cloud sync if they are on. If you use Git on the host yourself, Windows Credential Manager may keep your Git login. None of this can be cleaned up without administrator rights; use guest mode on computers you do not trust.
- **Recovered deleted files.** Flash memory often keeps deleted data. A drive that once held a plain `config\` should be fully formatted (`Format-Volume -Full`) before it is trusted again.
- School and company computers may block running programs from USB drives.

## Changing the password rules
All limits are constants in `pendrive\claude-pendrive\lib\settings.ps1`. Edit them in your copy of the repository and run `deploy.ps1` again.

| Constant | Default | What it controls |
|---|---|---|
| `$MinPasswordLength` | `6` | Shortest password accepted. Checked only when a new password is set, so an existing `config.enc` keeps working. |
| `$KeyDerivationIterations` | `600000` | PBKDF2 iterations for a new `config.enc`. More iterations make each guess slower for an attacker and the start slower for you. An existing `config.enc` stores its own count and keeps using it. |
| `$MaxKeyDerivationIterations` | 10 x the above | Upper limit accepted when reading `config.enc`, so a tampered file cannot make the start hang. Follows `$KeyDerivationIterations` automatically. If you lower that constant, an older `config.enc` with more iterations may be rejected: set this one to a fixed number then. |
| `$MaxPasswordAttempts` | `3` | Wrong passwords before the launcher exits. It does not slow an attacker who has a copy of `config.enc`. |

There is no "change password" command. To apply a new rule to your own password, or to change the password, delete `claude-pendrive\config.enc` on the drive and run `start.cmd`: it asks for a new password and you log in once more.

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
7. On a test copy, create an empty `claude-pendrive\config.open` and a `claude-pendrive\config\` folder next to `config.enc`: after the password, `start.cmd` refuses to start, and `check-pendrive.ps1` reports both as `LEFTOVER`.
8. On a test copy, deny listing a folder (`icacls <folder> /deny *S-1-1-0:(RD)`): `check-pendrive.ps1` reports `PERMISSIONS` or `UNREADABLE`. Remove the entry afterwards with `icacls <folder> /remove:d *S-1-1-0`.

## License
MIT, see [LICENSE](LICENSE).
