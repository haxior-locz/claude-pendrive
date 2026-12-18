# Security policy

## Reporting a vulnerability
Please do not open a public issue for a security problem. Use GitHub's private reporting instead: on the repository page open **Security > Report a vulnerability**.

Include what an attacker needs (for example: physical access to the drive, code running on the host during a session), the steps to reproduce, and what they gain. A proof of concept script is welcome.

This is a hobby project maintained by one person, so there is no fixed response time. Reports are usually answered within a few days.

## Scope
In scope: anything that lets the saved login in `config.enc` be read, replaced or used without the password, code planted on the drive being run or saved into `config.enc`, `check-pendrive.ps1` missing a change to the drive, or the launcher leaving data on the host.

Out of scope: the limits already listed in [README.md](README.md#threat-model-and-limitations), such as malware on the host reading `config\` while a trusted session is running, and weaknesses in Claude Code itself (report those to Anthropic).
