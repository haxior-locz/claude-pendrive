@echo off
setlocal
rem Guest mode: fresh login, config deleted on exit. Type /logout before exiting.
rem System module folders only: a PowerShell 7 parent (e.g. Warp) passes its own PSModulePath,
rem which breaks Windows PowerShell 5.1, and user module folders on a foreign host are untrusted.
set "PSModulePath=%ProgramFiles%\WindowsPowerShell\Modules;%SystemRoot%\system32\WindowsPowerShell\v1.0\Modules"
rem Full path: by bare name a powershell.exe planted next to this file would run instead.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0claude-pendrive\launcher.ps1" -Mode Guest
rem Always keep the window open: after a double-click it would close before
rem the "You can unplug the pendrive" message or a cleanup warning could be read.
pause
endlocal
