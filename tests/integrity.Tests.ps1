# Pester 3.4 (built into Windows). Run: Invoke-Pester <project>\tests

$libDirectory = Join-Path $PSScriptRoot '..\pendrive\claude-pendrive\lib'
. (Join-Path $libDirectory 'settings.ps1')
. (Join-Path $libDirectory 'integrity.ps1')

$installedClaude = Join-Path $env:USERPROFILE '.local\bin\claude.exe'
$isClaudeInstalled = Test-Path -LiteralPath $installedClaude

Describe 'Test-ClaudeBinarySignature' {
    It 'rejects a missing file' {
        $result = Test-ClaudeBinarySignature -ExecutablePath (Join-Path $TestDrive 'nope.exe') -ExpectedSignerName $ExpectedSignerName
        $result.IsTrusted | Should Be $false
    }

    It 'rejects an unsigned file' {
        $fakeExecutable = Join-Path $TestDrive 'claude.exe'
        Set-Content -LiteralPath $fakeExecutable -Value 'not a real program'
        $result = Test-ClaudeBinarySignature -ExecutablePath $fakeExecutable -ExpectedSignerName $ExpectedSignerName
        $result.IsTrusted | Should Be $false
    }

    It 'rejects a valid signature from another publisher' {
        $microsoftSigned = Join-Path $env:SystemRoot 'System32\cmd.exe'
        $result = Test-ClaudeBinarySignature -ExecutablePath $microsoftSigned -ExpectedSignerName $ExpectedSignerName
        $result.IsTrusted | Should Be $false
    }

    It 'accepts the installed, Anthropic-signed claude.exe' -Skip:(-not $isClaudeInstalled) {
        $result = Test-ClaudeBinarySignature -ExecutablePath $installedClaude -ExpectedSignerName $ExpectedSignerName
        $result.IsTrusted | Should Be $true
    }
}
