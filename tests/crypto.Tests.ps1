# Pester 3.4 (built into Windows). Run: Invoke-Pester <project>\tests

$libDirectory = Join-Path $PSScriptRoot '..\pendrive\claude-pendrive\lib'
. (Join-Path $libDirectory 'settings.ps1')
. (Join-Path $libDirectory 'crypto.ps1')

# Low iteration count keeps the tests fast; the format stores it, so the logic is the same.
$TestIterations = 1000

function New-TestPassword {
    param([string]$Text = 'correct horse battery')
    return (ConvertTo-SecureString -String $Text -AsPlainText -Force)
}

function New-TestVault {
    param([byte[]]$PlainBytes, [string]$PasswordText = 'correct horse battery')
    $keys = New-VaultKeysForNewPassword -Password (New-TestPassword -Text $PasswordText) -Iterations $TestIterations
    return , (Protect-VaultBytes -PlainBytes $PlainBytes -Keys $keys)
}

Describe 'Protect-VaultBytes and Unprotect-VaultBytes' {
    It 'returns the original bytes with the right password' {
        $plainBytes = [System.Text.Encoding]::UTF8.GetBytes('saved login')
        $vaultBytes = New-TestVault -PlainBytes $plainBytes

        $keys = Get-VaultKeysForPassword -VaultBytes $vaultBytes -Password (New-TestPassword)
        $result = Unprotect-VaultBytes -VaultBytes $vaultBytes -Keys $keys

        [System.Text.Encoding]::UTF8.GetString($result) | Should Be 'saved login'
    }

    It 'does not contain the plain text' {
        $plainBytes = [System.Text.Encoding]::UTF8.GetBytes('secret-token-value')
        $vaultBytes = New-TestVault -PlainBytes $plainBytes

        [System.Text.Encoding]::ASCII.GetString($vaultBytes) | Should Not Match 'secret-token-value'
    }

    It 'gives no keys for a wrong password' {
        $vaultBytes = New-TestVault -PlainBytes ([byte[]](1, 2, 3))

        Get-VaultKeysForPassword -VaultBytes $vaultBytes -Password (New-TestPassword -Text 'wrong password!!') | Should Be $null
    }

    It 'refuses to decrypt a file with one changed byte' {
        $vaultBytes = New-TestVault -PlainBytes ([byte[]](1, 2, 3, 4, 5, 6, 7, 8))
        $keys = Get-VaultKeysForPassword -VaultBytes $vaultBytes -Password (New-TestPassword)
        $vaultBytes[$VaultHeaderSize] = $vaultBytes[$VaultHeaderSize] -bxor 1

        { Unprotect-VaultBytes -VaultBytes $vaultBytes -Keys $keys } | Should Throw $WrongPasswordMessage
    }

    It 'produces different files for the same data, thanks to a random IV' {
        $keys = New-VaultKeysForNewPassword -Password (New-TestPassword) -Iterations $TestIterations
        $first = Protect-VaultBytes -PlainBytes ([byte[]](1, 2, 3)) -Keys $keys
        $second = Protect-VaultBytes -PlainBytes ([byte[]](1, 2, 3)) -Keys $keys

        [Convert]::ToBase64String($first) | Should Not Be ([Convert]::ToBase64String($second))
    }
}

Describe 'Get-VaultHeader' {
    It 'reads back the iteration count stored in the file' {
        $vaultBytes = New-TestVault -PlainBytes ([byte[]](1))

        (Get-VaultHeader -VaultBytes $vaultBytes).Iterations | Should Be $TestIterations
    }

    It 'rejects a file without the claude-pendrive marker' {
        $foreignBytes = New-Object byte[] 200

        { Get-VaultHeader -VaultBytes $foreignBytes } | Should Throw 'Not a claude-pendrive encrypted config file.'
    }

    It 'rejects a file whose iteration count would hang the launcher' {
        $vaultBytes = New-TestVault -PlainBytes ([byte[]](1))
        $hugeIterationBytes = [BitConverter]::GetBytes([int]::MaxValue)
        [Array]::Copy($hugeIterationBytes, 0, $vaultBytes, $VaultMagic.Length + 1, 4)

        { Get-VaultHeader -VaultBytes $vaultBytes } | Should Throw 'iteration count'
    }
}

Describe 'Test-KeyDerivationSupported' {
    It 'is true on this computer, which has .NET Framework 4.7.2 or newer' {
        Test-KeyDerivationSupported | Should Be $true
    }
}

Describe 'Test-PasswordsEqual' {
    It 'is true for the same password' {
        Test-PasswordsEqual -First (New-TestPassword) -Second (New-TestPassword) | Should Be $true
    }

    It 'is false for different passwords' {
        Test-PasswordsEqual -First (New-TestPassword) -Second (New-TestPassword -Text 'correct horse batterY') | Should Be $false
    }
}
