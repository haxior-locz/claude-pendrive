# Password-based encryption of the trusted config archive.
# AES-256-CBC plus HMAC-SHA256 over header and ciphertext (encrypt-then-MAC), keys from PBKDF2-HMAC-SHA256.
# AES-GCM would be simpler, but the .NET Framework used by Windows PowerShell 5.1 does not have it.
# File layout: magic, format version (1 byte), iterations (int32), salt, IV, ciphertext, HMAC.
# Requires settings.ps1 to be dot-sourced first. Keep this file ASCII only.
# byte[] parameters are deliberately not Mandatory: PowerShell then checks every element of the
# array, which costs over a second per call for a 30 MB config (measured 2026-12-17).

$VaultHeaderSize = $VaultMagic.Length + 1 + 4 + $SaltSizeBytes + $IvSizeBytes
$WrongPasswordMessage = 'Wrong password or damaged encrypted config file.'

function New-RandomBytes {
    param([Parameter(Mandatory = $true)][int]$Count)

    $bytes = New-Object byte[] $Count
    $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $generator.GetBytes($bytes)
    }
    finally {
        $generator.Dispose()
    }
    return , $bytes
}

function ConvertTo-PasswordBytes {
    param([Parameter(Mandatory = $true)][System.Security.SecureString]$Password)

    # The plain string lives briefly in managed memory; .NET offers no way to avoid that here.
    $pointer = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
    try {
        $plainPassword = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
        return , ([System.Text.Encoding]::UTF8.GetBytes($plainPassword))
    }
    finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    }
}

function Test-PasswordsEqual {
    param(
        [Parameter(Mandatory = $true)][System.Security.SecureString]$First,
        [Parameter(Mandatory = $true)][System.Security.SecureString]$Second
    )

    $firstBytes = ConvertTo-PasswordBytes -Password $First
    $secondBytes = ConvertTo-PasswordBytes -Password $Second
    try {
        if ($firstBytes.Length -ne $secondBytes.Length) {
            return $false
        }
        for ($index = 0; $index -lt $firstBytes.Length; $index++) {
            if ($firstBytes[$index] -ne $secondBytes[$index]) {
                return $false
            }
        }
        return $true
    }
    finally {
        [Array]::Clear($firstBytes, 0, $firstBytes.Length)
        [Array]::Clear($secondBytes, 0, $secondBytes.Length)
    }
}

# PBKDF2 with SHA-256 needs .NET Framework 4.7.2 or newer (Windows 10 1803 and later ship it).
function Test-KeyDerivationSupported {
    $hashNameType = 'System.Security.Cryptography.HashAlgorithmName' -as [type]
    if ($null -eq $hashNameType) {
        return $false
    }
    $constructorTypes = [type[]]@([byte[]], [byte[]], [int], $hashNameType)
    return ($null -ne [System.Security.Cryptography.Rfc2898DeriveBytes].GetConstructor($constructorTypes))
}

function New-VaultKeys {
    param(
        [Parameter(Mandatory = $true)][System.Security.SecureString]$Password,
        [byte[]]$Salt,
        [int]$Iterations = $KeyDerivationIterations
    )

    $passwordBytes = ConvertTo-PasswordBytes -Password $Password
    $derivation = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
        $passwordBytes, $Salt, $Iterations, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        $keyMaterial = $derivation.GetBytes($AesKeySizeBytes + $HmacKeySizeBytes)
    }
    finally {
        $derivation.Dispose()
        [Array]::Clear($passwordBytes, 0, $passwordBytes.Length)
    }

    $encryptionKey = New-Object byte[] $AesKeySizeBytes
    $macKey = New-Object byte[] $HmacKeySizeBytes
    [Array]::Copy($keyMaterial, 0, $encryptionKey, 0, $AesKeySizeBytes)
    [Array]::Copy($keyMaterial, $AesKeySizeBytes, $macKey, 0, $HmacKeySizeBytes)
    return @{ Salt = $Salt; Iterations = $Iterations; EncryptionKey = $encryptionKey; MacKey = $macKey }
}

function New-VaultKeysForNewPassword {
    param(
        [Parameter(Mandatory = $true)][System.Security.SecureString]$Password,
        [int]$Iterations = $KeyDerivationIterations
    )

    $salt = New-RandomBytes -Count $SaltSizeBytes
    return New-VaultKeys -Password $Password -Salt $salt -Iterations $Iterations
}

function Get-VaultHeader {
    param([byte[]]$VaultBytes)

    if ($VaultBytes.Length -lt ($VaultHeaderSize + $HmacSizeBytes)) {
        throw 'Encrypted config file is too short or damaged.'
    }
    $magic = [System.Text.Encoding]::ASCII.GetString($VaultBytes, 0, $VaultMagic.Length)
    if ($magic -ne $VaultMagic) {
        throw 'Not a claude-pendrive encrypted config file.'
    }
    $offset = $VaultMagic.Length
    $version = $VaultBytes[$offset]
    if ($version -ne $VaultFormatVersion) {
        throw "Unsupported encrypted config format version $version."
    }
    $offset += 1
    $iterations = [BitConverter]::ToInt32($VaultBytes, $offset)
    if (($iterations -lt 1) -or ($iterations -gt $MaxKeyDerivationIterations)) {
        throw 'Encrypted config file is damaged (iteration count).'
    }
    $offset += 4
    $salt = New-Object byte[] $SaltSizeBytes
    [Array]::Copy($VaultBytes, $offset, $salt, 0, $SaltSizeBytes)
    return @{ Iterations = $iterations; Salt = $salt }
}

function Get-VaultMac {
    param(
        [byte[]]$Bytes,
        [Parameter(Mandatory = $true)][int]$Count,
        [byte[]]$MacKey
    )

    $hmac = New-Object System.Security.Cryptography.HMACSHA256 (, $MacKey)
    try {
        return , $hmac.ComputeHash($Bytes, 0, $Count)
    }
    finally {
        $hmac.Dispose()
    }
}

function Invoke-AesTransform {
    param(
        [byte[]]$Bytes,
        [byte[]]$Key,
        [byte[]]$InitializationVector,
        [Parameter(Mandatory = $true)][bool]$IsEncrypting
    )

    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $Key
        $aes.IV = $InitializationVector
        if ($IsEncrypting) {
            $transform = $aes.CreateEncryptor()
        }
        else {
            $transform = $aes.CreateDecryptor()
        }
        try {
            return , $transform.TransformFinalBlock($Bytes, 0, $Bytes.Length)
        }
        finally {
            $transform.Dispose()
        }
    }
    finally {
        $aes.Dispose()
    }
}

function Protect-VaultBytes {
    param(
        [byte[]]$PlainBytes,
        [Parameter(Mandatory = $true)][hashtable]$Keys
    )

    $initializationVector = New-RandomBytes -Count $IvSizeBytes
    $cipherBytes = Invoke-AesTransform -Bytes $PlainBytes -Key $Keys.EncryptionKey -InitializationVector $initializationVector -IsEncrypting $true

    $stream = New-Object System.IO.MemoryStream
    try {
        $magicBytes = [System.Text.Encoding]::ASCII.GetBytes($VaultMagic)
        $stream.Write($magicBytes, 0, $magicBytes.Length)
        $stream.WriteByte([byte]$VaultFormatVersion)
        $iterationBytes = [BitConverter]::GetBytes([int]$Keys.Iterations)
        $stream.Write($iterationBytes, 0, $iterationBytes.Length)
        $stream.Write($Keys.Salt, 0, $Keys.Salt.Length)
        $stream.Write($initializationVector, 0, $initializationVector.Length)
        $stream.Write($cipherBytes, 0, $cipherBytes.Length)
        $authenticatedBytes = $stream.ToArray()
        $mac = Get-VaultMac -Bytes $authenticatedBytes -Count $authenticatedBytes.Length -MacKey $Keys.MacKey
        $stream.Write($mac, 0, $mac.Length)
        return , $stream.ToArray()
    }
    finally {
        $stream.Dispose()
    }
}

# Compares a MAC with $HmacSizeBytes bytes of $Bytes starting at $Offset.
# Every byte is compared instead of stopping at the first difference, so timing reveals nothing.
function Test-MacMatches {
    param(
        [byte[]]$ExpectedMac,
        [byte[]]$Bytes,
        [Parameter(Mandatory = $true)][int]$Offset
    )

    if (($Bytes.Length - $Offset) -ne $HmacSizeBytes) {
        return $false
    }
    $difference = 0
    for ($index = 0; $index -lt $HmacSizeBytes; $index++) {
        $difference = $difference -bor ($ExpectedMac[$index] -bxor $Bytes[$Offset + $index])
    }
    return ($difference -eq 0)
}

function Test-VaultKeys {
    param(
        [byte[]]$VaultBytes,
        [Parameter(Mandatory = $true)][hashtable]$Keys
    )

    $authenticatedLength = $VaultBytes.Length - $HmacSizeBytes
    $expectedMac = Get-VaultMac -Bytes $VaultBytes -Count $authenticatedLength -MacKey $Keys.MacKey
    return (Test-MacMatches -ExpectedMac $expectedMac -Bytes $VaultBytes -Offset $authenticatedLength)
}

# Returns the keys when the password opens this file, otherwise $null.
function Get-VaultKeysForPassword {
    param(
        [byte[]]$VaultBytes,
        [Parameter(Mandatory = $true)][System.Security.SecureString]$Password
    )

    $header = Get-VaultHeader -VaultBytes $VaultBytes
    $keys = New-VaultKeys -Password $Password -Salt $header.Salt -Iterations $header.Iterations
    if (Test-VaultKeys -VaultBytes $VaultBytes -Keys $keys) {
        return $keys
    }
    return $null
}

function Unprotect-VaultBytes {
    param(
        [byte[]]$VaultBytes,
        [Parameter(Mandatory = $true)][hashtable]$Keys
    )

    Get-VaultHeader -VaultBytes $VaultBytes | Out-Null
    # Checked before decrypting, so a wrong password or a changed byte never yields data.
    if (-not (Test-VaultKeys -VaultBytes $VaultBytes -Keys $Keys)) {
        throw $WrongPasswordMessage
    }
    $initializationVector = New-Object byte[] $IvSizeBytes
    [Array]::Copy($VaultBytes, $VaultHeaderSize - $IvSizeBytes, $initializationVector, 0, $IvSizeBytes)
    $cipherLength = $VaultBytes.Length - $VaultHeaderSize - $HmacSizeBytes
    $cipherBytes = New-Object byte[] $cipherLength
    [Array]::Copy($VaultBytes, $VaultHeaderSize, $cipherBytes, 0, $cipherLength)
    return , (Invoke-AesTransform -Bytes $cipherBytes -Key $Keys.EncryptionKey -InitializationVector $initializationVector -IsEncrypting $false)
}
