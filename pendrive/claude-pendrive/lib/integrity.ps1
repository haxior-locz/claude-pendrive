# Checks that claude.exe on the pendrive is an official, unmodified build.

function New-SignatureCheckResult {
    param([bool]$IsTrusted, [string]$Reason)

    return [pscustomobject]@{
        IsTrusted = $IsTrusted
        Reason    = $Reason
    }
}

function Test-ClaudeBinarySignature {
    param(
        [Parameter(Mandatory = $true)][string]$ExecutablePath,
        [Parameter(Mandatory = $true)][string]$ExpectedSignerName
    )

    if (-not (Test-Path -LiteralPath $ExecutablePath -PathType Leaf)) {
        return New-SignatureCheckResult -IsTrusted $false -Reason "File not found: $ExecutablePath"
    }

    # Any change to the file (virus, tampering) makes the status something other than Valid.
    $signature = Get-AuthenticodeSignature -LiteralPath $ExecutablePath
    if ($signature.Status -ne 'Valid') {
        return New-SignatureCheckResult -IsTrusted $false -Reason "Signature status is $($signature.Status)"
    }

    $nameType = [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName
    $signerName = $signature.SignerCertificate.GetNameInfo($nameType, $false)
    if ($signerName -ne $ExpectedSignerName) {
        return New-SignatureCheckResult -IsTrusted $false -Reason "Signed by '$signerName', expected '$ExpectedSignerName'"
    }

    return New-SignatureCheckResult -IsTrusted $true -Reason "Signed by '$signerName'"
}
