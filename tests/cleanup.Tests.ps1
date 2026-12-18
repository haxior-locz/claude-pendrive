# Pester 3.4 (built into Windows). Run: Invoke-Pester <project>\tests
# Deletions happen only inside Pester's TestDrive (a temporary folder removed after the run).

$libDirectory = Join-Path $PSScriptRoot '..\pendrive\claude-pendrive\lib'
. (Join-Path $libDirectory 'settings.ps1')
. (Join-Path $libDirectory 'cleanup.ps1')

function New-TestFolderWithFile {
    param([string]$Path)

    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $filePath = Join-Path $Path 'leftover.txt'
    Set-Content -LiteralPath $filePath -Value 'x'
    return $filePath
}

# Holds the file open without sharing, the way the browser held session temp files.
function Lock-TestFile {
    param([string]$Path)

    return [System.IO.File]::Open($Path, 'Open', 'Read', 'None')
}

Describe 'Test-PathInsideRoot' {
    It 'accepts a subfolder of the root' {
        Test-PathInsideRoot -Path 'E:\claude-pendrive\tmp' -Root 'E:\claude-pendrive' | Should Be $true
    }

    It 'rejects the root itself' {
        Test-PathInsideRoot -Path 'E:\claude-pendrive' -Root 'E:\claude-pendrive' | Should Be $false
    }

    It 'rejects a sibling folder whose name starts like the root' {
        Test-PathInsideRoot -Path 'E:\claude-pendrive-other\tmp' -Root 'E:\claude-pendrive' | Should Be $false
    }

    It 'rejects a path that climbs out with ..' {
        Test-PathInsideRoot -Path 'E:\claude-pendrive\..\Windows' -Root 'E:\claude-pendrive' | Should Be $false
    }
}

Describe 'Remove-PortableDirectory' {
    It 'deletes a folder inside the portable root and reports success' {
        $root = Join-Path $TestDrive 'remove-root'
        $tempDirectory = Join-Path $root 'tmp'
        New-TestFolderWithFile -Path $tempDirectory | Out-Null

        $isRemoved = Remove-PortableDirectory -Path $tempDirectory -PortableRoot $root

        $isRemoved | Should Be $true
        Test-Path -LiteralPath $tempDirectory | Should Be $false
    }

    It 'refuses to delete a folder outside the portable root' {
        $root = Join-Path $TestDrive 'guard-root'
        $outside = Join-Path $TestDrive 'outside'
        New-Item -ItemType Directory -Path $outside | Out-Null

        { Remove-PortableDirectory -Path $outside -PortableRoot $root } | Should Throw
    }

    It 'does not expand a %VARIABLE% in the folder name to another folder' {
        $root = Join-Path $TestDrive 'percent-root'
        $literalFolder = Join-Path $root '%CLAUDE_PENDRIVE_TEST_TARGET%'
        $otherFolder = Join-Path $TestDrive 'percent-other'
        New-TestFolderWithFile -Path $literalFolder | Out-Null
        New-TestFolderWithFile -Path $otherFolder | Out-Null
        $env:CLAUDE_PENDRIVE_TEST_TARGET = $otherFolder
        try {
            Remove-PortableDirectory -Path $literalFolder -PortableRoot $root | Out-Null
        }
        finally {
            Remove-Item -LiteralPath 'Env:\CLAUDE_PENDRIVE_TEST_TARGET'
        }

        "$(Test-Path -LiteralPath $literalFolder)|$(Test-Path -LiteralPath $otherFolder)" | Should Be 'False|True'
    }

    It 'reports success when the folder does not exist' {
        $root = Join-Path $TestDrive 'empty-root'

        Remove-PortableDirectory -Path (Join-Path $root 'tmp') -PortableRoot $root | Should Be $true
    }

    It 'reports failure without throwing when a file is locked' {
        $root = Join-Path $TestDrive 'locked-root'
        $lockedFile = New-TestFolderWithFile -Path (Join-Path $root 'tmp')
        $lock = Lock-TestFile -Path $lockedFile
        try {
            Remove-PortableDirectory -Path (Join-Path $root 'tmp') -PortableRoot $root | Should Be $false
        }
        finally {
            $lock.Close()
        }
    }

    It 'deletes a junction inside the folder without deleting the files it points to' {
        $root = Join-Path $TestDrive 'junction-root'
        $tempDirectory = Join-Path $root 'tmp'
        New-Item -ItemType Directory -Path $tempDirectory -Force | Out-Null
        # Stands in for a host folder such as Documents; it lies outside the portable root.
        $hostFile = New-TestFolderWithFile -Path (Join-Path $TestDrive 'host-documents')
        $junctionPath = Join-Path $tempDirectory 'link-to-host'
        & cmd.exe /d /c "mklink /J `"$junctionPath`" `"$(Split-Path $hostFile -Parent)`" >nul 2>&1"
        Test-Path -LiteralPath (Join-Path $junctionPath 'leftover.txt') | Should Be $true

        Remove-PortableDirectory -Path $tempDirectory -PortableRoot $root | Out-Null

        Test-Path -LiteralPath $tempDirectory | Should Be $false
        Test-Path -LiteralPath $hostFile | Should Be $true
    }

    It 'still deletes the unlocked files when one file is locked' {
        $root = Join-Path $TestDrive 'partial-root'
        $tempDirectory = Join-Path $root 'tmp'
        $lockedFile = New-TestFolderWithFile -Path $tempDirectory
        $freeFile = Join-Path $tempDirectory 'free.txt'
        Set-Content -LiteralPath $freeFile -Value 'y'
        $lock = Lock-TestFile -Path $lockedFile
        try {
            Remove-PortableDirectory -Path $tempDirectory -PortableRoot $root | Out-Null
        }
        finally {
            $lock.Close()
        }

        Test-Path -LiteralPath $freeFile | Should Be $false
    }
}

Describe 'Remove-SessionLeftovers' {
    It 'deletes the guest config and the temp folder' {
        $root = Join-Path $TestDrive 'leftovers-root'
        New-TestFolderWithFile -Path (Join-Path $root $GuestConfigFolderName) | Out-Null
        New-TestFolderWithFile -Path (Join-Path $root $SessionTempFolderName) | Out-Null

        Remove-SessionLeftovers -PortableRoot $root | Out-Null

        Test-Path -LiteralPath (Join-Path $root $GuestConfigFolderName) | Should Be $false
        Test-Path -LiteralPath (Join-Path $root $SessionTempFolderName) | Should Be $false
    }

    It 'keeps the trusted config with the saved login' {
        $root = Join-Path $TestDrive 'trusted-root'
        $trustedFile = New-TestFolderWithFile -Path (Join-Path $root $TrustedConfigFolderName)

        Remove-SessionLeftovers -PortableRoot $root | Out-Null

        Test-Path -LiteralPath $trustedFile | Should Be $true
    }

    It 'returns an empty list when everything is deleted' {
        $root = Join-Path $TestDrive 'clean-root'
        New-TestFolderWithFile -Path (Join-Path $root $SessionTempFolderName) | Out-Null

        $notRemoved = Remove-SessionLeftovers -PortableRoot $root

        $notRemoved.Count | Should Be 0
    }

    It 'deletes the guest config even when a temp file is locked' {
        $root = Join-Path $TestDrive 'mixed-root'
        New-TestFolderWithFile -Path (Join-Path $root $GuestConfigFolderName) | Out-Null
        $lockedFile = New-TestFolderWithFile -Path (Join-Path $root $SessionTempFolderName)
        $lock = Lock-TestFile -Path $lockedFile
        try {
            $notRemoved = Remove-SessionLeftovers -PortableRoot $root
        }
        finally {
            $lock.Close()
        }

        Test-Path -LiteralPath (Join-Path $root $GuestConfigFolderName) | Should Be $false
        $notRemoved | Should Be (Join-Path $root $SessionTempFolderName)
    }
}
