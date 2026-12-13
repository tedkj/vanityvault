# Puts the signed uninstaller in place of the one makensis just built, after checking that the
# signed file is that same uninstaller plus a signature. Run by makensis (app.nsi's
# !uninstfinalize with /DUNINST_IN), on GitHub's machine.
#   swap.ps1 -Built <the uninstaller makensis built> -Signed <the signed uninstaller>
# The check is the Authenticode hash, which covers every byte of a program except its signature:
# equal hashes mean the two files are the same program. Exit 0 once swapped, 1 when they differ.
# Windows PowerShell 5.1 (Get-AppLockerFileInformation is not in PowerShell 7).
param(
    [Parameter(Mandatory = $true)][string]$Built,
    [Parameter(Mandatory = $true)][string]$Signed
)
$ErrorActionPreference = "Stop"
$env:PSModulePath = "$PSHOME\Modules"
try {
    $a = (Get-AppLockerFileInformation -Path $Built).Hash.HashDataString
    $b = (Get-AppLockerFileInformation -Path $Signed).Hash.HashDataString
    if (-not $a -or $a -ne $b) {
        [Console]::Error.WriteLine("swap.ps1: the signed uninstaller is not the one built here ($b, built $a)")
        exit 1
    }
    Copy-Item -LiteralPath $Signed -Destination $Built -Force
    "uninstaller: same program as built ($a), signed copy packed"
    exit 0
} catch {
    [Console]::Error.WriteLine("swap.ps1: $($_.Exception.Message)")
    exit 1
}
