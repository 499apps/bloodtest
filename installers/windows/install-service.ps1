# Registers BloodTest Windows Context Menu (user-scoped HKCU, no admin required).
# NOTE: Continuous background watch daemon is Planned for Phase 4 (R7).
# Do NOT register bloodtest-daemon.exe as an auto-start service yet — it currently
# only supports manual `--once --watch <dir>` sweeps.
param(
    [string]$ExePath = (Resolve-Path (Join-Path $PSScriptRoot "..\..\target\bloodtest.exe")).Path
)
$ErrorActionPreference = "Stop"

$fileKey = "HKCU:\Software\Classes\*\shell\BloodTestScan"
New-Item -Path "$fileKey\command" -Force | Out-Null
Set-ItemProperty -Path $fileKey -Name "(Default)" -Value "Scan with BloodTest"
Set-ItemProperty -Path "$fileKey\command" -Name "(Default)" -Value "`"$ExePath`" scan `"%1`""

$dirKey = "HKCU:\Software\Classes\Directory\shell\BloodTestScan"
New-Item -Path "$dirKey\command" -Force | Out-Null
Set-ItemProperty -Path $dirKey -Name "(Default)" -Value "Scan with BloodTest"
Set-ItemProperty -Path "$dirKey\command" -Name "(Default)" -Value "`"$ExePath`" scan `"%1`""

Write-Host "Registered Explorer context menu 'Scan with BloodTest' -> $ExePath"
Write-Host "Note: Background watch service is Planned for Phase 4 and is not installed by this script."
