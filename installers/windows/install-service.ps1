# Registers BloodTest Windows Context Menu (user-scoped HKCU, no admin required)
# and prints service registration command for elevated daemon installs.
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
Write-Host "To register the background daemon (elevated PowerShell):"
Write-Host "  sc.exe create BloodTestDaemon binPath= `"$(Split-Path $ExePath)\bloodtest-daemon.exe`" start= auto"
