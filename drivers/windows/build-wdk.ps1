# Build script for BloodTest Windows WDK drivers (requires Visual Studio + WDK 10/11).
$ErrorActionPreference = "Stop"
Write-Host "BloodTest WDK Build Script"
Write-Host "1. Install Windows Driver Kit (WDK) matching your Windows SDK version."
Write-Host "2. Open 'x64 Native Tools Command Prompt for VS 2022'."
Write-Host "3. Build fs_minifilter, net_wfp, proc_guard, and elam against drivers\include\bt_driver_abi.h."
Write-Host "4. For local dev testing only: bcdedit /set testsigning on (reboot required)."
Write-Host "5. For public production builds: EV Code Signing + Microsoft Hardware Dev Center WHQL Attestation."
