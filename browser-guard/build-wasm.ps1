# Build BloodTest Browser Guard WebAssembly module from pure Blood (`packages/wasm-guard`).
$ErrorActionPreference = "Stop"
if (-not $env:BLOOD_WASM_LD -and (Test-Path "C:\Program Files\LLVM\bin\wasm-ld.exe")) {
    $env:BLOOD_WASM_LD = "C:\Program Files\LLVM\bin\wasm-ld.exe"
}
$stage = Join-Path $env:TEMP "bloodtest_guard.wasm"
$outDir = Join-Path $PSScriptRoot "wasm"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
blood build bt_wasm_guard --target wasm32-unknown-unknown --emit cdylib -o $stage
Copy-Item -Force $stage (Join-Path $outDir "bloodtest_guard.wasm")
Remove-Item -Force $stage -ErrorAction SilentlyContinue
Get-Item (Join-Path $outDir "bloodtest_guard.wasm") | Select-Object FullName, Length
