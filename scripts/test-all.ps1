# BloodTest Full Release Verification Gate
# Runs: Blood check, lint, unit/fuzz tests, release build, live backend/CLI E2E, and headless Chromium UI/UX/WCAG tests.
$ErrorActionPreference = "Stop"

$env:PATH = "C:\Users\a\AppData\Local\Programs\Blood\bin;C:\Program Files\LLVM\bin;" + $env:PATH
$env:LIB = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.41.34120\lib\x64;C:\Program Files (x86)\Windows Kits\10\Lib\10.0.22621.0\um\x64;C:\Program Files (x86)\Windows Kits\10\Lib\10.0.22621.0\ucrt\x64"

Write-Host "=== 1/5 Blood check & lint ==="
blood check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
blood lint
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 2/5 Blood unit & fuzz tests ==="
blood test --all-reaching
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 3/5 Build BloodTest CLI binary ==="
New-Item -ItemType Directory -Force -Path target | Out-Null
$tmpExe = Join-Path $env:TEMP "bloodtest.exe"
if (Test-Path $tmpExe) { Remove-Item $tmpExe -Force }
blood build bt_cli.main -o $tmpExe
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$env:BLOODTEST_BIN = $tmpExe

Write-Host "=== 4/5 Backend API, CLI E2E, & Asset Integrity tests ==="
node --test tests/backend.test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 5/5 Headless Chromium UI/UX & WCAG AA tests ==="
node --test tests/ui-ux.test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "ALL RELEASE GATES PASSED."
