# BloodTest Full Release Verification Gate
# Runs: Blood check, lint, unit/fuzz tests, release build, real-time CVE feed E2E, live backend/CLI E2E, and headless Chromium UI/UX/WCAG tests.
$ErrorActionPreference = "Stop"

$env:PATH = "C:\Users\a\AppData\Local\Programs\Blood\bin;C:\Program Files\LLVM\bin;" + $env:PATH
$env:LIB = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.41.34120\lib\x64;C:\Program Files (x86)\Windows Kits\10\Lib\10.0.22621.0\um\x64;C:\Program Files (x86)\Windows Kits\10\Lib\10.0.22621.0\ucrt\x64"

Write-Host "=== 1/6 Blood check & lint ==="
blood check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
blood lint
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 2/6 Blood unit & fuzz tests ==="
blood test --all-reaching
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 3/6 Build BloodTest CLI & feedbuild binaries ==="
New-Item -ItemType Directory -Force -Path target | Out-Null
$tmpExe = Join-Path $env:TEMP "bloodtest.exe"
$tmpFb = Join-Path $env:TEMP "bloodtest-feedbuild.exe"
if (Test-Path $tmpExe) { Remove-Item $tmpExe -Force }
if (Test-Path $tmpFb) { Remove-Item $tmpFb -Force }
blood build bt_cli.main -o $tmpExe
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
blood build bt_feedbuild.main -o $tmpFb
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$env:BLOODTEST_BIN = $tmpExe
$env:BLOODTEST_FEEDBUILD_BIN = $tmpFb

Write-Host "=== 4/6 Real-time CVE & IOC feed aggregator E2E tests ==="
node --test tests/cve-feed.test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 5/6 Backend API, CLI E2E, & Asset Integrity tests ==="
node --test tests/backend.test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 6/6 Headless Chromium UI/UX & WCAG AA tests ==="
node --test tests/ui-ux.test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "ALL RELEASE GATES PASSED."
