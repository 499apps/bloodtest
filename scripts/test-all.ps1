# BloodTest Full Release Verification Gate
# Runs: Blood check, lint, unit/fuzz tests, release build, R1 safety (1,000-file + crash + DPAPI),
# R2 localhost security, CVE feed E2E, backend/CLI E2E, and headless Chromium UI/UX/WCAG tests.
$ErrorActionPreference = "Stop"

$env:PATH = "C:\Users\a\AppData\Local\Programs\Blood\bin;C:\Program Files\LLVM\bin;" + $env:PATH
$env:LIB = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.41.34120\lib\x64;C:\Program Files (x86)\Windows Kits\10\Lib\10.0.22621.0\um\x64;C:\Program Files (x86)\Windows Kits\10\Lib\10.0.22621.0\ucrt\x64"

Write-Host "=== 1/9 Blood load, check & lint ==="
blood load .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
blood check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
blood lint
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 2/9 Blood unit & fuzz tests ==="
blood test --all-reaching
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 3/9 Build BloodTest CLI, daemon & feedbuild binaries ==="
New-Item -ItemType Directory -Force -Path target | Out-Null
$tmpExe = Join-Path $env:TEMP "bloodtest.exe"
$tmpDaemon = Join-Path $env:TEMP "bloodtest-daemon.exe"
$tmpFb = Join-Path $env:TEMP "bloodtest-feedbuild.exe"
$tmpHarness = Join-Path $env:TEMP "bloodtest-test-harness.exe"
if (Test-Path $tmpExe) { Remove-Item $tmpExe -Force }
if (Test-Path $tmpDaemon) { Remove-Item $tmpDaemon -Force }
if (Test-Path $tmpFb) { Remove-Item $tmpFb -Force }
if (Test-Path $tmpHarness) { Remove-Item $tmpHarness -Force }
blood build bt_cli.main -o $tmpExe
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
blood build bt_daemon.main -o $tmpDaemon
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
blood build bt_feedbuild.main -o $tmpFb
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
blood build bt_cli.harness.main -o $tmpHarness
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$env:BLOODTEST_BIN = $tmpExe
$env:BLOODTEST_DAEMON_BIN = $tmpDaemon
$env:BLOODTEST_FEEDBUILD_BIN = $tmpFb
$env:BLOODTEST_HARNESS_BIN = $tmpHarness

Write-Host "=== 4/9 R1 file-safety & DPAPI tests (1,000-file round-trip + crash survival) ==="
node --test tests/safety-r1.test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 5/9 Gate 0b reliability tests (N1-N5) ==="
node --test tests/gate0b-reliability.test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 6/9 R2 localhost security tests (Host/Origin/token/CSRF/431/slow-client) ==="
node --test tests/security-r2.test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 7/9 Real-time CVE & IOC feed aggregator E2E tests ==="
node --test tests/cve-feed.test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 8/9 Backend API, CLI E2E, & Asset Integrity tests ==="
node --test tests/backend.test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 9/9 Headless Chromium UI/UX & WCAG AA tests ==="
node --test tests/ui-ux.test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "ALL RELEASE GATES PASSED."
