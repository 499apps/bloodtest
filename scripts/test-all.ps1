# BloodTest Single Local Verification Command (runs all CI checks locally)
# Runs: blood load/check/lint/test --all-reaching, builds all 4 binaries (incl. bloodtest-test-harness),
# runs the 6 non-N2 Node suites in parallel, and runs N2 (8 processes x 50 rounds).
$ErrorActionPreference = "Stop"

if (-not (Get-Command blood -ErrorAction SilentlyContinue) -and (Test-Path "$env:LOCALAPPDATA\Programs\Blood\bin")) {
  $env:PATH = "$env:LOCALAPPDATA\Programs\Blood\bin;" + $env:PATH
}
if (-not (Get-Command clang -ErrorAction SilentlyContinue) -and (Test-Path "C:\Program Files\LLVM\bin")) {
  $env:PATH = "C:\Program Files\LLVM\bin;" + $env:PATH
}
if (-not $env:LIB -and (Test-Path "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.41.34120\lib\x64")) {
  $env:LIB = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.41.34120\lib\x64;C:\Program Files (x86)\Windows Kits\10\Lib\10.0.22621.0\um\x64;C:\Program Files (x86)\Windows Kits\10\Lib\10.0.22621.0\ucrt\x64"
}

$totalSw = [System.Diagnostics.Stopwatch]::StartNew()
function Step-Time($label, [scriptblock]$action) {
  Write-Host "=== $label ==="
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  & $action
  $sw.Stop()
  Write-Host ("  [{0}] {1:N2}s" -f $label, $sw.Elapsed.TotalSeconds)
}

Step-Time "1/5 Blood load, check & lint" {
  blood load .
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  blood check
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  blood lint
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Step-Time "2/5 Blood unit & fuzz tests" {
  blood test --all-reaching
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

New-Item -ItemType Directory -Force -Path target | Out-Null
$tmpExe = Join-Path $env:TEMP "bloodtest.exe"
$tmpDaemon = Join-Path $env:TEMP "bloodtest-daemon.exe"
$tmpFb = Join-Path $env:TEMP "bloodtest-feedbuild.exe"
$tmpHarness = Join-Path $env:TEMP "bloodtest-test-harness.exe"

Step-Time "3/5 Build CLI, daemon, feedbuild & test harness" {
  foreach ($p in @($tmpExe, $tmpDaemon, $tmpFb, $tmpHarness)) {
    if (Test-Path $p) { Remove-Item $p -Force }
  }
  blood build bt_cli.main -o $tmpExe
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  blood build bt_daemon.main -o $tmpDaemon
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  blood build bt_feedbuild.main -o $tmpFb
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  blood build bt_cli.harness.main -o $tmpHarness
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$env:BLOODTEST_BIN = $tmpExe
$env:BLOODTEST_DAEMON_BIN = $tmpDaemon
$env:BLOODTEST_FEEDBUILD_BIN = $tmpFb
$env:BLOODTEST_HARNESS_BIN = $tmpHarness

Step-Time "4/5 Parallel Node test suites (non-browser parallel, R1 & browser suites sequential)" {
  node scripts/run-node-tests-parallel.mjs `
    tests/docs-sync.test.mjs `
    tests/ci-incremental.test.mjs `
    tests/gate0c-reliability.test.mjs `
    tests/gate0d-speed.test.mjs `
    tests/security-r2.test.mjs `
    tests/cve-feed.test.mjs `
    tests/backend.test.mjs `
    --sequential tests/safety-r1.test.mjs tests/gate0b-reliability.test.mjs tests/gate0c-ui.test.mjs tests/gate0d-ui.test.mjs tests/ui-ux.test.mjs
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Step-Time "5/5 N2 vault key concurrency race (8 processes x 50 rounds)" {
  $env:BLOODTEST_N2_ROUNDS = "50"
  node --test tests/gate0b-n2-race.test.mjs
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$totalSw.Stop()
Write-Host ("ALL LOCAL CHECKS PASSED in {0:N2}s." -f $totalSw.Elapsed.TotalSeconds)
