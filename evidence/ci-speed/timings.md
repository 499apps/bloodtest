# CI Speed Optimization — Timings & Evidence

Base commit: `78966e3` (`main`, PR #1 merged).
Branch: `ci/fast-parallel-gates` (Draft PR #2, **not merged**).
Required final check name: **`CI Gate`**.

## Summary ("Before" vs "After")

- **Before** (baseline run [52909366959](https://github.com/499apps/bloodtest/actions/runs/52909366959)): **`7m 26s` (446s)** (`Blood (windows-latest)` critical path).
- **After** (median of 5 sequential clean runs on `84cbda7`): **`2m 37s` (157s)** — **53s under the 3m 30s (210s) target** and **2.84× faster (-64.8%)**.
- **Tests unchanged**: all `95` Blood tests, all `26` original Node tests (incl. N2 = `50` total rounds: `17+17+16` on Windows, `50` on Linux/macOS), plus new CI config guard (`0` retries, `0` skipped, `0` `"not ok"` lines on all 3 OSes).
- **Harness safety**: `bloodtest-test-harness` is never packaged or uploaded as a release/CI artifact (enforced by CI config guard test).

## Baseline ("Before") — Run [52909366959](https://github.com/499apps/bloodtest/actions/runs/52909366959)

| Job | Total Wall Time | Setup | `blood load/check/lint` | `blood test` (95) | 4 Builds | Node Suites |
|---|---:|---:|---:|---:|---:|---:|
| `Blood (ubuntu-latest)` | **1m 42s** (102s) | 12s | ~1s | ~15s | ~20s | ~50s |
| `Blood (macos-15)` | **1m 58s** (118s) | 6s | ~1s | ~18s | ~25s | ~65s |
| `Blood (windows-latest)` | **7m 26s** (446s) | 27s | 2s | 44s | 35s | 322s |

### Baseline Windows Per-Suite Breakdown (`05:35:26Z` → `05:40:59Z`)

| Step / Suite | Time | Notes |
|---|---:|---|
| `blood load .` + `blood check` + `blood lint` | ~2s | 0 errors, 0 warnings |
| `blood test --all-reaching` (95 tests) | ~44s | |
| Build `bt_cli.main` | ~15s | |
| Build `bt_daemon.main` | ~8s | |
| Build `bt_feedbuild.main` | ~6s | |
| Build `bt_cli.harness.main` | ~7s | Test-only harness |
| `tests/safety-r1.test.mjs` | ~49.6s | R1 1,000-file = 41.8s |
| `tests/gate0b-reliability.test.mjs` | ~258.6s | **N2 (50 rounds) = 171.5s**, other 12 tests = 87.1s |
| `tests/security-r2.test.mjs` | ~5.0s | |
| `tests/cve-feed.test.mjs` | ~0.5s | |
| `tests/backend.test.mjs` | ~2.3s | |
| `tests/ui-ux.test.mjs` | ~16.5s | Actual tests ~5.3s + **~11s leaked 12s nav timer** |

## `C:` vs `D:` Temporary Drive Experiment (Item 7)

Measured on Windows runners with identical workloads:

| Metric | `C:` TEMP ([52913870588](https://github.com/499apps/bloodtest/actions/runs/52913870588)) | `D:\bt-tmp` ([52914440584](https://github.com/499apps/bloodtest/actions/runs/52914440584)) | Decision |
|---|---:|---:|---|
| `windows-main` total | `179s` (2m 59s) | `197s` (3m 17s) | Keep **`C:`** on `windows-main` |
| `safety-r1.test.mjs` | `65.36s` | **`16.89s`** (-74%) | Moved to N2 shard 2 (`D:\bt-tmp`) |
| `gate0b-reliability.test.mjs` | `75.21s` | `70.50s` (**N5 dropped 4,468ms → 285ms**, skipping 8.3 short names) | Keep **`C:`** on `windows-main` for real 8.3 N5 coverage |
| `N2 1/3` (17 rounds) | `105s` (test `54.07s`) | **`86s`** (test `32.47s`, -40%) | Keep **`D:\bt-tmp`** on N2 shards |
| `N2 2/3` (17 rounds) | `117s` (test `67.58s`) | **`82s`** (test `35.07s`, -48%) | Keep **`D:\bt-tmp`** on N2 shards |
| `N2 3/3` (16 rounds) | `89s` (test `44.86s`) | **`75s`** (test `29.15s`, -35%) | Keep **`D:\bt-tmp`** on N2 shards |

**Final hybrid placement**: `D:\bt-tmp` on `windows-n2` shards (including `safety-r1.test.mjs` on shard 2, `ui-ux.test.mjs` on shard 1, and `blood test --all-reaching` on shard 3); default `C:` TEMP on `windows-main` so N5 keeps real Windows 8.3 short-name tests.

## Reliability Hardening (Zero Retries)

- `tests/ui-ux.test.mjs`: cleared leaked 12s navigation timer in `goto()`, added 15s CDP request timeout + WebSocket `close`/`error` rejection + startup open timeout + `SIGKILL` cleanup (`signalCode === null` guard). Run `--sequential` on Linux/macOS after an orphaned Chrome hung Ubuntu run [52917993442](https://github.com/499apps/bloodtest/actions/runs/52917993442) (`CI Gate` properly turned `failure` on cancellation). Run alone on Windows N2 shard 1.
- `tests/backend.test.mjs`: run `--sequential` on Windows after runs [52920050688](https://github.com/499apps/bloodtest/actions/runs/52920050688) and [52921568303](https://github.com/499apps/bloodtest/actions/runs/52921568303) failed to quarantine the EICAR `.txt` file under parallel CPU load. **Corrected root cause**: `may_carry_authenticode` returns `false` for `.txt` — it was **not** an Authenticode timeout. The actual cause was the 6-second limit in `expand_windows_long_path` (`bt_guard.blood`), which spawned `powershell.exe` and compiled C# via `Add-Type` for the 8.3 short path (`C:\Users\RUNNER~1\...`), returning `refused:could_not_tell:path_resolve_failed` (reproduced locally at `8153ms` with a `.txt` threat file). Fixed in the pre-0c PR by calling Win32 `GetFullPathNameW` + `GetLongPathNameW` directly via `extern service bt_keys.Win32PathSys` (`bt_win32.c`).
- `tests/safety-r1.test.mjs`: moved alone onto `windows-n2` shard 2 (`D:\bt-tmp`, building only `bt_cli.main` + `bt_daemon.main`) after `499/500` contention failure on [52924574705](https://github.com/499apps/bloodtest/actions/runs/52924574705) and `C:` slowness (`101s` in `52926077292`). **The exact cause of the `499/500` failure in run `52924574705` is likely but not proven**, because its log did not record the failure reason string (sample logging was added afterward in `c5d4b89`). Two known causes can leave 1 file unquarantined: (a) the 6-second `expand_windows_long_path` timeout on file 0 (before `GuardCache` caches `parent_dir`), and (b) a brief `FileShare.Read` lock by another process (e.g. AV/indexer) failing `std.sys.Fs.remove` immediately with `quarantine_failed:io_error`. Fixed in the pre-0c PR with direct `GetLongPathNameW` plus a bounded fixed-time retry (`25 × 100ms`) on final hash-verified removal (only for transient lock/sharing errors; never retrying permission denied or deleting if the file changed). Assertion message enriched to print non-quarantined sample entries on failure.
- `windows-n2` shard 3 runs `blood test --all-reaching` (95 tests) sequentially before N2 rounds (no Blood cache conflict, no CPU contention with Node tests).

## Purposeful Failure Proofs (Every Job Turns CI Red)

| Run | Commit | Jobs Proven RED (`failure`) | Other Jobs |
|---|---|---|---|
| [52915040166](https://github.com/499apps/bloodtest/actions/runs/52915040166) | `3678648` | `Blood (ubuntu-latest)`, `Blood (macos-15)`, `Blood (windows-latest)`, `Blood (windows-latest N2 1/3)`, **`CI Gate`** | `N2 2/3`, `N2 3/3` green |
| [52915669419](https://github.com/499apps/bloodtest/actions/runs/52915669419) | `1f00294` | `Blood (windows-latest N2 2/3)`, `Blood (windows-latest N2 3/3)`, **`CI Gate`** | `ubuntu`, `macos`, `windows-main`, `N2 1/3` green |
| [52917993442](https://github.com/499apps/bloodtest/actions/runs/52917993442) | `9d60cb6` | `Blood (ubuntu-latest)` (**cancelled** at 6m timeout) → **`CI Gate`** `failure` | All other jobs green |

All temporary failure tests were removed cleanly (`9d60cb6`); `tests/backend.test.mjs` matches `origin/main`.

## 5 Sequential Clean Runs ("After") — Commit `84cbda7`

| # | Run | Event | Wall Time | `ubuntu` | `macos` | `windows-main` | `N2 1/3` | `N2 2/3` | `N2 3/3` | `CI Gate` |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | [52929724631](https://github.com/499apps/bloodtest/actions/runs/52929724631) | `pull_request` | `133s` (2m 13s) | `75s` | `123s` | `112s` | `95s` | `94s` | `86s` | `3s` |
| 2 | [52930056999](https://github.com/499apps/bloodtest/actions/runs/52930056999) | `workflow_dispatch` | **`157s` (2m 37s)** | `57s` | `145s` | `136s` | `86s` | `107s` | `105s` | `3s` |
| 3 | [52930433263](https://github.com/499apps/bloodtest/actions/runs/52930433263) | `workflow_dispatch` | `212s` (3m 32s) | `63s` | `161s` | `160s` | `76s` | `84s` | `83s` | `4s` |
| 4 | [52930962446](https://github.com/499apps/bloodtest/actions/runs/52930962446) | `workflow_dispatch` | `167s` (2m 47s) | `52s` | `126s` | `157s` | `93s` | `112s` | `126s` | `4s` |
| 5 | [52931385747](https://github.com/499apps/bloodtest/actions/runs/52931385747) | `workflow_dispatch` | `141s` (2m 21s) | `56s` | `132s` | `115s` | `89s` | `75s` | `120s` | `3s` |

Sorted wall times: `133s`, `141s`, **`157s`**, `167s`, `212s` → **Median = `157s` (`2m 37s`)** (target: `≤ 210s` / `3m 30s`).

### Median Run Windows Per-Step Breakdown — [52930056999](https://github.com/499apps/bloodtest/actions/runs/52930056999)

| Job | Step | Before | After |
|---|---|---:|---:|
| `windows-main` (`136s`) | `blood load` + `check` + `lint` | ~2.0s | `1.70s` |
| `windows-main` | 4 builds (`cli`, `daemon`, `feedbuild`, `harness`) | ~35.0s | `30.09s` |
| `windows-main` | `tests/gate0b-reliability.test.mjs` (12 tests, `C:`) | `87.1s` | `68.95s` |
| `windows-main` | `tests/security-r2.test.mjs` | `5.0s` | `4.86s` |
| `windows-main` | `tests/cve-feed.test.mjs` | `0.5s` | `0.54s` |
| `windows-main` | `tests/backend.test.mjs` (`--sequential`) | `2.3s` | `1.84s` |
| `N2 1/3` (`86s`, `D:\bt-tmp`) | Load + build `bt_cli.main` | — | `16.39s` |
| `N2 1/3` | N2 shard 1/3 (17 rounds) | (171.5s / 50r) | `27.39s` |
| `N2 1/3` | `tests/ui-ux.test.mjs` (alone) | `16.5s` | `9.87s` |
| `N2 2/3` (`107s`, `D:\bt-tmp`) | Load + build `bt_cli.main` + `bt_daemon.main` | — | `26.69s` |
| `N2 2/3` | N2 shard 2/3 (17 rounds) | (171.5s / 50r) | `33.79s` |
| `N2 2/3` | `tests/safety-r1.test.mjs` (alone, `D:`) | `49.6s` | **`10.25s`** |
| `N2 3/3` (`105s`, `D:\bt-tmp`) | Load + build `bt_cli.main` | — | `15.38s` |
| `N2 3/3` | `blood test --all-reaching` (95 tests) | `44.0s` | `31.46s` |
| `N2 3/3` | N2 shard 3/3 (16 rounds) | (171.5s / 50r) | `27.13s` |
