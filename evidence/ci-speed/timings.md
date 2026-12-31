# CI Speed Optimization — Timings & Evidence

Base commit: `78966e3` (`main`, PR #1 merged).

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

## Optimization Runs ("After")

_Populated after draft PR CI runs, D: drive TEMP test, purposeful-failure proofs, and 5 clean full runs._
