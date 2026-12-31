# Contributing to BloodTest

Thank you for helping build a 100% open-source, zero-telemetry endpoint security suite in Blood.

## Prerequisites

- **Blood `0.0.28`** (matches `toolchain` in `workspace.blood`)
- **Windows:** Clang 16+, `lld-link.exe` (`winget install LLVM.LLVM`), Visual Studio Build Tools (C++ workload), Windows 10/11 SDK
  - Note: on Blood `0.0.28`, if your checkout sits on a different drive than `%LOCALAPPDATA%\blood\cache` (e.g., `E:` vs `C:`), build to a same-volume path (`blood build bt_cli.main -o "$env:TEMP\bloodtest.exe"`) and copy to `target\bloodtest.exe`.
- **Linux:** glibc 2.27+, Clang 16+
- **macOS:** macOS 15+ Apple Silicon, Xcode Command Line Tools

Clone with LF line endings and no symlinks on Windows:

```sh
git clone -c core.autocrlf=false -c core.eol=lf -c core.symlinks=false https://github.com/499apps/bloodtest.git
```

## Engineering Rules

1. **Least Privilege (`caps: []`)**: Detection engines, type packages, and parsers must declare `caps: []` in `package.blood`. Put OS integrations behind `service` traits in `packages/platform-api`.
2. **Use `std.SecureMap` for Untrusted Keys**: Never store untrusted file paths, domain names, URLs, or binary identifiers in an unseeded `Map` or `Set`.
3. **Never Commit Live Malware**: Use synthetic byte fixtures or construct EICAR test strings dynamically at runtime in tests so contributor workstations and CI runners do not quarantine the repository.
4. **Pure Blood Conventions**:
   - Line comments `//` and `///` only (`/* */` is a syntax error).
   - `let` is mutable by default (do not write `let mut`).
   - Explicit `pub` / `priv` visibility on all items and `pub struct` fields.
   - LF line endings on all `.blood` files.
   - Prefer deterministic `provide { std.sys.MemFs }` tests and property tests (`std.Tape`) over live host mutations.
5. **Documentation Rule**:
   - A change is not finished until its docs are updated in the same pull request.
   - For each change to a command, option, status, message, exit code, limit, default, screen, build step, or CI step, check: `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `docs/`, `browser-guard/README.md`, `site/public/` (including the privacy page), the CLI help text (`packages/cli/bt_cli.blood`), and the screenshots (`docs/assets/` and `site/public/screenshots/`).
   - Describe only what works today. Mark other items `Experimental` or `Planned`.
   - Each pull request lists the docs changed. If none changed, it says why.
6. **Pre-PR Verification Gate**:
   - **Windows (all checks in one command):**
     ```powershell
     pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/test-all.ps1
     ```
     This runs `blood load .`, `blood check`, `blood lint`, `blood test --all-reaching`, builds all 4 binaries (`bloodtest.exe`, `bloodtest-daemon.exe`, `bloodtest-feedbuild.exe`, and test-only `bloodtest-test-harness.exe`, which is never packaged), runs `tests/docs-sync.test.mjs`, `tests/security-r2.test.mjs`, `tests/cve-feed.test.mjs`, and `tests/backend.test.mjs` in parallel, runs `tests/safety-r1.test.mjs`, `tests/gate0b-reliability.test.mjs`, and `tests/ui-ux.test.mjs` sequentially, and runs `tests/gate0b-n2-race.test.mjs` (8 processes × 50 rounds).
   - **Linux / macOS:**
     ```sh
     blood load . && blood check && blood lint && blood test --all-reaching
     blood build bt_cli.main -o target/bloodtest
     blood build bt_daemon.main -o target/bloodtest-daemon
     blood build bt_feedbuild.main -o target/bloodtest-feedbuild
     blood build bt_cli.harness.main -o target/bloodtest-test-harness
     BLOODTEST_BIN="$PWD/target/bloodtest" \
     BLOODTEST_DAEMON_BIN="$PWD/target/bloodtest-daemon" \
     BLOODTEST_FEEDBUILD_BIN="$PWD/target/bloodtest-feedbuild" \
     BLOODTEST_HARNESS_BIN="$PWD/target/bloodtest-test-harness" \
     BLOODTEST_N2_ROUNDS=50 \
     node scripts/run-node-tests-parallel.mjs \
       tests/docs-sync.test.mjs \
       tests/safety-r1.test.mjs \
       tests/gate0b-n2-race.test.mjs \
       tests/security-r2.test.mjs \
       tests/cve-feed.test.mjs \
       tests/backend.test.mjs \
       --sequential tests/gate0b-reliability.test.mjs tests/ui-ux.test.mjs
     ```
7. **CI Jobs & Required `CI Gate` Check (`.github/workflows/ci.yml`)**:
   - `Blood (ubuntu-latest)` (6 min timeout): full Blood load/check/lint/test, builds all 4 binaries, runs all 8 Node suites (`docs-sync`, `safety-r1`, `gate0b-n2-race` 50 rounds, `security-r2`, `cve-feed`, `backend` in parallel; `gate0b-reliability` & `ui-ux` sequential).
   - `Blood (macos-15)` (10 min timeout): same full pipeline on macOS arm64.
   - `Blood (windows-latest)` (10 min timeout): load/check/lint, builds all 4 binaries, runs `docs-sync`, `security-r2`, `cve-feed`, `backend` in parallel and `gate0b-reliability` sequentially.
   - `Blood (windows-latest N2 1/3)` (8 min timeout, `D:\` temp SSD): builds CLI, runs 17 N2 rounds + `tests/ui-ux.test.mjs` alone.
   - `Blood (windows-latest N2 2/3)` (8 min timeout, `D:\` temp SSD): builds CLI + daemon, runs 17 N2 rounds + `tests/safety-r1.test.mjs` alone.
   - `Blood (windows-latest N2 3/3)` (8 min timeout, `D:\` temp SSD): builds CLI, runs `blood test --all-reaching` + 16 N2 rounds (total: 50 rounds across shards).
   - **`CI Gate`** (5 min timeout, `if: always()`): required check on `main` branch protection. It fails if any job group fails, is cancelled, or is skipped.
   - Concurrency: newer commits cancel older runs on the same PR branch. Runs on `main` each get a unique concurrency group and are never cancelled.
8. **Pull Request Workflow**:
   - Start a new branch from `main` and open a **draft pull request** (do not push directly to `main`).
   - Fill out the **`## Docs updated`** section in `.github/pull_request_template.md`.
   - Wait for `CI Gate` to pass and for maintainer review before merging. Report any CI rerun (which job failed, why, and what the first log said).
9. **Platform Parity**: Keep CI green across Windows x64, Linux x64, and macOS arm64.
