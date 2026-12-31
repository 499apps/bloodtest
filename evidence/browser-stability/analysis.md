# Windows Browser Test Stability Analysis (Part 1)

This note records the exact evidence from both historical Windows CI browser failures and the fixes applied in `fix/windows-browser-stability`.

## 1. Run `53008910428`, attempt 1 — `Blood (windows-latest N2 1/3)`
- **Failing test**: `tests/ui-ux.test.mjs:639` (`UI/UX & WCAG AA audit on live bloodtest ui --demo dashboard`).
- **Observed error**: `Failed network requests: [ 'net::ERR_NO_BUFFER_SPACE' ]`. All 9 UI assertions, console error checks, and uncaught exception checks passed.
- **Can the exact cause be proven?**: **No.** The original log cannot prove which URL failed or why, because:
  1. Chrome was launched with `stdio: "ignore"`, hiding all browser stderr/stdout.
  2. `Network.loadingFailed` recorded only `msg.params.errorText` without tracking the request URL (`Network.requestWillBeSent`) or open OS TCP connection count.
- **What we fixed here**:
  - Replaced `getFreePort()` TOCTOU port selection with `--remote-debugging-port=0` and reading the real port from `<userDataDir>/DevToolsActivePort` (`tests/cdp-helper.mjs`).
  - Added hermetic Chromium flags (`--disable-background-networking`, `--disable-component-update`, `--disable-sync`, `--metrics-recording-only`, `--no-proxy-server`, `--disable-default-apps`, `--mute-audio`) so fresh CI profiles do not open unrelated background sockets.
  - Captured Chrome stderr/stdout, exit code, exit signal, and startup time (`startMs`, `dapMs`).
  - Tracked in-flight requests and logged the failing URL, HTTP method, resource type, in-flight request count, and OS open TCP connection count (`netstat -ano -p tcp` on Windows; `ss -tan`/`netstat -an` on Unix) on every `Network.loadingFailed`.
  - Awaited Chrome and `bloodtest ui` server process exit in `finally` blocks between tests.
  - Note: `packages/cli/bt_cli_web.blood` currently uses a single non-blocking `std.sys.Net.send` call in `send_all`, which will be replaced with a proper `send_from` loop + backoff in Part 2 (Gate 0c, N6). Part 1 intentionally does not modify `packages/`.

## 2. Run `53011813083`, attempt 1 — `Blood (windows-latest)`
- **Failing test**: `tests/gate0b-reliability.test.mjs:162` (`N1: health never scores incomplete checks across all 4 areas, failure modes, and UI`).
- **Observed error**: `Timed out waiting for http://127.0.0.1:51923/json/version` (10s timeout in `waitForHttp`), while the 3 subsequent `withCdp` calls in the same run (`Fix 1`, `Round 2 Fix 2`, `Round 2 Fix 3`) succeeded.
- **Can the exact cause be proven?**: **No.** The original log cannot distinguish between:
  1. Port `51923` TOCTOU collision after `getFreePort()` closed the probe socket and before Chrome bound it,
  2. An early Chrome process exit/crash, or
  3. Cold-start taking longer than 10s while running in parallel with `tests/security-r2.test.mjs` and `tests/cve-feed.test.mjs`,
  because `withCdp` spawned Chrome with `stdio: "ignore"` and did not check for early exit or record start times.
- **What we fixed here**:
  - Eliminated the `getFreePort()` race via `--remote-debugging-port=0` + `DevToolsActivePort`.
  - Added early-exit detection while waiting for `DevToolsActivePort` so crashes fail immediately with exit code, signal, stderr, elapsed time, and open TCP count.
  - Kept the existing 10s startup timeout unchanged (will only increase if recorded CI start times prove it is needed).
  - Moved `tests/gate0b-reliability.test.mjs` into `--sequential` in `.github/workflows/ci.yml` (`windows-main` and `linux-macos`) and moved both browser suites into `--sequential` in `scripts/test-all.ps1` so browser tests run alone and never contend with other heavy suites.

## 3. Policies Preserved
- No tests skipped or removed.
- No assertions weakened or errors ignored.
- No automatic retries or reruns added.
- No changes to `packages/`.
