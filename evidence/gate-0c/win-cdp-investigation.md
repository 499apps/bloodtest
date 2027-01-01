# Windows CI `PR5-Fix6` `/json/list` Abort Investigation

- **Failing CI run:** `53054488046` (job `Blood (windows-latest) N2 3/3 (Gate 0c)` on commit `25c30eb`)
- **Observed CI failure:** Chrome wrote `DevToolsActivePort` (port `60670`), then `/json/list` did not answer for 30 s (`This operation was aborted`). `TIME_WAIT` count at that moment was `1,015`. `N6c` (1,000 dropped connections) and 13 `N2` rounds ran earlier in the same job.
- **Root-cause verdict:** **NOT PROVEN / NOT REPRODUCED LOCALLY.**

## Local Controlled Experiment (Windows x64)

Raw measurements saved in `evidence/gate-0c/win-cdp-experiment-raw.json` (executed `2027-01-01T09:02:28.812Z`).

| Arm | Sequence | Pass | `TIME_WAIT` range (pre-test) | Chrome `ready` ms (min–max) | `dap` ms (min–max) | Total test ms (min–max) |
|---|---|---:|---:|---:|---:|---:|
| **A** | `tests/gate0c-ui.test.mjs` alone (10×) | **10/10** | 2,695–2,851 | 406–452 ms | 281–338 ms | 1,071–1,783 ms |
| **B** | `N6c` (1,000 dropped conns) → `tests/gate0c-ui.test.mjs` (10×) | **10/10** | 3,832–11,835 | 403–455 ms | 282–341 ms | 1,122–1,282 ms |
| **C** | `N2` (13 rounds) → `N6c` → `tests/gate0c-ui.test.mjs` (5×) | **5/5** | 2,564–11,834 | 417–476 ms | 282–334 ms | 1,168–1,276 ms |

## Observations & Honest Conclusion

- Even with **`TIME_WAIT=11,844`** (>11× the `1,015` recorded on the failing CI runner), Chrome on this local Windows machine answered `/json/list` in **403–476 ms** on every single one of 25 runs (`failedRequests=0`).
- Therefore, we **cannot prove** that `N6c` or the preceding `N2` rounds caused the Windows CI runner hang in run `53054488046`.

## Mitigation Applied

Because the cause could not be proven locally, per review instructions:
1. Extracted the dashboard stale-feed browser check (step 5 of `PR5-Fix6`) out of `tests/gate0c-reliability.test.mjs` into standalone **`tests/gate0c-ui.test.mjs`**.
2. Kept non-browser checks (steps 1–4) in `PR5-Fix6` inside `tests/gate0c-reliability.test.mjs` (still on `Blood (windows-latest) N2 3/3 (Gate 0c)`).
3. Moved `tests/gate0c-ui.test.mjs` to **`Blood (windows-latest) Core`**, isolated away from BOTH `N6c` and `N2`, using already-built `target\bloodtest.exe` and `target\bloodtest-feedbuild.exe` (keeping total CI time near baseline).
4. Wired `tests/gate0c-ui.test.mjs` into Linux (`--sequential`), macOS (`--sequential`), and `scripts/test-all.ps1` (`--sequential`), enforced by `tests/ci-incremental.test.mjs`.
5. No timeout was raised, no retry was added, and no assertion was weakened or skipped.
6. Windows CI 10× consecutive proof recorded in `evidence/gate-0c/win-gate0c-ui-10x.txt`.
