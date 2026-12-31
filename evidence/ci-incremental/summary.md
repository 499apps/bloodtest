# CI Split & Exact-Fingerprint Incremental Skip Evidence (PR #7)

- **Branch:** `ci/incremental-and-split` (branched from `origin/main` `8451e4aae43ff82c6fa8165a1d4199eccb25f866`)
- **Draft PR:** https://github.com/499apps/bloodtest/pull/7
- **App code changes (`packages/`):** **None** (`git diff origin/main -- packages/` is empty)
- **Tests removed, shortened, or weakened:** **None** (+5 new guard tests added in `tests/ci-incremental.test.mjs`)

## 1. Timing Comparison: Before vs After

All wall-clock totals are measured strictly from GitHub Actions `updatedAt - createdAt` (which includes runner queue/scheduling latency between `Plan`, matrix jobs, and `CI Gate`).

| Metric / Job | Baseline (`53041407986`, PR #5) | Baseline (`53037508156`, `main`) | After — Proof 1 (`53046043356`) | After — Proof 4 (`53047799075`) | After — Proof 5 (`53048418552`) | Cached Docs-only — Proof 2 (`53046591982`) | Cached Revert (`53048214866`) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Total wall (`updatedAt - createdAt`)** | **209s** | — | **189s** | **166s** | **161s** | **108s** | **86s** |
| **Target** | — | — | ≤ 135s (`2:15`) | ≤ 135s (`2:15`) | ≤ 135s (`2:15`) | ≤ 105s (`1:45`) | ≤ 105s (`1:45`) |
| **Slowest individual job** | **202s** (Win main) | **192s** (Win main) | **134s** (Gate 0b 1/2) | **126s** (Win Core) | **127s** (Gate 0b 2/2) | **84s** (Linux) | **75s** (Linux) |
| `Plan` | — | — | 15s | 7s | 13s | 5s | 7s |
| `Blood (ubuntu-latest)` | 86s | 74s | 78s | 73s | 76s | 84s | 75s |
| `Blood (macos-15) Blood Tests` | *(186s combined)* | *(182s combined)* | 78s | 54s | 45s | skipped | skipped |
| `Blood (macos-15) Node Tests` | *(186s combined)* | *(182s combined)* | 78s | 99s | 65s | skipped | skipped |
| `Blood (windows-latest) Core` | *(202s main)* | *(192s main)* | 100s | 126s | 120s | skipped | skipped |
| `Blood (windows-latest) Gate 0b Part 1/2` | *(in Win main)* | *(in Win main)* | 134s | 88s | 101s | skipped | skipped |
| `Blood (windows-latest) Gate 0b Part 2/2` | *(in Win main)* | *(in Win main)* | 122s | 110s | 127s | skipped | skipped |
| `Blood (windows-latest) N2 1/3 (UI/UX)` | *(N2 1/3)* | 97s | 91s | 73s | 84s | skipped | skipped |
| `Blood (windows-latest) N2 2/3 (R1 Safety)` | *(N2 2/3)* | 118s | 108s | 84s | 105s | skipped | skipped |
| `Blood (windows-latest) N2 3/3 (N2)` | 124s | 118s | 83s | 79s | 97s | skipped | skipped |
| `CI Gate` | — | 3s | 7s | 6s | 8s | 5s | 5s |

### Honest Target Assessment
- **Full run target (`≤ 2:15` / `135s`):** **Missed on wall-clock total** (`161s–189s` including `Plan` `7s–15s`, `CI Gate` `6s–8s`, and GitHub runner startup/scheduling gaps of `~13s–25s`), **down from `209s` (`-20s` to `-48s`)**. Individual slowest job execution time **met** the target in all 3 full runs (`126s`, `127s`, `134s` vs old `202s`, `-34%` to `-38%`).
- **Docs-only target (`≤ 1:45` / `105s`):** **Met on cached revert (`86s`)**, **missed by `3s` on Proof 2 (`108s`)** due to `Blood (ubuntu-latest)` taking `84s` + runner startup/queue gap before `CI Gate`.

## 2. Proven macOS `tests/ui-ux.test.mjs` Delay Root Cause & Fix

- **Before (`macos-ui-ux-before.txt`, run [`53044755546`](https://github.com/499apps/bloodtest/actions/runs/53044755546)):**
  - All 3 tests finished by `21:59:37.764Z` (`test.after`, `resources=[]`), yet Node stayed open until `22:00:31.937Z` (`beforeExit`) — a **54.2s** hang (`61.82s` total file time).
  - `darwin ps` showed two orphaned Chrome grandchildren (`PPID=1`): `chrome_crashpad_handler` and `GoogleUpdater`, keeping Node's inherited `stdout`/`stderr` pipes open after Chrome leader exit (`exitCode=0`).
- **Fix (`tests/cdp-helper.mjs`):**
  - Launch Chrome with `--disable-crash-reporter` and `detached: process.platform !== "win32"`.
  - Send `SIGTERM`/`SIGKILL` to the POSIX process group (`-proc.pid`) and explicitly destroy `proc.stdout`/`proc.stderr` streams in `closeProcPipes(proc)` after exit.
- **After (`macos-ui-ux-after.txt`, run [`53046043356`](https://github.com/499apps/bloodtest/actions/runs/53046043356)):**
  - `tests/ui-ux.test.mjs` dropped from **`61.82s` → `9.35s`** (**`-52.47s`**).
  - `Blood (macos-15) Node Tests` dropped from **`162s` (Push #1) → `78s` (Proof 1) / `65s` (Proof 5)**.

## 3. All 6 Required Live CI Proofs

1. **Proof 1 — Full run on a code/CI change:** [`53046043356`](https://github.com/499apps/bloodtest/actions/runs/53046043356) (`a563aff`) — 10/10 jobs passed, `189s` wall time (slowest job `134s`), saved exact Windows and macOS pass markers.
2. **Proof 2 — Docs-only push after passing run:** [`53046591982`](https://github.com/499apps/bloodtest/actions/runs/53046591982) (`a658a91`, touched `CONTRIBUTING.md`, `docs/DECISIONS.md`, `docs/ROADMAP.md`) — passed in `108s`, skipped ALL Windows & macOS jobs (`skipped: already passed in run https://github.com/499apps/bloodtest/actions/runs/53046043356`); Linux ran in full (`84s`). Second cached run on revert `4b07a3a`: [`53048214866`](https://github.com/499apps/bloodtest/actions/runs/53048214866) passed in **`86s`**.
3. **Proof 3 — Failing Windows test, then docs-only push (most important proof):**
   - **3a (failing Windows test):** [`53046903922`](https://github.com/499apps/bloodtest/actions/runs/53046903922) (`2320a99`, temporary Windows-only failure in `N4`) — `Blood (windows-latest) Gate 0b Part 1/2` failed, macOS passed (saved marker), `CI Gate` withheld the Windows pass marker and **FAILED**.
   - **3b (docs-only push on top of 3a):** [`53047304318`](https://github.com/499apps/bloodtest/actions/runs/53047304318) (`958a44d`, added temporary `evidence/ci-incremental/proof3-docs-bump.md`) — macOS skipped (marker from `53046903922`), **ALL 6 Windows jobs RAN AGAIN** (not skipped), `Gate 0b Part 1/2` failed again, `CI Gate` **still FAILED**.
   - Both temporary commits were reverted cleanly in `6fc4084` (zero trace left in final tree).
4. **Proof 4 — New unknown file at repo root:** [`53047799075`](https://github.com/499apps/bloodtest/actions/runs/53047799075) (`239ad3b`, added temporary `ci-unknown-file-proof.txt`) — ALL 10 jobs ran (Linux, Windows, macOS all `ran`, none skipped), `CI Gate` passed in `166s` (slowest job `126s`). Temp file removed in `4b07a3a`.
5. **Proof 5 — Label `full-ci`:** [`53048418552`](https://github.com/499apps/bloodtest/actions/runs/53048418552) (`4b07a3a` with `full-ci` label applied via `gh pr edit`) — `Plan` logged `force_full=true (PR has full-ci label)`, skipped cache restore, ALL 10 jobs ran despite existing cached markers from `53046043356`, `CI Gate` passed in `161s` (slowest job `127s`). Label removed afterward.
6. **Proof 6 — Exact test counts before (`53037508156`, `main`) vs after (`53046043356`, Proof 1):**

| OS | Suite | Before (`53037508156`) | After (`53046043356`) | Missing | `not ok` |
| --- | --- | --- | --- | --- | --- |
| **Ubuntu** | Blood unit & fuzz | 101/101 | 101/101 | 0 | 0 |
| **Ubuntu** | Node suites | 46 (8 files: 6+2+4+4+1+3+23+3) | **51** (9 files: +5 `ci-incremental`) | 0 | 0 |
| **macOS** | Blood unit & fuzz | 101/101 | 101/101 | 0 | 0 |
| **macOS** | Node suites | 46 (8 files) | **51** (9 files: +5 `ci-incremental`) | 0 | 0 |
| **Windows** | Blood unit & fuzz | 101/101 (N2 3/3) | 101/101 (Core) | 0 | 0 |
| **Windows** | Core Node suites | 13 (`docs-sync` 6, `cve-feed` 2, `backend` 4, `security-r2` 1) | **18** (+5 `ci-incremental`) | 0 | 0 |
| **Windows** | `gate0b-reliability` | 23 (22 pass, 1 skip) | **23** (Part 1: 12 [11 pass, 1 skip] + Part 2: 11 [11 pass]) | 0 | 0 |
| **Windows** | `ui-ux` / `safety-r1` | 3 / 4 | 3 / 4 | 0 | 0 |
| **Windows** | `gate0b-n2-race` | 50 rounds (17+17+16) | **50 rounds** (16+16+18) | 0 | 0 |

## 4. CI Reruns & Intermediate Runs

- **Manual `gh run rerun` calls:** **0** (none).
- **Push #1 failure (`53044755546`, `245912c`):** `Blood (windows-latest) Core` failed in `60s` due to typo `Step_Time` instead of `Step-Time` on `build bt_feedbuild.main` (`CI Gate` properly withheld the Windows marker and failed). Fixed in Push #2 (`1297a97`, run `53045366795`, 10/10 green, `174s`).
- **Concurrency-cancelled intermediate run (`53047764821`, `6fc4084`):** cancelled automatically by PR concurrency when Proof 4 (`239ad3b`) pushed immediately after reverting Proof 3a/3b.
