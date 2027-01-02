# BloodTest v1.0 Engineering & Release Plan

**Promise for version 1.0:**

> A 5-minute security checkup for your family's PC. Private and free.

BloodTest works **beside Microsoft Defender**. It does not replace it, and must never say or suggest that it does.

**Priority Order (when two goals conflict):**
1. Do no harm to the user's PC
2. Honest claims
3. Clarity (6th–8th grade reading level on user-facing screens)
4. Detection quality (low false alarms first)
5. Speed and memory efficiency
6. Number of features

**Personas:**
- **Dana (45, family helper):** Wants a trustworthy checkup, clear remediation steps, and a private report she can review.
- **Lou (72, parent):** Uses email, banking, and video calls. Needs plain words, calm feedback, and scam protection without scary jargon.
- **Sam (developer):** Evaluates the Blood source code, tests, proof files, and supply chain before trusting or sharing it.

---

## Requirement Traceability Matrix (R1–R10)

| Req | Title | Phase | Swarm Lane | Owned File Areas | Primary Tests & Proof Criteria |
|---|---|---|---|---|---|
| **R1** | Never lose a user's file | **0** | Safety | `packages/key-service`, `packages/quarantine`, `packages/daemon`, `packages/cli/bt_cli_scan.blood`, `packages/cli/bt_cli_quarantine.blood` | `bt_keys_tests.blood`, `bt_quarantine_tests.blood`, `bt_daemon_tests.blood`, `tests/safety-r1.test.mjs`: 1,000 random files round-trip byte-for-byte via CLI & daemon; kill/crash at every step keeps original or restorable copy; DPAPI key protection + legacy migration; default-off + protected system path & signed Microsoft binary refusal. |
| **R2** | Lock the local dashboard | **0** | Dashboard | `packages/webui`, `packages/cli/bt_cli_web.blood` | `bt_webui_tests.blood`, `bt_cli_tests.blood`, `tests/security-r2.test.mjs`: wrong `Host` → 403, DNS rebinding → 403, missing token → 401, cross-site `POST` → 403, `GET /api/scan` → 405, 16 KB+ header → 431, 3 silent TCP clients do not stall server (timeout ≤ 2s). |
| **R3** | One download that works | **1** | Release | `installers/`, `.github/workflows/`, `docs/SIGNING.md` | Windows installer + portable ZIP, auto-open dashboard, close stops server, normal-user install, uninstall preserves quarantine with prompt, prepared `winget` manifest (unsubmitted), `docs/SIGNING.md`. Proof: clean Win11 download-to-result < 3 min. |
| **R4** | Useful detection from first launch | **1** | Intel | `packages/threat-intel`, `packages/engine-vuln`, `packages/intel-builder`, `scripts/fetch-cve-feed.mjs`, `licenses/FEEDS.csv` | Green 3-OS CI, stable pinned feed signing key (fail closed if secret missing), key rotation support, bundled feed + opt-out updater disclosing IP, keep last-good feed + 7-day stale warning, feed license audit, 4-part / `24.09` vs `24.9` / beta version tests, "No known threats found" wording. Proof: 0 false positives on 10,000+ clean Windows files; 25×3 app advisory comparison. |
| **R5** | "Fix it for me", with undo | **1** (fixes 1–3), **2** (all 8) | Fixes + Dashboard | `packages/fixes/` (new), `packages/cli/bt_cli_collectors.blood`, `packages/webui` | 3 plain lines per finding (found / why / change), technical details behind "Details", journal before change, verify after, Undo button, explicit non-undoable notice on `winget` upgrades, no one-click fix-all. Proof: apply → verify → undo → verify in disposable Windows VM for all 8 fixes + UAC cancel + GPO-locked setting. |
| **R6** | Scam Guard for parents | **3** | Browser | `browser-guard/`, `packages/wasm-guard`, `packages/engine-scam`, `packages/engine-web` | Build `bloodtest_guard.wasm` in CI & commit/package; missing WASM shows "Not protected" (never "clean"); full-page stop screen with 2-click bypass; multi-signal fake-support detection; "Is this a scam?" checker; minimal permissions (`browser-guard/PERMISSIONS.md`); remove auto cookie-banner click; unsubmitted Chrome/Edge/Firefox store kits. Proof: ≥ 200 scam texts + ≥ 1,000 normal pages/messages, held-out catch rate & < 0.5% FP rate. |
| **R7** | Honest background protection | **4** | Safety | `packages/daemon`, `packages/key-service`, `packages/platform-api` | Long-running per-user agent watching Downloads, Desktop (recursive), and startup items via Windows change notifications; handles partial writes, renames, locks, large files, sleep/wake, full disk; max 1 non-urgent notification/day; honest On/Paused/Off/Broken state within 60s; named "Download watch" & "Startup watch". Proof: EICAR in Downloads subfolder < 5s; 8h run < 1% avg CPU & < 150 MB RAM. |
| **R8** | A report worth sharing | **2** | Dashboard + Release | `packages/webui`, `packages/cli/bt_cli_format.blood`, report exporter | One-page HTML/PDF report (before/after score, fixed, remaining), strips username/hostname/IP/paths/serials by default, preview before save, Helper view for Dana, "Not checked" on failed checks (unknown never raises score). Proof: automated planted-PII scan finds 0 leaks. |
| **R9** | Proof that Sam can check | **0** (honest cleanup), **5** (full) | Release | `docs/PROOF.md`, `CLAIMS.md`, `docs/ROADMAP.md`, `docs/ARCHITECTURE.md`, `README.md`, `site/` | Reproducible 1-command proof doc, CI-enforced `CLAIMS.md` table, truthful `Works / Experimental / Planned` docs (27 packages), checksums + SBOM + build provenance, Blood/crypto pre-alpha warning before enabling quarantine, external security review scope doc. |
| **R10** | Name and launch kit | **5** | Release | `docs/LAUNCH.md`, `docs/NAMES.md`, single product-name config | 5 alternative names with web/GitHub/domain conflict check (no rename performed), single config value for name, draft-only Blood post, Show HN post, 60s demo script, hard-question FAQ. |

---

## Paused / Experimental Modules (Not Part of v1.0 Promise)

Kept in the repository for future research, removed from the main README feature table and website claims:
- `packages/vpn-wireguard` (BYO-WireGuard config auditor — `Experimental / Paused`)
- `packages/engine-exploit` (not wired to shipped binaries — `Experimental / Paused`)
- `packages/engine-bruteforce` (not wired to shipped binaries — `Experimental / Paused`)
- `packages/policy` (not wired to shipped binaries — `Experimental / Paused`)
- `drivers/` (Windows WDK, Linux eBPF LSM, macOS EndpointSecurity scaffolds — `Experimental / Paused`)

---

## Phase Gates & Evidence

Every gate produces `evidence/gate-N/` containing:
- `manifest.json`: commit hash, UTC date, OS/Windows build, PC vs VM, exact commands, proof file paths.
- Raw verbatim command/test output (not summaries).
- Real-app screenshots (zero PII, not demo mode unless clearly noted).
- `NOT-VERIFIED.md`: honest list of everything not or not yet verified.

| Phase | Deliverables | Gate Requirement | Approval Checkpoint |
|---|---|---|---|
| **Phase 0: Truth & Safety** | R1, R2, `bt_cli.blood` split, F1–F13 diagnosis & honest README/docs/installer cleanup, prepared `site/public/` correction, fail-closed `intel-feed.yml` | F1–F4 before & after proof; 1,000-file & crash-stage R1 tests; R2 hostile-client tests; zero untested claims in README/site; Draft PR opened | **Notify user**; request approval to deploy website fix, enable GitHub Actions, and set `BLOODTEST_FEED_SEED_HEX` |
| **Gate 0b: Reliability (N1–N5 + Round 1 & Round 2 Fixes)** | N1 honest collector statuses + partial-settings blocking + D10 missing-value table + locale-independent collectors + shared single-check `"Not checked"` formatters, N2 locked key service + key ID, N3 safe non-overwriting restore + pre-delete check + unreadable-vault reporting, N4 resilient scan + exit codes `0/1/2/3`, N5 shared canonical + fail-closed quarantine guard; Round 2: strict Windows CI exit-code enforcement + safe 8.3 short-name caching & canonical protected roots + Home-profile scoring (Strict-only checks `"Optional, not scored"`) + partial-area findings (`"Not fully checked"`) + vault exit code `3` & single `"could not read"` reporting | Before & after proof in `evidence/gate-0b/`; `tests/gate0b-reliability.test.mjs` (12/12) + `tests/safety-r1.test.mjs` (4/4); all 3 OS CI green with **`0` `not ok` lines** on `09277ae` ([run 52902181127](https://github.com/499apps/bloodtest/actions/runs/52902181127)); Fix 1a red run proof: [52897094513](https://github.com/499apps/bloodtest/actions/runs/52897094513) | **Merged in PR #1** (followed by PR #2 CI speed, PR #3 quarantine hardening, PR #4 Windows browser stability, and PR #6 standing docs rule) |
| **Gate 0c: Server, Feed & Versions (N6–N8)** | N6 resilient HTTP server (`send_from` loop + backoff + `503 Retry-After` + resilient `accept`), N7 stateful feed memory + per-source merge + `unusable_fresh_records` + `REVIEWED_REMOVALS` + daily/upgrade full CIRCL history (all pages, fail-closed on gaps) + `cvelistV5` cursor continuation + file-first `gh api -i` release check + per-pubkey `--state-file` + read-only `feed verify` warning + damaged-state rejection + 7-day stale & future-dated warnings + dashboard `#feed-warn` banner + 30s curl / 45s outer `FEED_DOWNLOAD_TIMEOUT_NS` + gzip `.btfeed.gz` (64 MiB cap, verify before use) + pinned `BLOODTEST_FEED_PUBKEY_HEX`, N8 full-part SemVer 2.0.0 + Git `.windows.N` + V2 13-column start+end+sources ranges (12-col/V1 readable; unknown well-formed source tags accepted as `unknown`, damaged col 13 rejected) + Chrome `version == lessThan` & empty-range drop + CVE.org text ranges + NVD ranges never narrowed/dropped (`firefox-esr`-only branch split without NVD, disagreeing rows kept & counted, `reconcile_empty_reverted`) + exact-version pruning + exact alias matching + `"Could not compare"` + verified `docs/BASELINE-CVES.md` | Before & after proof in `evidence/gate-0c/`; live feed fixture & official multi-branch CVE JSON copies in `tests/fixtures/`; 100× release-check proof; 10× Windows `tests/gate0c-ui.test.mjs` proof; real merged feed + routine update + 0-lost NVD-range proof; `tests/gate0c-reliability.test.mjs` + `tests/gate0c-ui.test.mjs` + `tests/docs-sync.test.mjs` pass | **Merged in PR #5 (`a73d120`)** |
| **Gate 0d: Speed (N9–N10)** | Fixed `PR5-R4-2` canonical signing test, N9 single-pass Aho-Corasick pattern scan (`scan_bytes_naive` oracle, 8-byte distinctive anchors avoiding `00`/`FF`/`20`/`90`, per-state pruning & early exit, 16 MiB `AC_MAX_DFA_STATES` / `AC_MAX_OUT_ENTRIES` caps with stripped overflow fallback — slower above ~2,000 unrelated rules), N10 grouped Base64-encoded posture+proxy registry read (duplicate IDs fail closed, stop at `PROXY_*`, parsed `sc.exe` fallback), startup-only feed DB load (real 38,182-advisory feed benchmarked on Windows), per-area `std.sync.Mutex` coalescing checkup cache (`POST /api/refresh`, `?refresh=1`, `checked_at`, `cache_generation`), progressive dashboard sections with 503 `Retry-After` retry (max 3), `"Not checked"` + `"Try again"`, non-destructive failed refresh, honest `"several times a day"` feed cadence wording, documented `BLOODTEST_TRACE_CMDS=1` | Before & after median/range (≥ 5 runs) in `evidence/gate-0d/` (incl. R1/R2 before/after & real-feed startup); 10,000-case parity test exercising both AC caps; 1,000 patterns on 16 MB < 1s; ≤ 15 processes/refresh & 0 duplicates; CI perf gate (`tests/gate0d-speed.test.mjs` + `tests/gate0d-ui.test.mjs`) | **Merged in PR #8 (`f810282`)** |
| **Brief 3 — Stage 1: Design** | 3 distinct directions (incl. "The Drop"), Welcome/Checkup/Result/Area in Light & Dark, Nano Banana concept art (Prompts 1–3), working `three@0.187.0` 3D prototype with state sliders in `design/`, `design/stage1-review.html` + short demo video, `licenses/ART.md` | Only `design/`, `licenses/`, and docs changed; zero product code changes; measured JS & asset sizes; CI Gate green | **STOP — User chooses direction** |
| **Brief 3 — Stage 2: Build** | U1–U4, U7–U10 wired to real data and failure states, strict `script-src 'self'` CSP, fixed asset allowlist, sidecar/embedded assets, state↔text parity tests | All 3-OS tests pass (`0` `not ok`); screenshots in `evidence/ui/`; WebGL-off & no-external-request tests pass | Continue on passing proof |
| **Brief 3 — Stage 3: Finish** | U5, U6, prepared website (not deployed), final art, perf tuning, Independent Tester cycles (Lou/Dana/Sam ≥ 8/10) + 5-person human script | Full `evidence/ui/` matrix (Light/Dark, `1024×640`, `1440×900`, `1920×1080`, 200% zoom), budgets measured, `NOT-VERIFIED.md` | **STOP — User tries it on PC** |
| **Phase 1: The Checkup** | R3 installer + portable ZIP, R4 bundled/signed feed + version matching, R5 fixes 1–3 (first-run UX delivered by Brief 3) | Clean Win11 install → check → fix 1 → undo (< 3 min); Tester Cycle 1 | **STOP — User tries it** |
| **Phase 2: Fix & Share** | All 8 R5 fixes + R8 private report & Helper view | All 8 fixes pass apply → verify → undo → verify in disposable Win VM; 0 PII leaks | Continue on passing proof |
| **Phase 3: Scam Guard** | R6 WASM in CI, full-page stop screen, fake-support detector, "Is this a scam?", store drafts | Held-out ≥ 200 scam / ≥ 1,000 benign test set meets < 0.5% FP target | Continue on passing proof |
| **Phase 4: Watch** | R7 Download watch & Startup watch agent | EICAR in Downloads subfolder < 5s; 8h run < 1% avg CPU & < 150 MB RAM | Continue on passing proof |
| **Phase 5: Release Candidate** | R9 (`PROOF.md`, `CLAIMS.md`, SBOM, checksums, provenance), R10 name & launch kit | Fresh clone + fresh install pass everything; Tester cycles all ≥ 7/10 | **STOP — User decides on release** |

---

## Brief 2 — Reliability & Speed Hardening (N1–N10)

Added after independent audit of PR #1 (`56578c4`). Completed **before Phase 1 starts**.

| ID | Title | Gate | Swarm Lane | Owned File Areas | Primary Acceptance Test |
|---|---|---|---|---|---|
| **N1** | Never score checks that did not run | **0b** | Checkup | `packages/engine-hardening`, `packages/cli/bt_cli_collectors.blood`, `packages/cli/bt_cli.blood`, `packages/cli/bt_cli_format.blood`, `packages/cli/bt_cli_web.blood`, `packages/webui` | Force each collector to fail and time out one at a time; macOS/Linux `health` gives no score; dashboard shows "Not checked" + "Try again". |
| **N2** | Two scans must never create two vault keys | **0b** | Vault | `packages/key-service/bt_keys.blood`, `packages/key-service/package.blood` | 8 concurrent processes × 50 rounds on empty vault (with test delay); every file restores byte-for-byte with matching `key_id` (real Windows DPAPI in CI). |
| **N3** | Make quarantine and restore safe | **0b** | Vault | `packages/quarantine/bt_quarantine.blood`, `packages/cli/bt_cli_quarantine.blood`, `packages/webui`, `tests/safety-r1.test.mjs` | Name-taken refuses overwrite; crash at restore stages 1–3; file changed before delete preserved; damaged `.btqm` & orphan `.btq` listed under `needs_attention`; kill test polls `blobs/`. |
| **N4** | Finish the scan and report what was skipped | **0b** | Scanner | `packages/cli/bt_cli_scan.blood`, `packages/daemon/bt_daemon.blood`, `packages/cli/bt_cli.blood`, `packages/webui` | Locked subfolder + 70 MB file + harmless threat still finds threat and lists skipped items; missing dir exits `2`; exit codes `0/1/2/3`. |
| **N5** | Protect Microsoft and Windows files in every program | **0b** | Vault + Scanner | `packages/key-service/bt_guard.blood`, `packages/quarantine`, `packages/cli/bt_cli_scan.blood`, `packages/daemon/bt_daemon.blood` | Single shared guard used by CLI and daemon; relative path, symlink, 8.3 name, mixed case, sig timeout (`CouldNotTell`), copied MS-signed binary on Windows CI. |
| **N6** | Keep the dashboard server running | **0c** | Checkup | `packages/cli/bt_cli_web.blood` | Slow reader gets ≥ 5 MB intact (hash checked); 1,000 dropped connections leave server healthy; `503` when full. |
| **N7** | Give the threat feed a memory | **0c** | Feed | `scripts/fetch-cve-feed.mjs`, `packages/cli/bt_cli_feed.blood`, `.github/workflows/intel-feed.yml` | Keeps missing entries, removes withdrawn ones, refuses publish on source failure or >10% drop, refuses older feed version, 7-day stale warning, 30s+ download timeout. |
| **N8** | Compare full version numbers | **0c** | Feed | `packages/engine-vuln/bt_vuln.blood`, `scripts/fetch-cve-feed.mjs` | ≥ 40 real version pairs (2/3/4/5 parts, pre-release, `<` vs `<=`) match in app & script; exact app-name match; unknown → "Could not compare". |
| **N9** | Search all threat patterns in one pass | **0d** | Scanner | `packages/engine-signatures/bt_sigs.blood` | 10,000 random parity cases vs old matcher; 1,000 patterns on 16 MB < 1s; built-in only ≤ 10% slower. |
| **N10** | Run the checkup once and share results | **0d** | Checkup | `packages/cli/bt_cli_collectors.blood`, `packages/cli/bt_cli_web.blood`, `packages/webui` | ≤ 15 processes per refresh on Windows CI, no duplicate command, ≤ 50% wall time, timestamped cache, progressive sections. |

---

## Brief 3 — 3D Interface & Experience (U1–U10)

Delivers the Phase 1 first-run UX and replaces the engineering-heavy dashboard with a calm, plain-language checkup centered on **"The Drop"**. Priority order when goals conflict: **honest results → clarity → access for everyone → speed → beauty**.

| ID | Screen / Capability | Stage | Owner (Swarm Lane) | Owned File Areas | Primary Acceptance Test |
|---|---|---|---|---|---|
| **U1** | Welcome ("Let's check your PC.", "Check my PC", honest privacy note) | 1 (design), 2 (build) | Design + Interface | `design/`, `packages/webui/` | First screen has no menu, score, or jargon; privacy line matches every default-on feature; usable in < 1s before 3D loads. |
| **U2** | Real-time Checkup progress (4 objects fill liquid as real checks finish) | 1 (design), 2 (build) | 3D + Interface | `design/`, `packages/webui/`, 3D scene module | Zero fake progress/delay; liquid = checked areas/4; failed area turns frosted with plain reason; final color appears only at end. |
| **U3** | Result summary (score beside drop, 1-sentence summary, top 3 cards, collapsed "Show everything") | 1 (design), 2 (build) | Design + Interface | `design/`, `packages/webui/` | Incomplete drop never shows teal or score; zero-issue copy says "We found nothing that needs your attention" (never "safe"). |
| **U4** | Area pages (Settings, Open doors, Starts with Windows, Apps; < 500 ms camera move) | 1 (design), 2 (build) | 3D + Interface | `design/`, `packages/webui/`, 3D scene module | Clicking object or button moves camera < 500 ms and moves focus to heading; technical codes live behind "Details". |
| **U5** | One problem detail window (3 plain lines, manual steps until R5, ripple only on verified fix) | 3 | Interface + 3D | `packages/webui/`, 3D scene module | No dead "Fix" button before R5; hostile app name inserted as text (never HTML); ripple only after verified fix. |
| **U6** | Quarantine frosted glass jar ("Put back" / "Keep locked", honest crypto note, unreadable state) | 3 | Design + Interface | `design/`, `packages/webui/` | Unreadable vault never shows an empty jar; equal-weight Put back / Keep locked buttons; pre-alpha crypto notice visible. |
| **U7** | Two views (Simple default, Expert tables/codes with compact drop; remembered locally) | 2 | Interface | `packages/webui/` | Single switch remembered on this PC; both views consume identical API state and never disagree. |
| **U8** | Look & feel (Light default + Dark following OS, Segoe UI, ≥ 17px body, ≥ 44px targets, no sound) | 1 (design), 2 (build) | Design + Interface | `design/`, `packages/webui/` | Every text token passes WCAG 2.2 AA (`≥ 4.5:1`) in Light & Dark; no "real-time" wording; 150–500 ms calm motion; zero web fonts. |
| **U9** | Real-time 3D (`three@0.187.0`, procedural glass drop & 4 objects, strict CSP `script-src 'self'`, fallbacks, budgets) | 1 (prototype), 2–3 (integrate & tune) | 3D + Server | `design/prototype-drop/`, `packages/webui/`, `packages/cli/bt_cli_web.blood` | Single canvas; zero inline scripts / `unsafe-eval` / `blob:` / external URLs; fixed asset allowlist; 0 idle/hidden draws; WebGL-off fallback renders cleanly; JS ≤ 1 MB / total ≤ 3 MB budgets measured. |
| **U10** | Accessibility (WCAG 2.2 AA, `aria-hidden` canvas, real HTML buttons, reduced motion, high contrast, 200% zoom) | 2 | Interface + Tester | `packages/webui/`, `tests/ui-ux.test.mjs`, `evidence/ui/` | Full keyboard flow with WebGL off; state↔text matrix test covers every mix of checked/partly/not checked/attention/action; zero cutoff at 200% zoom and `1024×640`. |

**Independent Tester (Brief 3 Section 9):** After Stages 2 & 3, a fresh agent (without seeing the brief) tests as Lou (72), Dana (45), and Sam (developer), scoring first 5 seconds, clarity, calm, beauty, trust, and speed (1–10) plus whether the 3D helps understanding or is only decoration. Target: all scores ≥ 8/10 (escalate after 3 cycles). A 1-page script for testing with 5 real people accompanies Stage 3.

---

## Independent Tester Protocol (Section 8)

Each cycle uses a fresh agent given only the installer and: *"Check whether this PC is safe and fix one problem."* It evaluates Dana's workflow, Lou's workflow, hostile website attack, and hostile file attack, scoring 1–10 with evidence and listing the 5 worst problems. Repeat until all scores ≥ 7 and zero data-loss or misleading faults remain (escalate after 3 cycles if unresolved). A 1-page script for testing with 10 non-technical humans will be authored before v1.0 release.

## Governance (Section 9)

- All development happens on working branches with Draft PRs (never direct pushes to `main`).
- Never deploy the website, merge to `main`, create secrets, submit to stores/`winget`, spend money, or contact external parties without explicit user approval.
- Never download or run live malware. Never disable Defender or SmartScreen.
- Every push to the public repo is scanned for PII, secrets, and legacy trademark strings beforehand.
