# BloodTest v1.0 Roadmap

**Promise:** *"A 5-minute security checkup for your family's PC. Private and free."*
BloodTest works **beside Microsoft Defender**. It does not replace it.

Status legend: **Works** · **Experimental** · **Planned**

| Phase | Scope | Status | Gate / Proof |
|---|---|---|---|
| **Phase 0: Truth & Safety** | Reproduce F1–F13, split `bt_cli.blood`, unified DPAPI key service (`bt_keys`), crash-safe verified quarantine (R1), locked localhost dashboard (R2), honest docs/README/installers, prepared site correction, fail-closed `intel-feed.yml` | **Works (merged to `main`)** | `evidence/gate-0/` |
| **Gate 0b & Pre-0c Hardening** | PR #1 (N1–N5 reliability), PR #2 (sharded Windows N2 CI speed & required `CI Gate`), PR #3 (`original_not_removed` / `UnremovedBackupIndex` / Win32 `GetLongPathNameW` / sharing-violation retry vs permission-denied), PR #4 (Windows CDP browser test stability), PR #6 (standing docs rule, doc sync, `tests/docs-sync.test.mjs`), PR #7 (CI split, macOS CDP pipe fix, exact-fingerprint `Plan` skip) | **Works (merged to `main`)** | `evidence/gate-0b/`, `evidence/ci-speed/`, `evidence/browser-stability/`, `evidence/docs-sync/`, `evidence/ci-incremental/` |
| **Gate 0c: Server, Feed & Versions (N6–N8)** | N6 resilient UI server (`send_all`, `503` busy reply), N7 V2 13-column `.btfeed` / gzip `.btfeed.gz` (64 MiB cap; unknown well-formed source tags accepted as `unknown`) + per-source merge + `REVIEWED_REMOVALS` + full CIRCL history + `cvelistV5` cursor + per-pubkey `--state-file` + pinned `BLOODTEST_FEED_PUBKEY_HEX` + stale/future warnings (CLI & dashboard), N8 full-part version matching + range bounds + NVD preservation & `firefox-esr`-only split + Chrome/empty/text hygiene + exact-version pruning + Git `.windows.N` + exact Windows app names + verified baseline CVEs (`docs/BASELINE-CVES.md`) + `Could not compare` (exit `3`) | **Works (merged to `main` in PR #5 `a73d120`)** | `evidence/gate-0c/` |
| **Gate 0d: Speed (N9–N10)** | Fixed `PR5-R4-2` canonical signing test, N9 bounded 16 MiB single-pass Aho-Corasick pattern matcher (distinctive anchors, per-state pruning, overflow fallback stripping & `remaining` guard — slower above ~2,000 unrelated rules, `10,000`-case parity oracle exercising both caps + CI perf gate), N10 Base64-encoded grouped posture+proxy registry read (fail-closed duplicates), startup-only feed DB load (verified on live 38,182-advisory feed), per-area coalescing checkup cache (`POST /api/refresh`, `checked_at`), progressive dashboard sections with 503 retry & `"Not checked"` error handling, honest `"several times a day"` feed cadence wording | **In review (Draft PR)** | `evidence/gate-0d/` |
| **Phase 1: The Checkup** | Windows installer + portable ZIP (R3), `docs/SIGNING.md`, unsubmitted `winget` manifest, bundled signed feed + opt-out updater + license audit (`licenses/FEEDS.csv`) + version-matching tests (R4), first 3 plain-language fixes with undo (R5), "Check my PC" first-run UX | **Planned** | Stop — user tries on clean Win11 |
| **Phase 2: Fix & Share** | All 8 R5 fixes (apply → verify → undo → verify in disposable Win VM) + private HTML/PDF report with PII stripping & Dana Helper view (R8) | **Planned** | `evidence/gate-2/` |
| **Phase 3: Scam Guard** | CI-built `bloodtest_guard.wasm`, "Not protected" when missing, full-page stop screen, multi-signal fake-support detector, "Is this a scam?", minimal permissions, remove auto cookie click, unsubmitted store kits (R6) | **Planned** | Held-out ≥ 200 scam / ≥ 1,000 benign (< 0.5% FP) |
| **Phase 4: Watch** | Long-running per-user Download watch & Startup watch with Windows change notifications, On/Paused/Off/Broken state within 60s, max 1 non-urgent notification/day (R7) | **Planned** | EICAR < 5s; 8h < 1% CPU & < 150 MB RAM |
| **Phase 5: Release Candidate** | `docs/PROOF.md`, CI-enforced `CLAIMS.md`, checksums/SBOM/provenance, external audit scope (R9), 5 name options + launch drafts (R10) | **Planned** | Stop — user decides on release |

## Paused / Experimental (Not Part of v1.0)
- `packages/vpn-wireguard`, `packages/engine-exploit`, `packages/engine-bruteforce`, `packages/policy` (**Experimental / Paused**)
- `drivers/` Windows WDK / Linux eBPF LSM / macOS EndpointSecurity scaffolds (**Experimental / Paused**)
- Independent security audit & replacing pre-alpha `std.crypto` with audited native crypto backends.
