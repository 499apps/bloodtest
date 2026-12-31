# Gate 0 — NOT VERIFIED Items

Per Section 7 of the BloodTest v1.0 brief, everything that was not or could not be verified at Gate 0 is listed explicitly here:

1. **First Rolling Signed Feed Publish (`intel-feed.yml`):**
   - `BLOODTEST_FEED_SEED_HEX` secret is configured on `499apps/bloodtest`. The first scheduled/manual `intel-feed.yml` run to publish `intel-feed-latest` and its matching Ed25519 public key (`community.btfeed.pub`) will run after PR #1 merges into `main`.
2. **Live Non-Demo Host Screenshot:**
   - Omitted from the public repo because capturing the real local PC tabs would expose personal machine ports/apps/paths. Demo-mode screenshots (`docs/assets/01-dashboard.png`–`04-outdated-apps-cves.png`) remain synthetic and zero-PII. A clean Windows 11 VM screenshot will be captured in Phase 1 (Gate 1).
3. **Authenticode Signed Microsoft Binary Live Refusal Test:**
   - `may_carry_authenticode` + stdin-piped `Get-AuthenticodeSignature` is implemented in `packages/cli/bt_cli_scan.blood`, and protected system path refusal is unit-tested (`bt_quarantine_tests.blood`). A live quarantine attempt against a real signed Microsoft file was not run on the developer host to avoid copying/touching OS binaries outside a disposable VM.
4. **Phases 1–5 Requirements (Out of Scope for Gate 0):**
   - R3 Windows installer / portable ZIP / clean Win11 < 3 min checkup / `docs/SIGNING.md` / `winget` manifest.
   - R4 bundled real-time feed + 10,000-file clean Windows corpus FP test + 25×3 app advisory comparison + `licenses/FEEDS.csv`.
   - R5 "Fix it for me" engine + undo journal (requires disposable Windows VM).
   - R6 Browser Guard CI WASM build, full-page stop screen, multi-signal fake-support detector, ≥ 200 scam / ≥ 1,000 benign held-out test set.
   - R7 continuous Download/Startup watcher (5s & 8h runs).
   - R8 shareable private HTML/PDF report & Dana Helper view.
   - R9 full `docs/PROOF.md`, CI-enforced `CLAIMS.md`, SBOM, checksums, provenance.
   - R10 5 alternative name checks & launch drafts.
5. **Lint Advice (Non-Blocking):**
   - `blood lint` reported 1 style advice (`lint[swappable_str_params]` on `bt_webui.http_response_with_headers`, saved verbatim in `evidence/gate-0/blood-check-lint.txt`). Zero errors, zero compiler warnings.
