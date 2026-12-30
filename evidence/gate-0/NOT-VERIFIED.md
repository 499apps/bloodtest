# Gate 0 — NOT VERIFIED Items

Per Section 7 of the BloodTest v1.0 brief, everything that was not or could not be verified at Gate 0 is listed explicitly here:

1. **GitHub Actions CI (`ci.yml`) and 2-hour Feed Workflow (`intel-feed.yml`) — BLOCKED BY REPO SETTING:**
   - `gh api repos/499apps/bloodtest/actions/permissions` returned `{"enabled":false,"sha_pinning_required":false}` (raw proof in `evidence/gate-0/before/f12-actions-permissions.json`).
   - Because enabling Actions and adding secrets require user/admin action, **Linux x64 and macOS arm64 builds/tests have NOT been executed in CI yet**.
2. **Stable Feed Signing Key (`BLOODTEST_FEED_SEED_HEX`):**
   - Secret is not yet configured on `499apps/bloodtest`. `.github/workflows/intel-feed.yml` now fails closed when the secret is missing (no ephemeral random keys published).
3. **Live Cloudflare Website (`https://bloodtest.499apps.com/`):**
   - Prepared honest corrections are committed in `site/public/index.html` and `site/public/privacy/index.html` and tested locally with WCAG 2.1 AA (`evidence/gate-0/ui-ux.txt`), **NOT deployed yet** pending explicit user approval at Gate 0 (per Section 9).
4. **Live Non-Demo Host Screenshot:**
   - Omitted from the public repo because capturing the real local PC tabs would expose personal machine ports/apps/paths. Demo-mode screenshots (`docs/assets/01-dashboard.png`–`04-outdated-apps-cves.png`) remain synthetic and zero-PII. A clean Windows 11 VM screenshot will be captured in Phase 1 (Gate 1).
5. **Authenticode Signed Microsoft Binary Live Refusal Test:**
   - `may_carry_authenticode` + stdin-piped `Get-AuthenticodeSignature` is implemented in `packages/cli/bt_cli_scan.blood`, and protected system path refusal is unit-tested (`bt_quarantine_tests.blood`). A live quarantine attempt against a real signed Microsoft file was not run on the developer host to avoid copying/touching OS binaries outside a disposable VM.
6. **Phases 1–5 Requirements (Out of Scope for Gate 0):**
   - R3 Windows installer / portable ZIP / clean Win11 < 3 min checkup / `docs/SIGNING.md` / `winget` manifest.
   - R4 bundled real-time feed + 10,000-file clean Windows corpus FP test + 25×3 app advisory comparison + `licenses/FEEDS.csv`.
   - R5 "Fix it for me" engine + undo journal (requires disposable Windows VM).
   - R6 Browser Guard CI WASM build, full-page stop screen, multi-signal fake-support detector, ≥ 200 scam / ≥ 1,000 benign held-out test set.
   - R7 continuous Download/Startup watcher (5s & 8h runs).
   - R8 shareable private HTML/PDF report & Dana Helper view.
   - R9 full `docs/PROOF.md`, CI-enforced `CLAIMS.md`, SBOM, checksums, provenance.
   - R10 5 alternative name checks & launch drafts.
7. **Lint Advice (Non-Blocking):**
   - `blood lint` reported 1 style advice (`lint[swappable_str_params]` on `bt_webui.http_response_with_headers`, saved verbatim in `evidence/gate-0/blood-check-lint.txt`). Zero errors, zero compiler warnings.
