# BloodTest Engineering Decisions & Fault Audit

Baseline commit audited: `4d64dd4` (`main`), audited on `2026-12-30`.

---

## 1. Independent Reproduction of Reviewer Faults (F1–F13)

| # | Fault | Verdict | Raw Evidence / Notes |
|---|---|---|---|
| **F1** | Daemon quarantine loses files permanently (ephemeral random key never saved; zero-key fallback on RNG failure) | **CONFIRMED** | Reproduced live in `evidence/gate-0/before/f1-f3-f4-repro.txt`. Daemon quarantined `user_script_note.txt` (68 B), removed original, wrote no `vault.key`, CLI `quarantine restore` failed with exit code `2`. |
| **F2** | Daemon test passes fixed key `[0x55u8; 32]` and never restores file | **CONFIRMED** | Verified in `packages/daemon/bt_daemon_tests.blood:10-30` (saved in `evidence/gate-0/before/f2-f11-evidence.txt`). |
| **F3** | CLI stores vault key as plain 64-char hex inside `<vault_dir>/vault.key` beside encrypted blobs | **CONFIRMED** | Reproduced live in `evidence/gate-0/before/f1-f3-f4-repro.txt` (`vault.key exists=true len=64 is_64_plain_hex=true`). |
| **F4** | Local Web UI skips `Host`/`Origin`/token checks and accepts file paths via `GET /api/scan?p=` | **CONFIRMED** | Reproduced live in `evidence/gate-0/before/f1-f3-f4-repro.txt` (`GET /api/vulns` with `Host: evil-rebind.attacker.example`, `Origin: https://evil.example`, no token returned `HTTP/1.1 200 OK` with full vulnerability JSON). |
| **F5** | README claimed "5 real-time shields"; `bt_daemon.blood` hardcoded `shields=5` and only implemented `--once` on a flat folder | **CONFIRMED** | Verified at `packages/daemon/bt_daemon.blood:151` and `README.md:61`. |
| **F6** | Background daemon installers broken / dangerous (Windows runs daemon with no args; macOS runs `version`; Linux runs `--once --quarantine` on `/home`) | **CONFIRMED** | Verified in `installers/windows/install-service.ps1:20`, `installers/macos/com.499apps.bloodtestd.plist:8-11`, and `installers/linux/bloodtestd.service:7`. |
| **F7** | `bt_exploit`, `bt_bruteforce`, `bt_policy` not called by shipped CLI/daemon | **CONFIRMED** | Verified via workspace grep; only declared in `deps`. Moved to `Experimental / Paused` status (code preserved). |
| **F8** | Built-in anti-malware signatures detect only EICAR plus basic `bt_inspect` heuristics | **CONFIRMED** | Verified in `packages/engine-signatures/bt_sigs.blood` and `packages/engine-inspect/bt_inspect.blood`. |
| **F9** | Built-in CVE database has only 11 advisories; user must supply `--feed` and `--pubkey` manually | **CONFIRMED** | Verified in `packages/engine-vuln/bt_vuln.blood`. Bundled feed & automatic opt-out updater scheduled for Phase 1 (R4). |
| **F10** | Built-in phishing web list contains only 4 `.invalid` test domains | **CONFIRMED** | Verified in `packages/engine-web/bt_web.blood`. Real licensed feed planned in Phase 1/3 (R4/R6). |
| **F11** | `bloodtest_guard.wasm` not tracked in git; JS fallback knows 2 `.invalid` domains and only sets a `"!"` badge | **CONFIRMED (with detail)** | `git ls-files browser-guard/wasm/` returned empty (evidence in `evidence/gate-0/before/f2-f11-evidence.txt`). An untracked local `browser-guard/wasm/bloodtest_guard.wasm` (70,625 B) exists in the working folder but is absent from git/CI. Badge-only behavior confirmed at `browser-guard/background.js:89`. Full fix in Phase 3 (R6). |
| **F12** | CI badge & 2-hour feed have 0 runs and no releases; missing secret generates ephemeral random key | **CONFIRMED (root cause found)** | `gh api repos/499apps/bloodtest/actions/permissions` returned `{"enabled":false,"sha_pinning_required":false}` (`evidence/gate-0/before/f12-actions-permissions.json`). GitHub Actions is disabled at the repo setting level (cannot be changed without user/admin approval). Also updated `intel-feed.yml` in Phase 0 to fail closed if `BLOODTEST_FEED_SEED_HEX` is missing. |
| **F13** | `docs/ROADMAP.md` claimed "All phases Done"; `docs/ARCHITECTURE.md` said 12 packages vs 26 in `workspace.blood`; kernel drivers are scaffolds | **CONFIRMED** | Verified directly in both files and `workspace.blood` (now 27 packages after adding `packages/key-service`). |

---

## 2. Phase 0 Architecture Decisions

### D1. Unified Key Service (`packages/key-service`, `bt_keys`) — R1
- **Decision:** Introduce a dedicated workspace package `packages/key-service` (`bt_keys`) shared by both `bt_cli` and `bt_daemon`. Delete all ad-hoc key creation/fallback code from both binaries.
- **Windows Protection:** Wrap the 32-byte master vault key using Windows DPAPI (`System.Security.Cryptography.ProtectedData`, `CurrentUser` scope, entropy `"BloodTestVaultKeyV1"`). Key material is piped exclusively over **stdin** to `powershell.exe -NoProfile -NonInteractive` (never via command-line arguments or temp files).
- **Durability & Fail-Closed:** Write protected keys using `std.sys.Fs.write_durable(..., std.os.SyncMode.Stable)`, immediately read back and unprotect, verify byte-for-byte match, and reject all-zero keys. Never fall back to a zero key under any circumstance.
- **Non-Windows Fallback:** Store encoded key at `vault.key.v2` via `write_durable(..., Stable)` with `chmod 600`. (Note: native OS Keychain / Secret Service integration can layer on top later.)
- **Legacy Migration:** If plain-text `<vault_dir>/vault.key` exists without a protected key file, decode, validate non-zero, protect, durably write, read back & verify exact byte equality, and only then remove the legacy plain-text file.

### D2. Crash-Safe Quarantine Ordering & Guards — R1
- **Decision:** Keep `packages/quarantine` (`bt_quarantine`) at `caps: []` and enforce strict ordering inside `quarantine_file`:
  1. Reject all-zero key (`VaultError.ZeroKeyRejected`).
  2. Reject protected system paths (`VaultError.ProtectedSystemFile`).
  3. Read original file without following symlinks and compute SHA-256.
  4. Encrypt payload with ChaCha20-Poly1305 AEAD bound to record AAD.
  5. `write_durable` encrypted blob (`SyncMode.Stable`).
  6. `write_durable` metadata (`SyncMode.Stable`).
  7. Read back both files from disk, decrypt with the caller's key, verify SHA-256 matches original (`VaultError.VerifyFailed` on mismatch; original left untouched).
  8. Only then remove the original file.
- **Default-Off & Signed Microsoft Protection:** Quarantine requires explicit opt-in (`--yes` for non-interactive CLI/daemon, interactive per-file `y/n` prompt in terminal CLI). Windows Authenticode-signed Microsoft executables are checked before quarantine and refused.
- **Note on Pre-Alpha Crypto:** Blood `0.x` and `std.crypto` remain unaudited. This disclaimer is retained prominently in the README, docs, website, and quarantine confirmation prompt.

### D3. Local Dashboard Hardening & Non-Blocking Server — R2
- **Decision:** Keep `packages/webui` (`bt_webui`) at `caps: []` and move all request-security parsing/validation into pure testable helpers:
  - Strict `Host` allowlist: `127.0.0.1:<port>` or `localhost:<port>` (case-insensitive); all others return `403 Forbidden`.
  - Strict `Origin` validation when present (`http://127.0.0.1:<port>` or `http://localhost:<port>`); mismatches return `403 Forbidden`.
  - Random 32-byte (64-hex) session token generated on server startup (fail closed if RNG fails). First request `GET /?token=<tok>` issues `302 Found` → `/` with `Set-Cookie: bt_session=<tok>; HttpOnly; SameSite=Strict; Path=/`. Client JS strips `?token=` from the URL bar if ever present and reads CSRF token from `<meta name="bt-csrf">`.
  - Every mutating/path-accepting action (`/api/scan`) requires `POST`, valid `Origin`, valid session cookie, and matching `X-BloodTest-Token` header (`GET /api/scan` returns `405 Method Not Allowed`).
  - Header size capped at 16,384 bytes (`431 Request Header Fields Too Large`).
  - Concurrent connection handling using `std.tasks.PoolTasks` + bounded non-blocking read polling with a 2-second deadline so silent/slow TCP clients cannot stall the server.

### D4. Honest Claims & Website Update Gate — F5–F13
- **Decision:** Rewrite `README.md`, `docs/ROADMAP.md`, `docs/ARCHITECTURE.md`, and `installers/` immediately on the working branch using clear **`Works`**, **`Experimental`**, and **`Planned`** labels. Prepare the matching website corrections in `site/public/index.html` and `site/public/privacy/index.html` without deploying to Cloudflare until the user approves at Gate 0.

### D5. Splitting `packages/cli/bt_cli.blood`
- **Decision:** Split the 2,046-line `bt_cli.blood` into 7 focused files sharing `namespace bt_cli` (`bt_cli.blood`, `bt_cli_collectors.blood`, `bt_cli_format.blood`, `bt_cli_scan.blood`, `bt_cli_quarantine.blood`, `bt_cli_feed.blood`, `bt_cli_web.blood`) so swarm lanes can work without merge conflicts.

### D6. GitHub Actions Disabled (`F12`)
- **Decision:** Repository setting `actions/permissions.enabled` is `false`. Because enabling GitHub Actions is a repository write outside the working branch, we document it in `evidence/gate-0/NOT-VERIFIED.md` and ask the user to enable Actions and configure `BLOODTEST_FEED_SEED_HEX` at Gate 0. `intel-feed.yml` now fails closed if `BLOODTEST_FEED_SEED_HEX` is unset so no ephemeral signing keys are ever published.

---

## 3. Gate 0b Decisions (Brief 2 — N1–N5)

### D7. Exit Code Contract & Existing Callers Audit (N4)
- **Existing readers audited:**
  - `tests/backend.test.mjs`: expects `0` (clean scan/help/version/restore/purge), `1` (threat/malicious URL/scam found), `2` (wrong pubkey / error).
  - `tests/safety-r1.test.mjs`: expects `1` (threat detected in scan/daemon), `0` (restore success), `2` (daemon `--quarantine` without `--yes`).
  - `tests/cve-feed.test.mjs`: expects `2` (wrong pubkey / insecure URL).
- **Unified exit codes (all scan/audit/daemon commands):**
  - `0` — Clean and complete (0 threats, 0 skipped / all areas checked)
  - `1` — Threats, risks, or failed checks found (**wins over incomplete**)
  - `2` — Could not start, invalid args, missing root folder, fatal key/vault error, or restore refused
  - `3` — Incomplete (0 threats, but ≥ 1 item skipped or ≥ 1 main area not checked)

### D8. Single Shared Quarantine Guard (N5)
- **Decision:** Place the single canonical quarantine gate in `packages/key-service/bt_guard.blood` (`bt_keys.check_may_quarantine` and `bt_keys.safe_quarantine_file_stop_at`). Both `bt_cli` and `bt_daemon` call `bt_keys.safe_quarantine_file_stop_at` exclusively (enforced by static source test in `tests/gate0b-reliability.test.mjs`).
- **Resolution & Fail-Closed:** Resolve relative paths, `.`/`..`, and symlinks via `std.sys.Fs.resolve`; on Windows normalize 8.3 short paths (`~`) via Win32 `GetLongPathNameW`; refuse the entire Windows folder (`SystemRoot` / `WINDIR` / `:/windows/`). Signature verification has 3 verdicts (`SafeToQuarantine`, `Protected`, `CouldNotTell`); any timeout, spawn error, or missing sentinel returns `CouldNotTell` and refuses quarantine.

### D9. Cross-Process Vault Key Locking & Key ID (N2)
- **Decision:** Wrap every key load, create, and legacy plain-text migration in an exclusive OS file lock on `<vault_dir>/vault.key.lock` via `std.sys.Fs.lock(fd, std.os.FlockMode.Exclusive)`. Replace silent `Fs.exists` `IoError => false` catches with fail-closed `KeyError.IoError`. Persist new keys via temp file + durable sync + exclusive hard-link (`link_os`) or `CreateNew` fallback so an existing key can never be overwritten. Record a 16-hex `key_id` (`SHA-256("BloodTestKeyIdV1:" || key)[0..16]`) in `vault.key.id` and in new `.btqm` records (empty `key_id` stays readable for pre-Gate-0b vaults).
