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
| **F12** | CI badge & scheduled feed (originally configured `cron: "0 */2 * * *"`) had 0 runs and no releases; missing secret generated ephemeral random key | **CONFIRMED (root cause found)** | `gh api repos/499apps/bloodtest/actions/permissions` returned `{"enabled":false,"sha_pinning_required":false}` (`evidence/gate-0/before/f12-actions-permissions.json`). GitHub Actions is now enabled; `intel-feed.yml` fails closed if `BLOODTEST_FEED_SEED_HEX` is missing, and scheduled updates are described as **several times a day** because GitHub Actions cron may delay runs 7–9 hours apart. |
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
- **Update (merged state):** GitHub Actions and `BLOODTEST_FEED_SEED_HEX` are now enabled, `.github/workflows/ci.yml` runs across Ubuntu/macOS/Windows (with sharded Windows N2 jobs), and `CI Gate` is a required check on `main`.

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
  - `3` — Incomplete (0 threats, but ≥ 1 item skipped, ≥ 1 main area not checked, or ≥ 1 vault record needs attention in `quarantine list` / `quarantine restore --all`)

### D8. Single Shared Quarantine Guard (N5)
- **Decision:** Place the single canonical quarantine gate in `packages/key-service/bt_guard.blood` (`bt_keys.check_may_quarantine_cached` and `bt_keys.safe_quarantine_file_with_guard`, with `check_may_quarantine` / `safe_quarantine_file_stop_at` kept as single-file convenience wrappers for unit tests). Both `bt_cli` and `bt_daemon` call `bt_keys.safe_quarantine_file_with_guard` exclusively and obtain their `GuardCheck` only from `bt_keys.check_may_quarantine_cached` (enforced by static source checks in `tests/gate0b-reliability.test.mjs`).
- **Resolution & Fail-Closed:** Resolve relative paths, `.`/`..`, and symlinks via `std.sys.Fs.resolve`; on Windows normalize 8.3 short paths (`~`) via per-scan cached Win32 `GetLongPathNameW` (re-checking live `Fs.resolve` and `(dev, inode, inode_hi)` on both raw and remembered long paths); refuse the entire Windows folder (`SystemRoot` / `WINDIR` / `:/windows/`) and fail closed (`CouldNotTell`) if a set protected root cannot be resolved or accessed. Signature verification has 3 verdicts (`SafeToQuarantine`, `Protected`, `CouldNotTell`); any timeout, spawn error, or missing sentinel returns `CouldNotTell` and refuses quarantine.

### D9. Cross-Process Vault Key Locking & Key ID (N2)
- **Decision:** Wrap every key load, create, and legacy plain-text migration in an exclusive OS file lock on `<vault_dir>/vault.key.lock` via `std.sys.Fs.lock(fd, std.os.FlockMode.Exclusive)`. Replace silent `Fs.exists` `IoError => false` catches with fail-closed `KeyError.IoError`. Persist new keys via temp file + durable sync + exclusive hard-link (`link_os`) or `CreateNew` fallback so an existing key can never be overwritten. Record a 16-hex `key_id` (`SHA-256("BloodTestKeyIdV1:" || key)[0..16]`) in `vault.key.id` and in new `.btqm` records (empty `key_id` stays readable for pre-Gate-0b vaults).

### D10. Hardening Missing-Value Semantics (Gate 0b Fix 1)
- **Decision:** Distinguish unreadable (`CheckStatus.Unknown`, blocks score & grade) from confirmed-missing (`Pass`, `Fail`, or `NotApplicable`, never blocks score). `NotApplicable` checks are shown to the user and excluded from `possible`. If **any** check that counts toward the active profile (`HomeSafe` = 10 `home_safe_fix` checks; `Strict` = all 12) fails, is denied, times out, or is unparseable, the settings area is NOT `Checked` and emits no score or grade (while still listing partial reads and failures).

| Check ID | Registry Value | Missing Means | Microsoft Source |
|---|---|---|---|
| `WIN-FW-PRIV` | `StandardProfile\EnableFirewall` | **Pass** (Windows Firewall defaults On) | Microsoft Learn — *Windows Defender Firewall with Advanced Security* |
| `WIN-FW-PUB` | `PublicProfile\EnableFirewall` | **Pass** (Windows Firewall defaults On) | Microsoft Learn — *Windows Defender Firewall with Advanced Security* |
| `WIN-UAC` | `Policies\System\EnableLUA` | **Fail** (cannot confirm UAC active without value) | Microsoft Learn — *User Account Control Group Policy and registry key settings* |
| `WIN-AV-RT` | Defender `DisableRealtimeMonitoring` (Policy -> Local) -> `WinDefend` service | Check `WinDefend` numeric state (`4` = **Pass**, else **Fail**; service missing = **NotApplicable**; denied = **Unknown**) | Microsoft Learn — *ServiceControllerStatus Enum* |
| `WIN-SMBV1` | `LanmanServer\Parameters\SMB1` | **Pass** (SMBv1 disabled by default on Win10 1709+/Win11) | Microsoft Learn — *SMBv1 is not installed by default in Windows 10/11* |
| `WIN-RDP-OFF` | `Terminal Server\fDenyTSConnections` | **Pass** (RDP disabled by default when value unset) | Microsoft Learn — *Remote Desktop Services registry settings* |
| `WIN-RDP-NLA` | `RDP-Tcp\UserAuthentication` | **NotApplicable** (value absent when RDP stack unconfigured) | Microsoft Learn — *Configure Network Level Authentication for RDS* |
| `WIN-WDIGEST` | `WDigest\UseLogonCredential` | **Pass** (WDigest cleartext caching disabled by default since Win8.1/Server 2012 R2) | Microsoft Learn — *KB2871997 / WDigest Authentication* |
| `WIN-AUTORUN` | `Policies\Explorer\NoDriveTypeAutoRun` | **Pass** (modern Windows disables AutoRun for USB/removable drives by default) | Microsoft Learn — *Disable AutoRun in Windows (KB967715)* |
| `WIN-SECBOOT` | `SecureBoot\State\UEFISecureBootEnabled` | **NotApplicable** (absent on legacy BIOS / non-UEFI VMs) | Microsoft Learn — *Confirm-SecureBootUEFI / Secure Boot state key* |
| `WIN-LLMNR` | `Policies\...\DNSClient\EnableMulticast` | **Fail** (LLMNR multicast enabled by default unless policy disables it) | Microsoft Learn — *Turn off multicast name resolution* |
| `WIN-PS-LOG` | `Policies\...\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging` | **Fail** (Script Block Logging off by default unless enabled) | Microsoft Learn — *About Logging Windows (PowerShell)* |

### D11. Locale-Independent Windows Collectors Audit (Gate 0b Fix 3)
- **Audit of every Windows command parsed as text:**
  1. **`reg.exe` (posture, autoruns, installed apps, ADW proxy):** Previously matched English `"unable to find the specified registry key or value"`. Replaced with pure `.NET [Microsoft.Win32.Registry]` via `powershell.exe -NoProfile -NonInteractive`, emitting fixed ASCII records (`FOUND|`, `MISSING|`, `DENIED|`, `ERROR|`). Zero dependency on Windows display language or `PSModulePath`.
  2. **`sc.exe query WinDefend`:** Previously matched English `"RUNNING"`. Primary path now uses .NET `ServiceController.Status` integer (`4` = Running); fallback `sc.exe` parser (`parse_sc_query_running`) reads the numeric Win32 state code (`1..7`, `4` = Running) across localized labels (`STATE`/`ZUSTAND`/`ÉTAT`/`ESTADO`).
  3. **`netstat.exe -ano`:** Previously matched English `"listening"`. `parse_netstat_windows_checked` now identifies listening TCP sockets by their unspecified remote address (`0.0.0.0:0`, `[::]:0`, `*:*`) + numeric PID, and returns `Result.Err` (status `Failed`, never `0`) when non-empty output has zero understandable socket lines.
  4. **`schtasks.exe /query /fo csv /nh /v`:** Primary path now uses `Schedule.Service` COM (`$t.State -eq 1` = Disabled, `\`-prefixed path); `parse_schtasks_csv_checked` also hardened to skip translated headers (requiring `\`-prefixed `TaskName`) and EN/DE/FR/ES `Disabled`/`N/A` tokens, returning `Result.Err` on unparseable non-empty output.
  5. **Kernel drivers (`build_rootkit_json_with`):** Queries `reg.exe` for `REG_SZ`/`REG_EXPAND_SZ` tokens (type identifiers are never localized by Windows) and returns `Failed`/`TimedOut` on nonzero/timeout.
- **Note:** Real non-English Windows VMs were not available locally or on GitHub Actions; German/French/Spanish samples were tested via saved synthetic fixtures matching Windows localized formats (documented in `evidence/gate-0b/NOT-VERIFIED.md`).

### D12. Unreadable Vault & Record Contract (Gate 0b Fix 2 & Round 2 Fix 4)
- **Decision:** In `bt_quarantine.inspect_vault`, only `IoKind.NotFound` on the vault root, `meta/`, or `blobs/` means empty. Any other I/O error sets `readable = false` and `read_error = "The vault could not be read (...)"`. When one folder is readable and the other is not, `partial = true` surfaces readable items alongside an incomplete-listing warning. Failed blob existence checks emit `blob_unreadable` (`could_not_check_locked_file`), never `missing_blob`. Both `quarantine list` and `quarantine restore --all` exit **`2`** when `!readable` (or when any restore fails), **`3`** (incomplete) when any record needs attention, and **`0`** only when the vault is readable and all records are healthy. An unreadable `.btqm` record file (`IoError`) is reported **once** as `unreadable_record` (`"could not read"`, never `"damaged"`) and its matching `.btq` stem is suppressed from `orphan_blob` so a single unreadable record is never double-counted. In `quarantine restore --all`, valid `Quarantined` records are still restored even when another record needs attention (exiting `3` if all valid restores succeeded). The dashboard displays the error banner when `!readable` (never `"Vault is empty"`) and labels `unreadable_record` as `"could not read"`.

---

## 4. Pre-0c Hardening Decisions (PR #2, PR #3, PR #4)

- **Honest unremoved-file status & single-read vault index (PR #3):** When final removal fails after a verified backup is written (or the process crashes before removal), the record is persisted as `original_not_removed` and listed under `needs_attention` (exit code `3`). `UnremovedBackupIndex` loads `original_not_removed` records once per scan so deduplicating repeated threats does not re-read the whole vault per file. `quarantine list` checks original paths only for `original_not_removed` records, reporting `original_gone_backup_kept` (`"original no longer there, backup kept"`) or `original_presence_unknown` without auto-deleting backups.
- **Win32 long-path & lock vs permission separation (PR #3):** `bt_guard.blood` normalizes Windows 8.3 paths using cached Win32 `GetLongPathNameW`, retries only transient sharing/lock violations (Windows errors `32`/`33`, POSIX `WouldBlock`/`EBUSY`) for up to ~2.4 s (25 × 100 ms), classifies Windows error `5` as `permission_denied` with no retry, re-runs `verify_file_unchanged` before the `DeleteFileW` fallback, and explicitly reports post-removal metadata update failures as removed with backup safe.
- **Sharded CI, required `CI Gate`, and isolated Windows CDP browser tests (PR #2, PR #4):** Windows N2 (50 rounds) is split across 3 parallel shards (originally 17/17/16; updated to 16/16/18 in PR #7, then 19/18/13 with Gate 0c on shard 3 in PR #5) using `D:\` temp SSD when available; PR runs cancel older runs for the same PR branch while `main` runs get unique concurrency groups; `CI Gate` fails if any job group fails, is cancelled, or is skipped. Windows browser tests use `--remote-debugging-port=0` with `DevToolsActivePort`, record stderr/exit/startup timing, and run alone.

### D13. CI Job Splitting & Exact-Fingerprint Pass Markers (PR #7)
- **Decision:** Split the slowest Windows and macOS CI jobs without removing or weakening any test: `tests/gate0b-reliability.test.mjs` runs in 2 dedicated Windows jobs (`tests/gate0b-shards.mjs`: 12 + 11 tests, enforced statically by `tests/ci-incremental.test.mjs`), macOS splits into `Blood Tests` and `Node Tests`, Windows `blood test --all-reaching` and `tests/gate0c-ui.test.mjs` run in `Core` (isolating the Gate 0c dashboard CDP browser test away from `N6c` connection drops and `N2` shards), and Windows N2 shards run `19/18/13` (`50` rounds total, with non-browser `tests/gate0c-reliability.test.mjs` alone on shard 3). `tests/ci-incremental.test.mjs` also verifies every `tests/*.test.mjs` file runs on Linux, macOS, and Windows. On macOS, `tests/cdp-helper.mjs` launches Chrome detached with `--disable-crash-reporter`, kills the process group on teardown, and destroys inherited `stdout`/`stderr` pipes so orphaned helpers (`chrome_crashpad_handler`, `GoogleUpdater`) cannot hold Node open after tests complete.
- **Incremental Skip Policy:** Avoid changed-files-in-last-push diffs (can hide an earlier failure) and workflow-level `paths:` filters (can leave required checks waiting). Instead, `Plan` computes a SHA-256 fingerprint from `git ls-tree -r --full-tree HEAD` (default-include, excluding only the 9 reviewed docs/site/feed entries whose tests always run on Ubuntu Linux). Exact-key `actions/cache` pass markers (no `restore-keys`) are saved by `CI Gate` only when every job in a group passes. `push` to `main`, `workflow_dispatch`, PR label `full-ci`, any unknown file, or `Plan` failure always forces a full run.

## 5. Gate 0c Decisions (N6–N8 + PR #5 Review Fixes)

### D14. Verified Baseline CVEs, Reviewed Removals & Official Fixtures
- Every baseline CVE in `scripts/fetch-cve-feed.mjs` and `packages/engine-vuln/bt_vuln.blood` is checked against saved official records (`tests/fixtures/official-cves/`) by automated tests. See [docs/BASELINE-CVES.md](BASELINE-CVES.md). Never author CVE entries from memory.
- `REVIEWED_REMOVALS` explicitly strips known-bad historical entries (including the 7 wrong CVEs from the earlier live feed such as `CVE-2024-4181`/`adobe-acrobat`) even when present in `--prev-feed`. Routine updates replace **only** ranges from the same source(s) (plus unattributed `"legacy"` rows so lower corrected fixed versions such as `CVE-2024-11477` `24.07` still replace `24.9.0`). Fresh records yielding 0 usable ranges keep prior rows intact and increment `unusable_fresh_records`.

### D15. Full Affected Ranges, Exact Windows App Names & Git for Windows
- `.btfeed` V2 `[ADVISORIES]` rows carry 13 columns including `start_version`, `start_rule` (`any`, `gte`, `gt`), `end_version`, `end_rule` (`lt`, `lte`), and sorted comma-joined `sources` (known: `nvd`, `cve5`, `ghsa`, `osv`, `baseline`, `legacy`, `unknown`). Well-formed unknown source tags (`[A-Za-z0-9_.-]{1,32}`, column `<= 128` bytes) are accepted and mapped to `unknown` for forward compatibility; damaged column-13 syntax fails closed. V2 12-column and V1 9-column bundles remain readable. Chrome CVE.org `version == lessThan` parses as `"before X"` (`start_rule=any`), zero-match empty ranges are dropped (`empty_ranges_dropped`), CVE.org text ranges reuse `parseGhsaRangeString`, **NVD ranges are never narrowed or removed**, multi-branch splitting applies **only to `firefox-esr`** (Rule B only when NVD has no range for that CVE+product; disagreeing `"before X"` rows on all other apps stay untouched and count in `unclear_multi_branch_cves`; synthesized empty splits revert to original rows and count in `reconcile_empty_reverted`), and exact-version rows covered by another range are pruned (`exact_rows_pruned`) without merging disjoint versions. Adobe Classic vs Continuous track separation is not yet verified — Continuous warnings are kept rather than hidden. An installed version is flagged only when inside at least one affected branch range of a CVE.
- Parenthesized architecture/locale/edition/user tags (including all Firefox ISO language codes paired with arch, e.g. `(x64 de)`, `(x64 es-ES)`) and trailing OpenSSL `Light` modifiers are stripped identically in JS and Blood. `firefox-esr` is tracked as its own canonical product. Unrelated products (`Git LFS`, `Zoom Outlook Plugin`, `FileZilla Server`) stay unmatched.
- Git for Windows revision suffixes (`2.45.1.windows.1`) are stored as `win_rev`, not SemVer pre-release: `2.45.1.windows.1` compares equal to upstream `2.45.1` (fixed for `< 2.45.1`), while `.windows.1 < .windows.2` when both carry `.windows.<N>`. Unparseable tracked app versions emit `"Could not compare"` with exit code `3`.

### D16. Stateful Feed Pipeline, Per-Pubkey Anti-Downgrade, & Warnings
- `.github/workflows/intel-feed.yml` saves `gh api -i` output to a file before reading HTTP status (no SIGPIPE from `head -n 1`), downloads `community.btfeed.gz` (falling back to `.btfeed` with `--clobber` so an already-downloaded `community.meta.json` never aborts the fallback, covered by a behavioral fake-`gh` test in `tests/cve-feed.test.mjs`), verifies prior releases strictly against pinned repository variable `BLOODTEST_FEED_PUBKEY_HEX`, publishes both `.btfeed` and `gzip -9` `.btfeed.gz`, loads full per-app CIRCL history on top of the existing signed feed on first V1→V2 upgrade / daily refresh / `--refresh-apps`, advances `cvelistV5` delta cursor without silently dropping records, reads ALL CIRCL pages (failing closed if records are missing), and fails closed if any main source or retried single-CVE download fails.
- Both `bt_intel.decode_feed_bytes` and `scripts/fetch-cve-feed.mjs` decode gzip `.btfeed.gz` with a strict **64 MiB** unpacked size cap (`MAX_FEED_UNPACKED_BYTES`), verifying the Ed25519 signature before writing or loading. `feed sync` uses `--max-time 30`, `--max-filesize 67108864`, and outer `FEED_DOWNLOAD_TIMEOUT_NS` (45 s).
- Client `bloodtest-feed.state` tracks `<64-hex-pubkey>=<version>` per publisher key, rejects empty/damaged files with repair steps, warns without failing `feed verify` in read-only folders, and warns on stale (> 7 days) or future-dated (> 1 hour) feeds in CLI, JSON, and the dashboard (`#feed-warn`).
- Local dashboard returns `503 Service Unavailable` with `Retry-After: 1` when busy (N6).

## 6. Gate 0d Decisions (N9–N10 + `PR5-R4-2` Fix)

### D17. Single-Pass Aho-Corasick Pattern Matching (N9)
- `packages/engine-signatures/bt_sigs.blood` (`caps: []`) keeps `scan_bytes_naive` as a reference oracle and compiles pattern rule sets with `> 2` rules into a bounded-memory Aho-Corasick DFA (`AC_MAX_ANCHOR_LEN = 8`, `AC_MAX_DFA_STATES = 16384` = **16 MiB** max dense transition table, `AC_MAX_OUT_ENTRIES = 262144`).
- Round 1 review hardening (`PR8-R1-3`): distinctive anchor scoring heavily penalizes repeated single-byte runs (`0x00`, `0xFF`, `0x20`, `0x90`); scanning prunes matched and `max_offset`-expired rules per state with lazy compaction, checks one distinctive non-anchor byte before full verification, and exits early when `remaining == 0`. Rules exceeding `AC_MAX_DFA_STATES` or `AC_MAX_OUT_ENTRIES` (plus all-wildcard rules) overflow into `fallback_rules` with an exact 256-byte presence prefilter; scans get slower above about **2,000 unrelated rules** because the extra rules use this slower fallback check.
- Round 2 review fix (`PR8-R2-1`): before this fix, the earlier statement that "zero rules are ever skipped" was inaccurate when `AC_MAX_OUT_ENTRIES` overflowed, because stale fallback entries left in earlier `state_outs` slices still decremented `remaining` and could stop the scan early before checking remaining counted rules. `build_ac_with_limits` now strips every overflowed fallback rule from `state_outs`, and `scan_patterns_with_ac` pre-marks fallback rules `done` without decrementing `remaining` (while still executing the fallback check for them). Both `AC_MAX_DFA_STATES` and `AC_MAX_OUT_ENTRIES` overflow paths are now exercised directly in `PR8-R2-1` and the 10,000-case `parity-n9` test.
- `tests/fixtures/perf-baseline.json` records the Gate 0d baseline; `tests/gate0d-speed.test.mjs` enforces `< 1,000 ms`, `<= 2x` baseline, shared-anchor/repeated-byte speed (`41 ms` vs `3,190 ms` / `23,437 ms`), and `<= 16 MiB` DFA cap (`40.45 MB` peak WS vs `280.41 MB` for 20,000 patterns).

### D18. Shared Checkup Cache, Startup Feed Load, Base64 Posture Transport & Honest Dashboard Errors (N10)
- `run_ui_server` (`packages/cli/bt_cli_web.blood`) applies the verified `.btfeed` bundle **once at startup** (pre-building `sig_db`, `web_db`, `vuln_db`, and lightweight `FeedHealthMeta`) and never clones raw feed payloads per connection or re-parses per request. Measured on Windows with the live 38,182-advisory `community.btfeed.gz` (`950 KB` gz): median startup `170.4 ms`, ready RAM `42.82 MB`, peak RAM `58.14 MB` (`evidence/gate-0d/n10-real-feed.{json,txt}`).
- The Windows proxy registry read (`PROXY_*`) is folded into the grouped posture `.NET Registry` script (`build_windows_posture_ps`), reducing a full dashboard refresh from 11 commands (22 processes with `conhost.exe`) to **5 unique commands** (10 processes with `conhost.exe`), with zero duplicate commands. Every registry value is Base64-encoded (UTF-8), decoded strictly in Blood, parsed once per setting ID (duplicates fail closed as `Unknown`/`Failed`), and stopped immediately at `PROXY_*`. `sc.exe query WinDefend` fallback runs strictly from parsed records (`should_run_sc_fallback`, `sc_av_running: Option<bool>`).
- `CheckupCache` uses 6 independent `std.sync.Mutex` slots (never nested) plus a `std.sync.Atomic<u64>` generation counter so concurrent requests coalesce cleanly, `POST /api/refresh` (protected by localhost `Origin` + `X-BloodTest-Token`) and `?refresh=1` bump the generation to force fresh collection, and `invalidate_checkup_cache` gives future fix handlers a clean invalidation hook. `BLOODTEST_TRACE_CMDS=1` emits read-only `[bt-cmd]` labels to stderr.
- `/api/health` runs the 4 area lookups concurrently via `scope { fork ... }`. Every checkup JSON response includes `checked_at` (UTC RFC 3339) and `cache_generation`. The dashboard (`packages/webui/bt_webui.blood`) updates `#last-checked`, KPI cards, nav counts, and findings progressively guarded by `refreshSeq`, retries HTTP `503` up to 3 times honoring `Retry-After`, displays **"Not checked"** + **"Try again"** on persistent errors or malformed JSON across all 8 endpoints (never `0` or `"All clear"`), and preserves earlier results with an alert banner when `POST /api/refresh` fails.

### D19. Honest Feed Cadence Wording & `PR5-R4-2` Canonical Signing Fix
- `.github/workflows/intel-feed.yml` retains `cron: "0 */2 * * *"` as a best-effort trigger, but release notes and docs describe updates as **several times a day** (matching observed 7–9 hour GitHub Actions cron spacing).
- `tests/gate0c-reliability.test.mjs` (`PR5-R4-2`) signs the exact `bt_intel.canonical_signed_message` (omitting `pubkey:`), adds a valid-tag control (`"nvd"` passes exit `0`, `verified:true`, JS `sources === "nvd"`), and asserts exact errors (`unsupported_feed_format` in the app and `Damaged previous V2 feed source column` in the builder).

## 7. Brief 3 — 3D Interface & Experience (Stage 1 Design Decisions)

### D20. Three.js Pinned Version & Bundle Budget (U9)
- Pinned exact dependency: **`three@0.187.0`** (MIT license, released **`2026-10-30`**, > 60 days old at selection on `2027-01-01`). `0.188.0` was released `2026-12-21` (only 11 days old), so `0.187.0` is the newest version meeting the ≥ 14-day soak rule.
- Known-issues check: no direct security advisories or critical CVEs in `three@0.187.0`. Note functional changes in r187 (`PMREMGenerator` cube render targets, `CubeUVReflectionMapping` removed, `setViewport`/`setScissor` pixel-ratio behavior) — our procedural studio prototype uses current r187 APIs directly.
- Bundle size measurement (against **1 MB** uncompressed JS budget / **3 MB** total new-files budget):
  - **Minified JS (still uncompressed — not gzipped/brotli):** `design/prototype-drop/dist/app.bundle.min.js` = **`606,643` bytes (`592.4 KiB` / `0.607 MB`)** — **under** the 1 MB limit (42% headroom).
  - **Unminified JS (generated by `npm run build`, gitignored):** `design/prototype-drop/dist/app.bundle.js` = **`1,297,311` bytes (`1,266.9 KiB` / `1.297 MB`)** — **exceeds** the 1 MB limit by ~248 KB (due to Three.js readable source formatting/comments). Shipping the minified, uncompressed bundle meets the 1 MB budget cleanly without relying on HTTP compression.
  - **Total prototype runtime files (`index.html` 3,728 B + `styles.css` 6,499 B + `dist/app.bundle.min.js` 606,643 B + 10 fallback `.webp` stills 37,356 B):** **`654,226` bytes (`638.9 KiB` / `0.624 MiB`)** — well under the **3 MB** budget. Demo video: `156,083 B` (MP4) / `105,578 B` (WebM).

### D21. Static Asset Packaging in Blood `0.0.28` & Strict CSP (U9)
- Inspection of Blood `0.0.28` (`blood guide`, `blood guide ffi`, `blood guide traps`) confirms there is **no built-in `@embed` or `include_bytes!` directive**.
- Two viable Stage 2 delivery strategies for serving fixed allowlisted routes (e.g., `/assets/app.js`, `/assets/scene.js`, `/assets/app.css`, `/assets/fallbacks/*.webp`) under strict `Content-Security-Policy: default-src 'self'; script-src 'self'` (removing `'unsafe-inline'`; zero `unsafe-eval`, `wasm-unsafe-eval`, `blob:`, or external hosts):
  1. **Option A — C `.rodata` byte table via `Ffi.common.c_sources`** (same mechanism already used for `packages/key-service/bt_win32.c`): compiles assets directly into the single executable with zero sidecar files to tamper with or lose.
  2. **Option B — Sidecar assets beside the binary with built-in SHA-256 verification**: keeps the binary small, reads only from a fixed allowlist (never mapping arbitrary URL paths to disk), and refuses any file whose SHA-256 does not match the compiled-in digest.
- **Stage 1 recommendation:** Decide Option A vs Option B once final Stage 2 compressed/uncompressed sizes are finalized; Option A gives the cleanest single-file Windows installer and zero missing-asset errors (falling back to still images only when WebGL fails), while Option B keeps binary rebuilds fast during development.

### D22. AI-Assisted Concept Art & Licensing (`licenses/ART.md`)
- Checked Google's Terms of Service (`https://policies.google.com/terms`): Google integrated its standalone *Generative AI Additional Terms of Service* into the core Terms of Service. Google **does not claim ownership** over generated outputs, and commercial / open-source distribution is permitted provided core terms and third-party rights are respected.
- **MIT-license nuance:** Because copyrightability of purely AI-generated imagery varies by jurisdiction, AI-generated concept art is clearly documented in `licenses/ART.md` (filename, tool, date, full verbatim prompt, edits, inspection verdict) rather than misrepresented as human-authored art, and README notes that some concept/illustrative art is AI-assisted. Original PNGs retain SynthID/metadata as generated; any WebP compression that drops container metadata is noted explicitly in `licenses/ART.md`.

### D23. Color Palette & WCAG 2.2 AA Contrast Audit (U8)
Programmatically verified contrast ratios for the Brief 3 U8 palette:

| Token | Light Hex | On `#F7F5F1` (bg) | On `#FFFFFF` (card) | Dark Hex | On `#10161D` (bg) | On `#1A232D` (card) |
|---|---|---|---|---|---|---|
| Primary text | `#1B2530` | **14.24:1** | **15.51:1** | `#EEF3F7` | **16.28:1** | **14.22:1** |
| Secondary text (added) | `#52606D` | **5.93:1** | **6.46:1** | `#A3B4C2` | **8.54:1** | **7.46:1** |
| Good | `#0B7A6B` | **4.81:1** | **5.24:1** | `#4FD1BD` | **9.69:1** | **8.46:1** |
| Attention | `#9A5B00` | **4.98:1** | **5.43:1** | `#F2B24C` | **9.74:1** | **8.51:1** |
| Action | `#B3392B` | **5.45:1** | **5.94:1** | `#FF8E7F` | **8.17:1** | **7.13:1** |
| Liquid only (never text) | `#A9BAC6` | 1.83:1 | 2.00:1 | `#6F8494` | 4.68:1 | 4.09:1 |

- Solid button foregrounds: `#FFFFFF` on Light `good`/`attn`/`act` achieves **5.24:1 / 5.43:1 / 5.94:1**; `#10161D` on Dark `good`/`attn`/`act` achieves **9.69:1 / 9.74:1 / 8.17:1**.
- All text tokens meet **WCAG 2.2 AA (≥ 4.5:1)** without altering the brief's primary colors; we add `#52606D` (Light) and `#A3B4C2` (Dark) strictly for secondary body labels.

### D24. Privacy Copy Accuracy Check (U1)
- In `U1` ("Nothing leaves this PC"), verified current shipped behavior on `main` (`f810282`): the app runs **100% locally with zero telemetry** and makes **no background network requests**. Threat-intel updates (`bloodtest feed sync`) are **manual CLI-only** today (opt-out automatic updater is Planned for Phase 1 / R4). Therefore, `"Nothing leaves this PC unless you update the threat list."` is strictly truthful today and remains truthful once R4 lands.
