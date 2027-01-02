<div align="center">

<img src="docs/assets/icon.svg" width="76" height="76" alt="BloodTest shield icon" />

# BloodTest

**A 5-minute security checkup for your family's PC. Private and free.**

BloodTest works **beside Microsoft Defender**. It does **not** replace Microsoft Defender or act as real-time antivirus.

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg?style=flat-square)](LICENSE)
[![Language: Blood](https://img.shields.io/badge/Built%20with-Blood%200.0.28-ef4444.svg?style=flat-square)](https://github.com/anomalyco/blood)
[![Telemetry: None](https://img.shields.io/badge/Telemetry-Zero-3b82f6.svg?style=flat-square)](https://bloodtest.499apps.com/privacy/)
[![Website](https://img.shields.io/badge/Site-bloodtest.499apps.com-f59e0b.svg?style=flat-square)](https://bloodtest.499apps.com/)
[![CI](https://github.com/499apps/bloodtest/actions/workflows/ci.yml/badge.svg)](https://github.com/499apps/bloodtest/actions/workflows/ci.yml)

[What Works Today](#honest-status-table) · [Screenshots](#screenshots) · [Quick Start](#quick-start) · [Roadmap](docs/ROADMAP.md) · [Plan](docs/PLAN.md) · [Decisions](docs/DECISIONS.md)

</div>

---

<p align="center">
  <img src="docs/assets/01-dashboard.png" alt="BloodTest Home PC Security Dashboard showing health score gauge, clickable KPI cards, and searchable Active Security Findings table" width="100%" />
</p>

**BloodTest** is a free, MIT-licensed, zero-telemetry PC security checkup tool built in [Blood](https://github.com/anomalyco/blood). Windows 11 x64 is the v1.0 target (Linux and macOS build and run core tests in development, without claiming desktop support).

## Screenshots

> Captured from `bloodtest ui --demo` using 100% synthetic sample data (`192.0.2.15`, generic open-source apps, zero personal data).

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/01-dashboard.png" alt="BloodTest Dashboard" width="100%" /><br />
      <sub><strong>Dashboard</strong> — Health gauge, clickable KPI cards, and Active Security Findings</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/02-finding-dialog.png" alt="Finding Detail Inspector Dialog" width="100%" /><br />
      <sub><strong>Detail Inspector</strong> — 7-Zip CVE-2025-0411 modal with metadata grid, Copy Fix, and tab jump</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/03-open-ports.png" alt="Open Ports and LAN Exposure Table" width="100%" /><br />
      <sub><strong>Open Ports</strong> — All listening sockets merged with LAN exposure risks</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/04-outdated-apps-cves.png" alt="Outdated Apps and Known CVEs Table" width="100%" /><br />
      <sub><strong>Outdated Apps (CVEs)</strong> — CISA KEV flags + searchable software inventory</sub>
    </td>
  </tr>
</table>

## Honest Status Table

Every component is labeled **`Works`**, **`Experimental`**, or **`Planned`**. See [docs/DECISIONS.md](docs/DECISIONS.md) for the Phase 0 fault audit (F1–F13).

| Area | Status | What It Actually Does Today |
|---|---|---|
| **Localhost Dashboard (`bloodtest ui`)** | **Works** | Zero-CDN dark-mode UI on `127.0.0.1` only. Strict `Host`/`Origin` checks, random session token cookie (`HttpOnly; SameSite=Strict`), CSRF-protected `POST /api/scan` and `POST /api/refresh`, 16 KB header limit, non-blocking concurrent reader with 2s timeout, `send_all` slow-reader loop, and **`503 Service Unavailable`** (`Retry-After: 1`) when the worker queue is full. Client requests retry HTTP `503` up to **3 times** honoring `Retry-After`; persistent errors or malformed JSON show **"Not checked"** with a **"Try again"** button (never `0` or `"All clear"`), and a failed `POST /api/refresh` keeps earlier results intact with an alert banner. Loads verified feeds once at startup, shares a per-area coalescing checkup cache (`checked_at` timestamp + `cache_generation`; progressive section rendering so slow/failed tabs never block others), and displays stale/future-date threat-intel feed warnings (`#feed-warn`). Diagnostic env var `BLOODTEST_TRACE_CMDS=1` logs read-only collector command labels to stderr without altering scores, findings, or exit codes. |
| **OS Hardening Audit (`audit-hardening`)** | **Works** | Read-only Windows registry posture checks under `HomeSafe` and `Strict` profiles with CIS references and manual fix guidance. |
| **Open Ports Audit (`audit-ports`)** | **Works** | Classifies listening sockets from `netstat -ano` as loopback, LAN-exposed, or all-interfaces. |
| **Startup / Autoruns Audit (`audit-autoruns`)** | **Works** | Reads Run/RunOnce, Winlogon, AppInit, and scheduled tasks and flags suspicious entries. |
| **Adware & Driver Path Audit (`audit-adw`, `audit-rootkit`)** | **Works** | Checks HOSTS entries, proxy override, known PUP names, and kernel driver image paths in user-writable folders. |
| **Outdated Apps & Lockfiles (`audit-vulns`)** | **Works (limited DB)** | Built-in list has **12 official-record-verified CVEs (21 branch ranges)** (see [docs/BASELINE-CVES.md](docs/BASELINE-CVES.md)) plus parsers for `requirements.txt`, `go.mod`, `Cargo.lock`, and `package-lock.json`. Full-part version comparison handles 2/3/4/5+ parts, SemVer pre-release, Git for Windows `2.45.1.windows.1`, start+end branch ranges (e.g., OpenSSL `1.1.1` safe, Git `2.44.1` safe, `firefox-esr`), exact Windows display names across Firefox locales, and `<` vs `<=` rules. Unparseable tracked app versions report **"Could not compare"** (exit code **`3`** if no findings). Bundled real-time feed + automatic opt-out updater are **Planned (Phase 1)**. |
| **File Scan (`scan`)** | **Works (limited sigs)** | Built-in signatures detect the harmless **EICAR test file** plus basic PE/script heuristics (`bt_inspect`), with optional signed `.btfeed` layers matched in a **single pass** via pure-Blood Aho-Corasick DFA (distinctive anchors up to 8 bytes avoiding repeated `00`/`FF`/`20`/`90` runs, per-state output pruning & early exit, hard **16 MiB** dense DFA table cap at `AC_MAX_DFA_STATES = 16384` / `AC_MAX_OUT_ENTRIES = 262144` with safe fallback for overflow and all-wildcard rules, and fast path for `<= 2` rules). Scans get slower above about **2,000 unrelated rules** because extra rules use the slower fallback check. Skips symlinks, files over **64 MiB**, entries past depth **32**, and locked/unreadable items (reporting each skipped item and exiting `3` if clean otherwise). Says **"no known threats found"** — never "safe". Does **not** replace Microsoft Defender. |
| **Quarantine Vault (`quarantine`)** | **Works (Phase 0 & Pre-0c hardened)** | **Off by default.** Shared DPAPI-protected key service (`bt_keys`, `CurrentUser` on Windows, `0600` elsewhere) with cross-process locking (`vault.key.lock`) and `key_id`, default vault `%LOCALAPPDATA%\BloodTest\vault` (Windows) or `.bloodtest-vault` (elsewhere). Durable write + read-back decrypt + SHA-256 verification **before** removing the original, non-overwriting restore, protected system path & signed Microsoft binary refusal, honest `original_not_removed` / `needs_attention` tracking, and per-file prompt unless `--yes`. |
| **Signed Threat-Intel Feeds (`feed`)** | **Works (V1/V2, manual CLI / scheduled CI)** | Supports Ed25519-signed **`.btfeed` V2** (V1 remains readable; unknown formats such as `V99` are rejected). Automated CI updates run **several times a day** (GitHub Actions schedules are best-effort and may run hours apart). Tracks anti-downgrade versions **per publisher public key** (`<64-hex-pubkey>=<version>`) in `bloodtest-feed.state` (override with `--state-file <p>` or `BLOODTEST_FEED_STATE`). Empty/damaged state files fail closed (exit `2`) with repair steps; read-only folders on `feed verify` still verify (exit `0`) with a warning. Emits warnings for feeds **> 7 days old** or **> 1 hour in the future** in CLI, JSON, and the dashboard. See [docs/FEED-SIGNING.md](docs/FEED-SIGNING.md). |
| **URL & Scam Check (`check-url`, `check-scam`)** | **Works (minimal list)** | Built-in web list currently contains **4 `.invalid` test domains**; real licensed feeds are **Planned (Phase 1/3)**. Scam text checker runs locally with offline heuristics. |
| **Manual Sweep Daemon (`bloodtest-daemon`)** | **Experimental** | Only implements `--once --watch <dir>` on a flat folder (skips subfolders). Shares `bt_keys` and requires `--yes` for quarantine. Continuous background watch is **Planned (Phase 4)**. |
| **Browser Guard (`browser-guard/`)** | **Experimental** | Badge-only prototype; `bloodtest_guard.wasm` is not yet built in CI. Full-page stop screen, multi-signal fake-support detection, and store kits are **Planned (Phase 3)**. |
| **One-Click Fixes with Undo (`R5`)** | **Planned** | Phase 1 (fixes 1–3) & Phase 2 (all 8 fixes). |
| **3D Checkup Redesign (`design/`)** | **Planned (Stage 1 Design)** | Stage 1 concept directions, Nano Banana AI-assisted concept art (see [`licenses/ART.md`](licenses/ART.md)), and working `three@0.187.0` prototype live under [`design/`](design/stage1-review.html) — not yet wired into the shipped app. |
| **Windows Installer & Portable ZIP (`R3`)** | **Planned** | Phase 1. |
| **Shareable Private Report (`R8`)** | **Planned** | Phase 2. |

### Paused / Experimental Modules (Not Part of v1.0 Promise)

Kept in the repository for future research, not called by shipped workflows:
- `packages/vpn-wireguard` (`audit-vpn`) — BYO-WireGuard config auditor
- `packages/engine-exploit` — not wired into shipped binaries
- `packages/engine-bruteforce` — not wired into shipped binaries
- `packages/policy` — not wired into shipped binaries
- `drivers/` — Windows WDK, Linux eBPF LSM, and macOS EndpointSecurity scaffolds (require WDK + EV/WHQL signing)

## Quick Start

```powershell
# Launch the local authenticated dashboard (127.0.0.1 loopback only)
# Copy the one-time http://127.0.0.1:4991/?token=... URL printed on startup.
.\target\bloodtest.exe ui

# Try the dashboard safely with 100% synthetic demo data (zero real host reads)
.\target\bloodtest.exe ui --demo

# Read-only CLI audits (add --json for structured output)
.\target\bloodtest.exe health
.\target\bloodtest.exe audit-hardening
.\target\bloodtest.exe audit-ports
.\target\bloodtest.exe audit-autoruns
.\target\bloodtest.exe audit-vulns
.\target\bloodtest.exe audit-vulns --path C:\path\to\project
.\target\bloodtest.exe audit-adw
.\target\bloodtest.exe audit-rootkit
.\target\bloodtest.exe check-url https://phishing.test.invalid/login
.\target\bloodtest.exe check-scam "URGENT: Windows Defender alert! Call support now"

# File scan & quarantine (quarantine is OFF by default; asks per file unless --yes)
.\target\bloodtest.exe scan README.md
.\target\bloodtest.exe scan suspicious.ps1 --quarantine
.\target\bloodtest.exe quarantine list
.\target\bloodtest.exe quarantine restore <id> --to C:\path\to\restored.file

# Signed threat-intel feeds (V2 .btfeed with per-pubkey anti-downgrade state & stale/future warnings)
.\target\bloodtest.exe feed verify community.btfeed --pubkey <64-hex> --state-file .\bloodtest-feed.state --json
.\target\bloodtest.exe feed sync --url https://example.com/community.btfeed --out community.btfeed --pubkey <64-hex> --state-file .\bloodtest-feed.state
```

## CLI Reference

Every command and option currently listed in `bloodtest help` (verified automatically by `tests/docs-sync.test.mjs`):

```powershell
.\target\bloodtest.exe ui [--port 4991] [--vault <dir>] [--demo] [--feed <file> --pubkey <64-hex>] [--max-requests N]
.\target\bloodtest.exe health [--profile home|strict] [--feed <file> --pubkey <64-hex>] [--json]
.\target\bloodtest.exe audit-hardening [--profile home|strict] [--json]
.\target\bloodtest.exe audit-ports [--json]
.\target\bloodtest.exe audit-autoruns [--json]
.\target\bloodtest.exe audit-vulns [--path <project_dir>] [--feed <file> --pubkey <64-hex>] [--state-file <p>] [--json]
.\target\bloodtest.exe audit-adw [--json]
.\target\bloodtest.exe audit-rootkit [--json]
.\target\bloodtest.exe check-scam "<message>" [--json]
.\target\bloodtest.exe audit-vpn <wireguard.conf> [--json]
.\target\bloodtest.exe scan <path> [--quarantine [--yes]] [--vault <dir>] [--feed <file> --pubkey <64-hex>] [--json]
.\target\bloodtest.exe quarantine list [--vault <dir>] [--json]
.\target\bloodtest.exe quarantine restore <id> [--all --to-dir <dir>] [--to <path>] [--overwrite] [--vault <dir>] [--json]
.\target\bloodtest.exe quarantine purge <id> [--vault <dir>]
.\target\bloodtest.exe feed test-sign <out.btfeed> [--version <N>] [--created <rfc3339>]
.\target\bloodtest.exe feed verify <file.btfeed> --pubkey <64-hex> [--state-file <p>] [--json]
.\target\bloodtest.exe feed sync --url <https-url> --out <file.btfeed> --pubkey <64-hex> [--min-version <N>] [--state-file <p>] [--json]
.\target\bloodtest.exe check-url <url> [--feed <file> --pubkey <64-hex>] [--json]
.\target\bloodtest.exe version
.\target\bloodtest.exe help
```

> `audit-vpn` is **Experimental / Paused** and is not part of the v1.0 checkup promise. `feed sync` downloads only over `https://` with a 30-second `curl` timeout (`--max-time 30`, `--max-filesize 67108864`, 45-second outer timeout via `FEED_DOWNLOAD_TIMEOUT_NS`) and decodes/verifies the Ed25519 signature (64 MiB unpacked cap for `.btfeed.gz`) before writing.

## Feed Format (V2), `--state-file`, Warnings, Exit Code `3`, & Busy Reply (`503`)

- **`.btfeed` / `.btfeed.gz` V2 format:** `BLOODTEST-FEED-V2` header (`version`, `created`, `pubkey`, `sig`) over 13-column `[ADVISORIES]` rows (`cve_id|product|ecosystem|end_version|cvss_x10|cisa_kev|severity|summary|fix_hint|end_rule|start_version|start_rule|sources`). V2 12-column and V1 9-column bundles remain readable; unsupported versions (e.g., `V99`), unknown rules, or damaged column-13 syntax fail closed, while well-formed unknown source tags are accepted as `"unknown"` for forward compatibility. Downloads use gzip `.btfeed.gz` (strict 64 MiB unpacked cap, Ed25519 signature verified before writing or loading; uncompressed `.btfeed` remains supported). Routine updates replace only ranges from the same source, keep prior rows when a fresh record yields 0 usable ranges, drop impossible empty ranges (handling Chrome `version == lessThan` as `"before X"`), parse CVE.org text ranges, **never narrow or drop NVD ranges** (multi-branch splitting applies only to `firefox-esr` when NVD has no range; disagreeing `"before X"` rows on other apps are kept untouched and counted in `unclear_multi_branch_cves`; empty synthesized splits revert to the original row and increment `reconcile_empty_reverted`), and prune exact-version rows already covered by a range without merging disjoint versions. See [docs/FEED-SIGNING.md](docs/FEED-SIGNING.md) and [docs/BASELINE-CVES.md](docs/BASELINE-CVES.md).
- **`--state-file <path>` (or `BLOODTEST_FEED_STATE`):** Stores the newest accepted version **per publisher public key** (`<64-hex-pubkey>=<version>`). Empty or damaged state files fail closed (exit `2`) with repair instructions. In read-only folders, `feed verify` still completes (exit `0`) with `"state_saved":false` and a warning.
- **Old-feed & future-date warnings:** Feeds older than **7 days** or dated more than **1 hour in the future** emit warnings in CLI text, JSON (`stale`/`future_dated`/`warning`), and the live dashboard (`#feed-warn`).
- **`"Could not compare"` (exit code `3`):** Tracked apps whose installed version cannot be parsed are listed under `uncomparable` (`"Could not compare version '...'") and return exit code `3` (incomplete) when no vulnerabilities are found (`1` still wins when findings exist).
- **Dashboard busy reply (`503`):** When all dashboard worker slots and the accept queue are full, `bloodtest ui` returns `503 Service Unavailable` with `Retry-After: 1` instead of hanging or dropping silently.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Clean and complete — 0 threats, risks, or failed checks; 0 skipped items; all checked areas complete; healthy readable vault. |
| `1` | Threats, risks, or failed checks found (**always wins over `3` incomplete**). |
| `2` | Error — invalid arguments, missing/inaccessible target, fatal vault/key error, unreadable vault, failed restore, or failed feed verification. |
| `3` | Incomplete — 0 threats found, but at least one item was skipped, an audit area was not fully checked (or is unsupported on non-Windows OSes), a tracked app version could not be compared, or at least one vault record is listed under `needs_attention`. |

## Quarantine Statuses & What To Do

Default vault directory: `%LOCALAPPDATA%\BloodTest\vault` on Windows, or `.bloodtest-vault` elsewhere (override with `--vault <dir>`). Restore never overwrites an existing destination file.

| Status | Meaning | What You Should Do |
|---|---|---|
| `quarantined` | Encrypted backup verified in the vault and original file removed. | Keep it in quarantine, restore it with `quarantine restore <id>`, or permanently delete it with `quarantine purge <id>`. |
| `original_not_removed` | Verified backup saved in the vault, **but BloodTest could not remove the original file** (or exited before removal). Listed under `needs_attention` (exit code `3`). | Check the reported reason: if `file_locked` (Windows sharing/lock violation 32/33, retried briefly for ~2.4 s), close the app holding the file (or pause overlapping scanners) and re-run the scan with `--quarantine` — BloodTest reuses the existing verified backup instead of creating a duplicate. If `permission_denied` (error 5, never retried), check folder permissions and re-run from an account with delete access. |
| `original_gone_backup_kept` | Shown by `quarantine list` as `"original no longer there, backup kept"` when an `original_not_removed` record's original path is gone. BloodTest does **not** claim who removed it and never deletes the backup automatically. | Keep the backup, restore it with `quarantine restore <id>`, or delete it with `quarantine purge <id>`. |
| `original_presence_unknown` | Shown by `quarantine list` as `"BloodTest could not tell whether the original file is still there; backup kept"` when checking the original path failed. | Check the original path manually before deciding to restore or purge the backup. |
| `restored` / `purged` | Backup was restored to disk or permanently removed from the vault. | No action needed. |

Vault integrity checks under `needs_attention` also report `unreadable_record` (displayed as `"could not read"`), `damaged_record`, `missing_blob`, `blob_unreadable`, and `orphan_blob`. If BloodTest removed the original file and saved the backup but could not update the vault metadata record, it reports that explicitly and tells you to check vault write permissions and run `quarantine list`.

## Build & Verify from Source

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/test-all.ps1
```

This runs `blood load .`, `blood check`, `blood lint`, `blood test --all-reaching`, builds `bloodtest.exe`, `bloodtest-daemon.exe`, `bloodtest-feedbuild.exe`, and the test-only `bloodtest-test-harness.exe` (never packaged), and runs the R1 safety, N2 key-concurrency (8 processes × 50 rounds), R2 localhost security, CVE feed pipeline, backend/CLI E2E, Gate 0b reliability, Gate 0c reliability (`tests/gate0c-reliability.test.mjs`), Gate 0c dashboard feed-warning UI (`tests/gate0c-ui.test.mjs`), Gate 0d speed/parity/perf-gate/cache (`tests/gate0d-speed.test.mjs`), Gate 0d progressive UI (`tests/gate0d-ui.test.mjs`), CLI-help/README docs sync (`tests/docs-sync.test.mjs`), CI split/coverage guards (`tests/ci-incremental.test.mjs`), and headless Chromium UI/UX/WCAG tests.

## Architecture & Honest Disclaimer

- **Workspace:** 27 Blood packages (`workspace.blood`), with pure detection/parsing/vault/UI logic compiled under `caps: []`. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Product page & privacy policy:** [bloodtest.499apps.com](https://bloodtest.499apps.com/) · [bloodtest.499apps.com/privacy](https://bloodtest.499apps.com/privacy/)
- **Planning & fault audit:** [docs/PLAN.md](docs/PLAN.md) · [docs/DECISIONS.md](docs/DECISIONS.md) · [docs/ROADMAP.md](docs/ROADMAP.md)

> **Honest Disclaimer:** Blood `0.x` (including `std.crypto`) is early pre-alpha and **unaudited**. BloodTest is **not** a replacement for Microsoft Defender. Only turn on quarantine if you understand this risk and keep backups of important files.

## License

Free and open source under the **MIT License** — see [LICENSE](LICENSE). Built by [499apps](https://499apps.com/).
