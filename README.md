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
| **Localhost Dashboard (`bloodtest ui`)** | **Works** | Zero-CDN dark-mode UI on `127.0.0.1` only. Strict `Host`/`Origin` checks, random session token cookie (`HttpOnly; SameSite=Strict`), CSRF-protected `POST /api/scan`, 16 KB header limit, non-blocking concurrent reader with 2s timeout, `send_all` slow-reader loop, and **`503 Service Unavailable`** (`Retry-After: 1`) when the worker queue is full. Displays stale/future-date threat-intel feed warnings (`#feed-warn`). |
| **OS Hardening Audit (`audit-hardening`)** | **Works** | Read-only Windows registry posture checks under `HomeSafe` and `Strict` profiles with CIS references and manual fix guidance. |
| **Open Ports Audit (`audit-ports`)** | **Works** | Classifies listening sockets from `netstat -ano` as loopback, LAN-exposed, or all-interfaces. |
| **Startup / Autoruns Audit (`audit-autoruns`)** | **Works** | Reads Run/RunOnce, Winlogon, AppInit, and scheduled tasks and flags suspicious entries. |
| **Adware & Driver Path Audit (`audit-adw`, `audit-rootkit`)** | **Works** | Checks HOSTS entries, proxy override, known PUP names, and kernel driver image paths in user-writable folders. |
| **Outdated Apps & Lockfiles (`audit-vulns`)** | **Works (limited DB)** | Built-in list has **11 official-record-verified advisories** (see [docs/BASELINE-CVES.md](docs/BASELINE-CVES.md)) plus parsers for `requirements.txt`, `go.mod`, `Cargo.lock`, and `package-lock.json`. Full-part version comparison handles 2/3/4/5+ parts, SemVer pre-release, Git for Windows `2.45.1.windows.1`, exact Windows display names across Firefox locales, and `<` vs `<=` rules. Unparseable tracked app versions report **"Could not compare"** (exit code **`3`** if no findings). Bundled real-time feed + automatic opt-out updater are **Planned (Phase 1)**. |
| **File Scan (`scan`)** | **Works (limited sigs)** | Built-in signatures detect the harmless **EICAR test file** plus basic PE/script heuristics (`bt_inspect`), with optional signed `.btfeed` layers. Says **"no known threats found"** — never "safe". Does **not** replace Microsoft Defender. |
| **Quarantine Vault (`quarantine`)** | **Works (Phase 0 hardened)** | **Off by default.** Shared DPAPI-protected key service (`bt_keys`, `CurrentUser` on Windows, `0600` elsewhere), durable write + read-back decrypt + SHA-256 verification **before** removing the original, protected system path & signed Microsoft binary refusal, per-file prompt unless `--yes`. |
| **Signed Threat-Intel Feeds (`feed`)** | **Works (V1/V2, manual CLI)** | Supports Ed25519-signed **`.btfeed` V2** (10-column advisory rows with explicit `lt`/`lte` rule; V1 remains readable; unknown formats such as `V99` are rejected). Tracks anti-downgrade versions **per publisher public key** (`<64-hex-pubkey>=<version>`) in `bloodtest-feed.state` (override with `--state-file <p>` or `BLOODTEST_FEED_STATE`). Empty/damaged state files fail closed (exit `2`) with repair steps; read-only folders on `feed verify` still verify (exit `0`) with a warning. Emits warnings for feeds **> 7 days old** or **> 1 hour in the future** in CLI, JSON, and the dashboard. See [docs/FEED-SIGNING.md](docs/FEED-SIGNING.md). |
| **URL & Scam Check (`check-url`, `check-scam`)** | **Works (minimal list)** | Built-in web list currently contains **4 `.invalid` test domains**; real licensed feeds are **Planned (Phase 1/3)**. Scam text checker runs locally with offline heuristics. |
| **Manual Sweep Daemon (`bloodtest-daemon`)** | **Experimental** | Only implements `--once --watch <dir>` on a flat folder (skips subfolders). Shares `bt_keys` and requires `--yes` for quarantine. Continuous background watch is **Planned (Phase 4)**. |
| **Browser Guard (`browser-guard/`)** | **Experimental** | Badge-only prototype; `bloodtest_guard.wasm` is not yet built in CI. Full-page stop screen, multi-signal fake-support detection, and store kits are **Planned (Phase 3)**. |
| **One-Click Fixes with Undo (`R5`)** | **Planned** | Phase 1 (fixes 1–3) & Phase 2 (all 8 fixes). |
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

## Feed Format (V2), `--state-file`, Warnings, Exit Code `3`, & Busy Reply (`503`)

- **`.btfeed` V2 format:** `BLOODTEST-FEED-V2` header (`version`, `created`, `pubkey`, `sig`) over 10-column `[ADVISORIES]` rows (`cve_id|product|ecosystem|target_version|cvss_x10|cisa_kev|severity|summary|fix_hint|rule` where `rule` is `lt` or `lte`). V1 bundles remain readable; unsupported versions (e.g., `V99`) or unknown rules fail closed. See [docs/FEED-SIGNING.md](docs/FEED-SIGNING.md) and [docs/BASELINE-CVES.md](docs/BASELINE-CVES.md).
- **`--state-file <path>` (or `BLOODTEST_FEED_STATE`):** Stores the newest accepted version **per publisher public key** (`<64-hex-pubkey>=<version>`). Empty or damaged state files fail closed (exit `2`) with repair instructions. In read-only folders, `feed verify` still completes (exit `0`) with `"state_saved":false` and a warning.
- **Old-feed & future-date warnings:** Feeds older than **7 days** or dated more than **1 hour in the future** emit warnings in CLI text, JSON (`stale`/`future_dated`/`warning`), and the live dashboard (`#feed-warn`).
- **`"Could not compare"` (exit code `3`):** Tracked apps whose installed version cannot be parsed are listed under `uncomparable` (`"Could not compare version '...'") and return exit code `3` (incomplete) when no vulnerabilities are found (`1` still wins when findings exist).
- **Dashboard busy reply (`503`):** When all dashboard worker slots and the accept queue are full, `bloodtest ui` returns `503 Service Unavailable` with `Retry-After: 1` instead of hanging or dropping silently.

## Build & Verify from Source

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/test-all.ps1
```

This runs `blood check`, `blood lint`, `blood test --all-reaching`, builds `bloodtest.exe`, `bloodtest-daemon.exe`, and `bloodtest-feedbuild.exe`, and runs the R1 safety, R2 localhost security, CVE feed pipeline, backend/CLI E2E, and headless Chromium UI/UX/WCAG tests.

## Architecture & Honest Disclaimer

- **Workspace:** 27 Blood packages (`workspace.blood`), with pure detection/parsing/vault/UI logic compiled under `caps: []`. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Product page & privacy policy:** [bloodtest.499apps.com](https://bloodtest.499apps.com/) · [bloodtest.499apps.com/privacy](https://bloodtest.499apps.com/privacy/)
- **Planning & fault audit:** [docs/PLAN.md](docs/PLAN.md) · [docs/DECISIONS.md](docs/DECISIONS.md) · [docs/ROADMAP.md](docs/ROADMAP.md)

> **Honest Disclaimer:** Blood `0.x` (including `std.crypto`) is early pre-alpha and **unaudited**. BloodTest is **not** a replacement for Microsoft Defender. Only turn on quarantine if you understand this risk and keep backups of important files.

## License

Free and open source under the **MIT License** — see [LICENSE](LICENSE). Built by [499apps](https://499apps.com/).
