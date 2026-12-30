<div align="center">

<img src="docs/assets/icon.svg" width="76" height="76" alt="BloodTest shield icon" />

# BloodTest

**Free and open-source malware and security tool — zero telemetry, local-first, written in [Blood](https://github.com/anomalyco/blood).**

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg?style=flat-square)](LICENSE)
[![Language: Blood](https://img.shields.io/badge/Built%20with-Blood%200.0.28-ef4444.svg?style=flat-square)](https://github.com/anomalyco/blood)
[![Telemetry: None](https://img.shields.io/badge/Telemetry-Zero-3b82f6.svg?style=flat-square)](https://499apps.com/bloodtest/privacy/)
[![Website](https://img.shields.io/badge/Site-499apps.com%2Fbloodtest-f59e0b.svg?style=flat-square)](https://499apps.com/bloodtest/)
[![CI](https://github.com/499apps/bloodtest/actions/workflows/ci.yml/badge.svg)](https://github.com/499apps/bloodtest/actions/workflows/ci.yml)

[Features](#security-pillars) · [Screenshots](#screenshots) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Product Page](https://499apps.com/bloodtest/)

</div>

---

<p align="center">
  <img src="docs/assets/01-dashboard.png" alt="BloodTest Home PC Security Dashboard showing health score gauge, clickable KPI cards, and searchable Active Security Findings table" width="100%" />
</p>

**BloodTest** brings together anti-malware scanning, software vulnerability auditing, open-port exposure checks, OS hardening posture, persistence hunting, and an encrypted quarantine vault inside a single fast, memory-safe, zero-telemetry **26-package Blood workspace** — with a crisp dark-mode dashboard served strictly on `127.0.0.1`.

## Screenshots

> All screenshots below were captured from `bloodtest ui --demo` using 100% synthetic sample data (`192.0.2.15`, generic open-source apps, zero personal data).

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/01-dashboard.png" alt="BloodTest Dashboard" width="100%" /><br />
      <sub><strong>Dashboard</strong> — Health gauge, clickable KPI cards, and Active Security Findings</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/02-finding-dialog.png" alt="Finding Detail Inspector Dialog" width="100%" /><br />
      <sub><strong>Detail Inspector</strong> — Native modal with metadata grid, Copy Fix, and tab jump</sub>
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

## Security Pillars

| Pillar | Focus / Open-Source Scope | BloodTest Module(s) |
|---|---|---|
| **Interactive Security Dashboard UI** | Localhost dark-mode UI (zero CDN, strict CSP) | `bt_webui` + `bloodtest ui` (`http://127.0.0.1:4991/`) |
| **Browser Guard Extension (`wasm32`)** | WebExtension (Chromium MV3 + Firefox) | `bt_wasm_guard` + `browser-guard/` |
| **Anti-Malware & Heuristics** | ClamAV-compatible signatures + PE/script heuristics | `bt_sigs` (SHA-256, wildcards, EICAR, `.hsb`/`.ndb`), `bt_inspect` |
| **Real-Time Shields & Daemon** | 5 real-time shields + background sweep daemon | `bt_daemon`, `bt_ransom` (canary + entropy + CoW), `bt_exploit`, `bt_bruteforce`, `bt_web`, `bt_ipc` |
| **Encrypted Quarantine Vault** | ChaCha20-Poly1305 AEAD, SHA-256-verified restore | `bt_quarantine` |
| **Signed Threat-Intel Feeds** | Ed25519 `.btfeed` + Clean-Corpus Zero-FP Gate | `bt_intel` + `bt_feedbuild` |
| **Continuous Software CVEs** | Installed Windows apps + CISA KEV + lockfiles | `bt_vuln` (`requirements.txt`, `go.mod`, `Cargo.lock`, `package-lock.json`) |
| **Open Ports & LAN Exposure** | Loopback vs LAN/all-interfaces (`netstat -ano`) | `bt_exposure` |
| **OS Hardening Posture** | `HomeSafe` & `Strict` profiles (CIS references) | `bt_hardening` |
| **Persistence & Autostart Hunter** | Run/RunOnce/Winlogon/AppInit/IFEO/Tasks/LOLBins | `bt_autoruns` |
| **Adware & Rootkit Audit** | HOSTS hijack + proxy + PUPs + kernel driver paths | `bt_adw`, `bt_rootkit` |
| **Policy, Scam Guard & Privacy VPN** | Argon2id Tamper PIN, offline scam check, BYO-WireGuard | `bt_policy`, `bt_scam`, `bt_vpn` |
| **Tier-2 Kernel Ring-0 Scaffolds** | Windows Minifilter / WFP / eBPF / EndpointSecurity | `drivers/abi-gen` → `bt_driver_abi.h`, WDK, eBPF LSM, EndpointSecurity |

## Quick Start

```powershell
# Launch the interactive dark-mode local dashboard (strictly 127.0.0.1 loopback)
.\target\bloodtest.exe ui
# Open http://127.0.0.1:4991/ in your browser

# Try the dashboard safely with 100% synthetic demo data (zero real host data)
.\target\bloodtest.exe ui --demo

# CLI health score & audits (add --json to any audit for structured output)
.\target\bloodtest.exe health
.\target\bloodtest.exe health --profile strict
.\target\bloodtest.exe audit-hardening
.\target\bloodtest.exe audit-ports
.\target\bloodtest.exe audit-autoruns
.\target\bloodtest.exe audit-vulns
.\target\bloodtest.exe audit-vulns --path C:\path\to\project
.\target\bloodtest.exe audit-adw
.\target\bloodtest.exe audit-rootkit
.\target\bloodtest.exe check-url https://phishing.test.invalid/login
.\target\bloodtest.exe check-scam "URGENT: Windows Defender alert! Call support now"
.\target\bloodtest.exe audit-vpn my-tunnel.conf

# File scan + encrypted quarantine + signed threat-intel feeds
.\target\bloodtest.exe scan README.md
.\target\bloodtest.exe scan suspicious.ps1 --quarantine --vault C:\path\to\vault
.\target\bloodtest.exe quarantine list --vault C:\path\to\vault
.\target\bloodtest.exe feed test-sign community.btfeed
.\target\bloodtest.exe feed verify community.btfeed --pubkey <64-hex>

# Background protection daemon & feed builder
.\target\bloodtest-daemon.exe --once --watch C:\path\to\watch --quarantine
.\target\bloodtest-feedbuild.exe --out community.btfeed
```

## Build & Verify from Source

```powershell
blood check
blood lint
blood test --all-reaching   # 67/67 passed (including 7 fuzz/property suites)
blood build bt_cli.main -o bloodtest.exe
```

## Architecture & Browser Guard

- **Pure, least-privilege core**: Every detection, CVE, exposure, hardening, and persistence engine compiles with `caps: []` — statically forbidden from touching the filesystem, network, processes, or environment.
- **Browser Guard (`wasm32`)**: `browser-guard/` ships a Manifest V3 Chromium/Firefox extension backed by `bt_wasm_guard` compiled to WebAssembly (`bloodtest_guard.wasm`).
- **Full architecture notes**: See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Product page & privacy policy**: [499apps.com/bloodtest](https://499apps.com/bloodtest/) · [499apps.com/bloodtest/privacy](https://499apps.com/bloodtest/privacy/)

> **Honest Status:** Blood `0.x` (including `std.crypto`) is early pre-alpha and unaudited. Windows kernel drivers under `drivers/` are scaffolds requiring WDK compilation and EV/WHQL attestation signing for public distribution; the Tier-1 user-mode CLI, daemon, Browser Guard, and local Web UI work out of the box with zero signing fees.

## License

Free and open source under the **MIT License** — see [LICENSE](LICENSE). Built by [499apps](https://499apps.com/).
