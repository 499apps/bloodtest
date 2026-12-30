# Vela Shield

**100% open-source, zero-telemetry, local-first Home PC Security Suite written in [Blood](https://github.com/anomalyco/blood).**

Malwarebytes alone stops malware—it does **not** catch outdated vulnerable software, exposed home-network ports, weak Windows settings, or sneaky startup persistence. **Vela Shield** brings **7 complementary security pillars** into one fast, memory-safe, plain-English application:

| Pillar | Open-Source Equivalent | Vela Shield Module | Status |
|---|---|---|---|
| **Anti-Malware & Real-Time Shields** | Malwarebytes | `vela_sigs`, `vela_inspect`, `vela_web` | Phase 1 slice implemented |
| **Second-Opinion AV Signatures** | ClamAV | `vela_sigs` (`.hsb` SHA-256 + `.ndb` hex-wildcard importers) | Implemented |
| **Continuous Software CVE Monitor** | Wazuh | `vela_vuln` (installed Windows apps + CISA KEV flags) | Implemented (curated DB + live Uninstall audit) |
| **Project Dependency Scanner** | OSV-Scanner / Trivy | `vela_vuln` (`package-lock.json`, `Cargo.lock`, `requirements.txt`, `go.mod`) | Implemented |
| **Open Ports & LAN Exposure** | OpenVAS / Nmap (`vulners`) | `vela_exposure` (loopback vs LAN/all-interfaces risk scorer) | Implemented (live `netstat -ano` audit) |
| **OS Hardening Posture** | HardeningKitty (CIS / STIG) | `vela_hardening` (`HomeSafe` & `Strict` profiles + plain-English fixes) | Implemented (live read-only `reg.exe` audit) |
| **Persistence & Autostart Hunter** | Sysinternals Autoruns | `vela_autoruns` (Run/RunOnce/Winlogon/IFEO/LOLBin/masquerade rules) | Implemented (live read-only `reg.exe` audit) |

Part of the [499apps](https://github.com/499apps) Vela family (`vela-bookmarks`, `vela-messages`, `vela-shield`).

> **Status:** Early active development. Blood itself is early pre-alpha (`0.x`). Do not rely on Vela Shield as your sole endpoint protection yet.

## Home-Safe vs. Power-User Design

- **Plain-English Home Mode (`--profile home`, default):** Skips enterprise-only checks that break home networks (file sharing, printers, gaming), explains every risk clearly, and gives one unified **0–100 Home PC Security Score** via `vela-shield health`.
- **Strict / Power-User Mode (`--profile strict`, `--json`):** Scores all CIS/STIG checks and emits structured JSON for automation, scripting, or SIEM forwarding.
- **Compiler-enforced least privilege (`caps: []`):** All 9 core/engine packages declare zero filesystem, network, process, environment, or clock capabilities. Only `vela_cli` accesses host APIs (strictly read-only for all `audit-*` and `health` commands).
- **Zero telemetry:** Everything runs locally. Any future cloud lookup (k-anonymity breach check / live OSV feed sync) is opt-in and off by default.

## Two-Tier Protection Model (Windows-First, Cross-Platform)

| Tier | Platforms & Mechanism | Signing Requirements |
|---|---|---|
| **Tier 1 — User-Mode Real-Time** | **Windows:** `ReadDirectoryChangesW`, ETW, WFP user-mode BFE, AMSI, `WinVerifyTrust`, Process Mitigation Policies, Event Log<br>**Linux:** `fanotify` (`FAN_OPEN_PERM`), `nftables`, `journald`<br>**macOS:** FSEvents, `pf`, Unified Log | Zero paid certificates. Works out of the box for every open-source user. |
| **Tier 2 — Kernel Ring-0 Parity** | **Windows (WDK C + `pkg/abi`):** `fs_minifilter.sys`, `net_wfp.sys`, `proc_guard.sys`, optional `elam.sys`<br>**Linux (eBPF CO-RE LSM):** `libbpf` kernel-enforced hooks<br>**macOS:** EndpointSecurity & NetworkExtension bridge | Linux eBPF: zero signing fees.<br>Windows production: EV + WHQL attestation (Test Signing for dev/self-builders).<br>macOS public: Apple ES entitlement. |

## Quickstart

### Prerequisites
- **Blood `0.0.28`** (pinned in `workspace.blood`)
- **LLVM Clang 16+** & linker (`lld-link` + VS Build Tools + Windows SDK on Windows; system Clang on Linux; Xcode CLT on macOS)

### Build & Test

```sh
blood load .
blood check
blood lint
blood test --all-reaching
blood build vela_cli.main -o target/vela-shield
```

### CLI Usage

```sh
# Unified Home PC Security Score (Hardening + Ports + Autoruns + Installed Apps)
vela-shield health
vela-shield health --profile strict --json

# Individual read-only posture & vulnerability auditors
vela-shield audit-ports --json
vela-shield audit-hardening --profile home --json
vela-shield audit-autoruns --json
vela-shield audit-vulns --json
vela-shield audit-vulns --path C:\path\to\project --json

# File & URL threat scanning
vela-shield scan README.md --json
vela-shield check-url https://phishing.test.invalid/login --json

# Info
vela-shield version
vela-shield help
```

Exit codes: `0` clean / healthy, `1` threats or findings detected, `2` error or invalid arguments.

## License

[MIT](LICENSE) — Copyright (c) 2026 499apps.
