# BloodTest

**100% open-source, zero-telemetry, local-first Home PC Security Suite written in [Blood](https://github.com/anomalyco/blood).**

Malwarebytes alone stops malware—it does **not** catch outdated vulnerable software, exposed home-network ports, weak Windows settings, or sneaky startup persistence. **BloodTest** brings **7 complementary security pillars** into one fast, memory-safe, plain-English application:

| Pillar | Open-Source Equivalent | BloodTest Module | Status |
|---|---|---|---|
| **Anti-Malware & Real-Time Shields** | Malwarebytes | `bt_sigs`, `bt_inspect`, `bt_web`, `bt_quarantine` | Phase 1–2 implemented (incl. encrypted quarantine vault) |
| **Signed Threat-Intel Feeds** | TUF / MalwareBazaar / URLhaus | `bt_intel` (Ed25519 `.btfeed` verifier & loader) | Implemented (fail-closed + downgrade protection) |
| **Second-Opinion AV Signatures** | ClamAV | `bt_sigs` (`.hsb` SHA-256 + `.ndb` hex-wildcard importers) | Implemented |
| **Continuous Software CVE Monitor** | Wazuh | `bt_vuln` (installed Windows apps + CISA KEV flags) | Implemented (curated DB + live Uninstall audit) |
| **Project Dependency Scanner** | OSV-Scanner / Trivy | `bt_vuln` (`package-lock.json`, `Cargo.lock`, `requirements.txt`, `go.mod`) | Implemented |
| **Open Ports & LAN Exposure** | OpenVAS / Nmap (`vulners`) | `bt_exposure` (loopback vs LAN/all-interfaces risk scorer) | Implemented (live `netstat -ano` audit) |
| **OS Hardening Posture** | HardeningKitty (CIS / STIG) | `bt_hardening` (`HomeSafe` & `Strict` profiles + plain-English fixes) | Implemented (live read-only `reg.exe` audit) |
| **Persistence & Autostart Hunter** | Sysinternals Autoruns | `bt_autoruns` (Run/RunOnce/Winlogon/IFEO/LOLBin/masquerade rules) | Implemented (live read-only `reg.exe` audit) |

An open-source project by [499apps](https://github.com/499apps).

> **Status:** Early active development. Blood itself is early pre-alpha (`0.x`). Do not rely on BloodTest as your sole endpoint protection yet.

## Home-Safe vs. Power-User Design

- **Plain-English Home Mode (`--profile home`, default):** Skips enterprise-only checks that break home networks (file sharing, printers, gaming), explains every risk clearly, and gives one unified **0–100 Home PC Security Score** via `bloodtest health`.
- **Strict / Power-User Mode (`--profile strict`, `--json`):** Scores all CIS/STIG checks and emits structured JSON for automation, scripting, or SIEM forwarding.
- **Compiler-enforced least privilege (`caps: []`):** All 9 core/engine packages declare zero filesystem, network, process, environment, or clock capabilities. Only `bt_cli` accesses host APIs (strictly read-only for all `audit-*` and `health` commands).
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
blood build bt_cli.main -o target/bloodtest
```

### CLI Usage

```sh
# Unified Home PC Security Score (Hardening + Ports + Autoruns + Installed Apps)
bloodtest health
bloodtest health --profile strict --json

# Individual read-only posture & vulnerability auditors
bloodtest audit-ports --json
bloodtest audit-hardening --profile home --json
bloodtest audit-autoruns --json
bloodtest audit-vulns --json
bloodtest audit-vulns --path C:\path\to\project --json

# File & URL threat scanning (optional signed feed & encrypted quarantine)
bloodtest scan README.md --json
bloodtest scan suspicious.ps1 --quarantine --vault C:\path\to\vault --json
bloodtest scan sample.bin --feed community.btfeed --pubkey <64-hex> --json
bloodtest check-url https://phishing.test.invalid/login --json

# Encrypted quarantine vault management
bloodtest quarantine list --vault C:\path\to\vault --json
bloodtest quarantine restore <id> --vault C:\path\to\vault
bloodtest quarantine purge <id> --vault C:\path\to\vault

# Signed threat-intelligence feed verification & test bundle signing
bloodtest feed test-sign sample.btfeed
bloodtest feed verify sample.btfeed --pubkey <64-hex>

# Info
bloodtest version
bloodtest help
```

Exit codes: `0` clean / healthy, `1` threats or findings detected, `2` error or invalid arguments.

## License

[MIT](LICENSE) — Copyright (c) 2026 499apps.
