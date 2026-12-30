# BloodTest

**A free and open-source malware and security tool (zero telemetry, local-first) written in [Blood](https://github.com/anomalyco/blood).**

**BloodTest** is a unified, free and open-source malware and security tool that helps protect against malware, outdated vulnerable software, exposed home-network ports, weak Windows settings, and suspicious startup persistence in one fast, memory-safe, zero-telemetry **26-package Blood workspace**:

| Pillar | Focus / Open-Source Scope | BloodTest Module(s) |
|---|---|---|
| **Interactive Security Dashboard UI** | Localhost Dashboard | `bt_webui` + `bloodtest ui` (`http://127.0.0.1:4991/`, zero-CDN, dark mode) |
| **Browser Guard Extension (`wasm32`)** | WebExtension (Chromium MV3 + Firefox) | `bt_wasm_guard` + `browser-guard/` (Chromium MV3 + Firefox) |
| **Anti-Malware & Heuristics** | ClamAV-compatible Signatures + Heuristics | `bt_sigs` (SHA-256, wildcards, EICAR, ClamAV `.hsb`/`.ndb`), `bt_inspect` (PE32/PE32+/script/VSS) |
| **Real-Time Shields & Daemon** | 5 Real-Time Shields + Background Daemon | `bt_daemon`, `bt_ransom` (canary + entropy + CoW rollback), `bt_exploit`, `bt_bruteforce`, `bt_web`, `bt_ipc` |
| **Encrypted Quarantine Vault** | ChaCha20-Poly1305 AEAD Vault | `bt_quarantine` (ChaCha20-Poly1305 AEAD, crash-safe write-before-delete, SHA-256-verified restore) |
| **Signed Threat-Intel Feeds** | TUF / Abuse.ch / ClamAV | `bt_intel` (Ed25519 `.btfeed` verifier) + `bt_feedbuild` (Clean-Corpus Zero-FP Gate) |
| **Continuous Software CVEs** | Wazuh + OSV-Scanner / Trivy | `bt_vuln` (installed Windows apps + CISA KEV + `requirements.txt`/`go.mod`/`Cargo.lock`/`package-lock.json`) |
| **Open Ports & LAN Exposure** | OpenVAS / Nmap (`vulners`) | `bt_exposure` (loopback vs LAN/all-interfaces, live `netstat -ano`) |
| **OS Hardening Posture** | HardeningKitty (CIS / STIG) | `bt_hardening` (`HomeSafe` & `Strict` profiles, live `reg.exe` + `sc.exe WinDefend`) |
| **Persistence & Autostart Hunter** | Sysinternals Autoruns | `bt_autoruns` (Run/RunOnce/Winlogon/AppInit/IFEO/Scheduled Tasks CSV/LOLBins) |
| **Adware & Rootkit Audit** | HOSTS / Proxy / PUP & Rootkit Audit | `bt_adw` (HOSTS hijack + proxy + PUPs), `bt_rootkit` (cross-view files/PIDs/drivers/ADS) |
| **Policy, Scam Guard & Privacy VPN** | Tamper PIN / Scam Guard / VPN | `bt_policy` (Argon2id PIN, Scheduler, Play Mode), `bt_scam` (+ HIBP k-anon), `bt_vpn` (BYO-WireGuard) |
| **Tier-2 Kernel Ring-0 Scaffolds** | Windows Minifilter / WFP / eBPF / EndpointSecurity | `drivers/abi-gen` → `bt_driver_abi.h`, Windows WDK, Linux eBPF LSM, macOS EndpointSecurity |

An open-source project by [499apps](https://github.com/499apps).

> **Honest Status:** Blood `0.x` (including `std.crypto`) is early pre-alpha and unaudited. Windows kernel drivers require WDK compilation + EV/WHQL attestation signing for public production distribution (Tier 1 works out-of-the-box with zero signing fees).

## Quick Start (Local UI & CLI)

```powershell
# Launch the interactive dark-mode local dashboard (strictly 127.0.0.1 loopback)
.\target\bloodtest.exe ui
# Open http://127.0.0.1:4991/ in your browser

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
.\target\bloodtest.exe check-scam "URGENT: Windows Defender alert! Call Microsoft Support"
.\target\bloodtest.exe audit-vpn my-tunnel.conf

# File scan + encrypted quarantine + signed feeds
.\target\bloodtest.exe scan README.md
.\target\bloodtest.exe scan suspicious.ps1 --quarantine --vault C:\path\to\vault
.\target\bloodtest.exe quarantine list --vault C:\path\to\vault
.\target\bloodtest.exe feed test-sign community.btfeed
.\target\bloodtest.exe feed verify community.btfeed --pubkey <64-hex>

# Background protection daemon (single sweep + canary + quarantine)
.\target\bloodtest-daemon.exe --once --watch C:\path\to\watch --quarantine

# Build feed bundle with Clean-Corpus Zero-FP Gate
.\target\bloodtest-feedbuild.exe --out community.btfeed

# Build Browser Guard WebAssembly engine
.\browser-guard\build-wasm.ps1
```

## Build & Test From Source

```powershell
blood load .
blood check
blood lint
blood test --all-reaching
```

## License

[MIT](LICENSE) — Copyright (c) 2026 499apps.
