# BloodTest Architecture

## Design Principles

1. **Unified Home PC Defense-in-Depth**: Combines free and open-source anti-malware and real-time shields, ClamAV second-opinion signatures, Wazuh-style CVE monitoring, OSV-Scanner/Trivy dependency auditing, OpenVAS/Nmap local exposure scanning, HardeningKitty CIS/STIG posture scoring, and Sysinternals Autoruns persistence hunting under one zero-telemetry roof.
2. **Zero-GC Memory Safety & Least Privilege**: Every detection, vulnerability, exposure, hardening, and persistence engine runs with `caps: []` in Blood—the compiler statically forbids filesystem, network, process, environment, or clock access inside parsers and rule evaluators.
3. **Windows-First, Cross-Platform Core**: Core logic is OS-agnostic Blood; live read-only collectors live in `bt_cli` (and future `platform-*` / `daemon` packages behind `service` traits in `packages/platform-api`).
4. **Deterministic Testability**: Every OS boundary can be substituted via `provide { ... }` layers (`std.sys.MemFs`, mock `ProcessProbe`, mock `PersistenceProbe`, mock `FirewallControl`) for fuzzing, property testing, and `pkg/verify` model checking.
5. **Privilege Separation**: Unprivileged UI/TUI/CLI processes communicate with the privileged daemon strictly via versioned, peer-authenticated local IPC.
6. **Single Source of ABI Truth**: Tier-2 kernel driver structs are defined once in Blood (`@repr(C) @derive(abi.C)`) and exported as C11 headers via `drivers/abi-gen`.

## Workspace Layout (12 Packages)

```text
bloodtest/
├── workspace.blood                  # Pinned toolchain + 12 workspace members
├── packages/
│   ├── core-types/      (bt_core, caps: [])      # Severity, Verdict, Detection, AllowRule
│   ├── platform-api/    (bt_platform, caps: [])  # OS service traits + deterministic mocks
│   ├── engine-signatures/(bt_sigs, caps: [])     # SHA-256/pattern engine, entropy, ClamAV .hsb/.ndb
│   ├── engine-inspect/  (bt_inspect, caps: [])   # File magic, PE32/PE32+, script/VSS heuristics
│   ├── engine-web/      (bt_web, caps: [])       # URL normalizer, domain filter, phishing heuristics
│   ├── engine-vuln/     (bt_vuln, caps: [])      # SemVer, CVE/KEV DB, npm/Cargo/PyPI/Go lockfile parsers
│   ├── engine-exposure/ (bt_exposure, caps: [])  # Loopback/LAN scope classifier, netstat parser, port risk scorer
│   ├── engine-hardening/(bt_hardening, caps: []) # HomeSafe & Strict OS posture checks + CIS refs + fix hints
│   ├── engine-autoruns/ (bt_autoruns, caps: [])  # Persistence audit, LOLBin/IFEO/masquerade, reg + schtasks parsers
│   ├── threat-intel/    (bt_intel, caps: [])     # Ed25519 `.btfeed` signer, fail-closed verifier, multi-DB loader
│   ├── quarantine/      (bt_quarantine, caps: [])# ChaCha20-Poly1305 AEAD vault, crash-safe quarantine/restore/purge
│   └── cli/             (bt_cli)                 # Live Windows collectors + health/audit/scan/quarantine/feed CLI
```

### Target v1.0 Additions (Phases 2–7)

```text
packages/
├── engine-heuristics/     # Structural scoring, pure-Blood GBDT ML, PUP/PUM, Adware/PUP Cleaner, Rootkit
├── engine-ransomware/     # Canary files, entropy/velocity state machine, CoW rollback
├── engine-exploit/        # Shielded app profiles, mitigations, injection/LOLBin detector
├── engine-bruteforce/     # Auth log parser, sliding-window IP blocker, firewall sync
├── quarantine/            # Encrypted vault, transactional rollback journal
├── threat-intel/          # TUF Ed25519 + Merkle verifier (AV + ClamAV + CVE/OSV + Web feeds)
├── ipc/                   # Length-prefixed binary IPC (Named Pipes / UDS + peer auth)
├── platform-windows/      # ETW, WFP BFE, AMSI, WinVerifyTrust, Registry/Tasks/WMI/SCM/WSC
├── platform-linux/        # fanotify, procfs, nftables, libbpf bridge, systemd, journald
├── platform-macos/        # FSEvents, pf, EndpointSecurity/NE bridge, launchd
├── daemon/                # Privileged service: shields, scheduler, Play Mode, Tamper PIN
├── gui/                   # Native GPU desktop app (pkg/ui) + tray + notifications
├── wasm-guard/            # wasm32 @export wrapper of engine-web for Browser Guard
└── vpn-wireguard/         # Optional modular BYO-WireGuard client + kill switch
drivers/
├── abi-gen/               # Blood pkg/abi -> C11 header generator
├── windows/               # fs_minifilter.sys, net_wfp.sys, proc_guard.sys, elam.sys
├── linux-ebpf/            # CO-RE eBPF LSM & tracepoints
└── macos-es/              # Thin EndpointSecurity / NetworkExtension bridge
browser-guard/             # Chromium MV3 + Firefox WebExtension
intel-pipeline/            # Automated open-feed compiler & Ed25519 signer
installers/                # MSIX/InnoSetup, DMG/PKG, DEB/RPM/AppImage
```

## Multi-Stage Detection Pipeline

```text
Input (File / Memory / Stream)
  -> Stage 0: Fast Path (allow-list, signature trust cache, clean inode/mtime cache, hash index + ClamAV HSB)
  -> Stage 1: Format & Container Unpacking (bounded depth/ratio, zip-bomb proof)
  -> Stage 2: Pattern Engine (SIMD Aho-Corasick + ClamAV NDB + Blood YARA VM)
  -> Stage 3: Heuristics & Offline Local ML (PE/ELF/Mach-O structural + GBDT)
  -> Stage 4: Optional Opt-In Cloud Lookup (STRICTLY OFF BY DEFAULT, k-anonymity only)
```

## Tier-1 vs. Tier-2 Real-Time Protection

- **Tier 1 (Zero-Driver)**: Works immediately for any open-source user with no paid signing certificates. Uses OS-native user-mode monitoring and filtering (`ReadDirectoryChangesW`/ETW/WFP/AMSI on Windows, `fanotify`/`nftables` on Linux, FSEvents/`pf` on macOS).
- **Tier 2 (Kernel Ring-0)**: Full synchronous pre-create/pre-write, handle-stripping self-protection, and kernel WFP/eBPF/ES parity using thin auditable C drivers sharing `pkg/abi` structs with the Blood daemon.
