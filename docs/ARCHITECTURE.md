# Vela Shield Architecture

## Design Principles

1. **Zero-GC Memory Safety & Least Privilege**: Pure detection engines run with `caps: []` in Blood—the compiler statically forbids filesystem, network, process, environment, or clock access inside parsers and rule evaluators.
2. **Windows-First, Cross-Platform Core**: All core logic is OS-agnostic Blood; platform specifics live behind `service` traits in `packages/platform-api` and platform adapter packages.
3. **Deterministic Testability**: Every OS boundary can be substituted via `provide { ... }` layers (`std.sys.MemFs`, mock `ProcessProbe`, mock `PersistenceProbe`, mock `FirewallControl`) for fuzzing, property testing, and `pkg/verify` model checking.
4. **Privilege Separation**: Unprivileged UI/TUI/CLI processes communicate with the privileged daemon strictly via versioned, peer-authenticated local IPC.
5. **Single Source of ABI Truth**: Tier-2 kernel driver structs are defined once in Blood (`@repr(C) @derive(abi.C)`) and exported as C11 headers via `drivers/abi-gen`.

## Workspace Layout

### Current Vertical Slice (Phase 0 / Phase 1)

```text
vela-shield/
├── workspace.blood                 # Pinned toolchain + workspace members
├── packages/
│   ├── core-types/      (vela_core, caps: [])     # Severity, Verdict, Detection, AllowRule
│   ├── platform-api/    (vela_platform, caps: []) # OS service traits + deterministic mocks
│   ├── engine-signatures/(vela_sigs, caps: [])    # Hash index, literal/wildcard patterns, entropy
│   ├── engine-inspect/  (vela_inspect, caps: [])  # File magic, PE32/PE32+, script/VSS heuristics
│   ├── engine-web/      (vela_web, caps: [])      # URL normalizer, domain filter, phishing heuristics
│   └── cli/             (vela_cli)                # CLI runner (scan, check-url, version, help)
```

### Target v1.0 Architecture (Phases 1–7)

```text
packages/
├── core-types/            # Pure domain types
├── platform-api/          # Blood service traits for OS hooks
├── engine-signatures/     # Mmap hash/bloom, SIMD Aho-Corasick, YARA compiler & VM
├── engine-inspect/        # pkg/binfmt PE/ELF/Mach-O, archives, PDF/OOXML, script deobfuscator
├── engine-heuristics/     # Structural scoring, pure-Blood GBDT ML, PUP/PUM, AdwCleaner, Rootkit
├── engine-ransomware/     # Canary files, entropy/velocity state machine, CoW rollback
├── engine-web/            # Radix trie URL/IP/domain/DNS/SNI filter (native + wasm32)
├── engine-exploit/        # Shielded app profiles, mitigations, injection/LOLBin detector
├── engine-bruteforce/     # Auth log parser, sliding-window IP blocker, firewall sync
├── quarantine/            # Encrypted vault, transactional rollback journal
├── threat-intel/          # TUF Ed25519 + Merkle verifier, delta patcher, atomic DB swap
├── advisor/               # Trusted Advisor posture, OSV vuln check, opt-in k-anon breach check
├── ipc/                   # Length-prefixed binary IPC (Named Pipes / UDS + peer auth)
├── platform-windows/      # ETW, WFP BFE, AMSI, WinVerifyTrust, Registry/Tasks/WMI/SCM/WSC
├── platform-linux/        # fanotify, procfs, nftables, libbpf bridge, systemd, journald
├── platform-macos/        # FSEvents, pf, EndpointSecurity/NE bridge, launchd
├── daemon/                # Privileged service: shields, scheduler, Play Mode, Tamper PIN
├── cli/                   # CLI + interactive pkg/tui dashboard + JSON/SIEM output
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
  -> Stage 0: Fast Path (allow-list, signature trust cache, clean inode/mtime cache, hash index)
  -> Stage 1: Format & Container Unpacking (bounded depth/ratio, zip-bomb proof)
  -> Stage 2: Pattern Engine (SIMD Aho-Corasick + Blood YARA VM)
  -> Stage 3: Heuristics & Offline Local ML (PE/ELF/Mach-O structural + GBDT)
  -> Stage 4: Optional Opt-In Cloud Lookup (STRICTLY OFF BY DEFAULT, k-anonymity only)
```

## Tier-1 vs. Tier-2 Real-Time Protection

- **Tier 1 (Zero-Driver)**: Works immediately for any open-source user with no paid signing certificates. Uses OS-native user-mode monitoring and filtering (`ReadDirectoryChangesW`/ETW/WFP/AMSI on Windows, `fanotify`/`nftables` on Linux, FSEvents/`pf` on macOS).
- **Tier 2 (Kernel Ring-0)**: Full synchronous pre-create/pre-write, handle-stripping self-protection, and kernel WFP/eBPF/ES parity using thin auditable C drivers sharing `pkg/abi` structs with the Blood daemon.
