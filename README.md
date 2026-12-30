# Vela Shield

**100% open-source, zero-telemetry, local-first Malwarebytes replacement written in [Blood](https://github.com/anomalyco/blood).**

Part of the [499apps](https://github.com/499apps) Vela family (`vela-bookmarks`, `vela-messages`, `vela-shield`).

> **Status:** Early active development (Phase 0 & Phase 1 vertical slice). Blood itself is early pre-alpha (`0.x`). Do not rely on Vela Shield as your sole endpoint protection yet.

## Why Blood?

Endpoint security parsers process hostile, untrusted files with elevated privileges—historically one of the highest-impact vulnerability classes in C/C++ antivirus engines. Vela Shield uses Blood to get compiler-enforced safety guarantees:

- **Zero-GC memory safety** without lifetime annotation friction in scanners and format parsers.
- **Compiler-enforced least privilege (`caps: []`)**: pure detection engines (`vela_core`, `vela_sigs`, `vela_inspect`, `vela_web`) declare zero filesystem, network, process, or environment capabilities.
- **Typed effects (`needs { ... }` / `provide { ... }`)**: OS boundaries are cleanly swapped for deterministic in-memory fakes (`std.sys.MemFs`) during unit tests, property tests, and model checking.
- **HashDoS resistance**: untrusted filenames, URLs, domains, and binary keys use `std.SecureMap`.
- **Secret hygiene**: cryptographic keys and Tamper Protection secrets use `std.crypto.Secret` (volatile zero on drop).
- **Adversarial parser budgets**: bounded recursion, zip-bomb caps, and `@budget` / `blood test --fuzz` verification.
- **Native desktop GPU UI, TUI, and WebAssembly** from one language and workspace (same `vela_web` engine compiles to `wasm32` for Browser Guard).

## Two-Tier Protection Model (Windows-First, Cross-Platform)

| Tier | Platforms & Mechanism | Signing Requirements |
|---|---|---|
| **Tier 1 — User-Mode Real-Time** | **Windows:** `ReadDirectoryChangesW`, ETW, WFP user-mode BFE, AMSI, `WinVerifyTrust`, Process Mitigation Policies, Event Log<br>**Linux:** `fanotify` (`FAN_OPEN_PERM`), `nftables`, `journald`<br>**macOS:** FSEvents, `pf`, Unified Log | Zero paid certificates. Works out of the box for every open-source user. |
| **Tier 2 — Kernel Ring-0 Parity** | **Windows (WDK C + `pkg/abi`):** `fs_minifilter.sys`, `net_wfp.sys`, `proc_guard.sys`, optional `elam.sys`<br>**Linux (eBPF CO-RE LSM):** `libbpf` kernel-enforced hooks<br>**macOS:** EndpointSecurity & NetworkExtension bridge | Linux eBPF: zero signing fees.<br>Windows production: EV + WHQL attestation (Test Signing for dev/self-builders).<br>macOS public: Apple ES entitlement. |

## v1.0 Feature Parity Matrix

| Category | Feature | Status |
|---|---|---|
| **Core Detection** | Signature DB (hash + literal + hex-wildcard) & Shannon entropy | Phase 1 slice implemented |
| **Core Inspection** | Format classifier, PE32/PE32+ static heuristics, script/dropper & VSS-tamper heuristics | Phase 1 slice implemented |
| **Web Protection** | URL normalizer, domain-suffix trie/map, category filter, phishing heuristics, allow-list | Phase 1 slice implemented |
| **Scanners** | Threat, Quick/Hyper, Custom, Context Menu, Rootkit cross-view, AdwCleaner parity | Planned (Phases 1–2) |
| **Quarantine & Control** | Encrypted vault (`XChaCha20-Poly1305`), atomic rollback, per-shield Allow-List, PUP/PUM policy | Planned (Phase 2) |
| **Real-Time Shields** | Malware, Ransomware (CoW rollback), Web, Exploit, Brute Force, Self-Protection, Tamper PIN | Planned (Phases 3 & 6) |
| **Automation & UX** | Scan Scheduler, Play Mode, Trusted Advisor, System Tray, SIEM/Syslog/OTel logs | Planned (Phases 3–4) |
| **Interfaces** | CLI (`vela-shield`), interactive TUI (`pkg/tui`), Native GPU GUI (`pkg/ui`) | CLI slice implemented; GUI/TUI planned (Phase 4) |
| **Browser Guard** | Chromium MV3 + Firefox WebExtension powered by Blood `wasm32` | Planned (Phase 5) |
| **Kernel Drivers** | WDK (`fs_minifilter`, `net_wfp`, `proc_guard`, `elam`), Linux eBPF LSM, macOS ES/NE | Planned (Phase 6) |
| **Ecosystem Extras** | BYO-WireGuard Privacy VPN, OSV Vulnerability Scanner, k-anon Breach Monitor, Scam Guard | Planned (Phase 7) |

## Quickstart

### Prerequisites
- **Blood `0.0.28`** (pinned in `workspace.blood`)
- **LLVM Clang 16+** & linker (`lld-link` + VS Build Tools + Windows SDK on Windows; system Clang on Linux; Xcode CLT on macOS)

### Build & Test

```sh
blood load .
blood check
blood lint
blood test
blood build vela_cli.main -o target/vela-shield
```

### CLI Usage (Current Vertical Slice)

```sh
blood run vela_cli.main -- version
blood run vela_cli.main -- help
blood run vela_cli.main -- scan README.md --json
blood run vela_cli.main -- check-url https://phishing.test.invalid/login --json
```

Exit codes: `0` clean, `1` threats detected, `2` error or invalid arguments.

## License

[MIT](LICENSE) — Copyright (c) 2026 499apps.
