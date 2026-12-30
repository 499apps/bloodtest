# Vela Shield v1.0 Roadmap

All phases below are in scope for **v1.0** (Windows-first, Linux & macOS CI green from Day 1).

## Performance Budgets

| Metric | Target |
|---|---|
| Cached on-access verdict (Stage 0) | `< 2 ms` |
| Threat Scan (clean typical system) | `< 90 s` |
| Idle daemon RAM (Tier 1) | `< 60 MB` |
| Idle daemon CPU | `< 0.5%` |
| Browser Guard `wasm32` module | `< 400 KB` gzipped |
| Clean-corpus false positives (CI gate) | `0` |

## Phases

### Phase 0: Toolchain, Public Repo & CI Foundation (Done)
- Local Windows LLVM (`clang` / `lld-link`) + Blood `0.0.28` toolchain.
- Public `499apps/vela-shield` repo, MIT license, `SECURITY.md`, `CONTRIBUTING.md`, architecture/roadmap docs.
- GitHub Actions CI matrix: `windows-latest`, `ubuntu-latest`, `macos-15`.

### Phase 1: Core Detection, Second-Opinion ClamAV & Home PC Posture Suite (Active)
- Done: `vela_core`, `vela_platform`, `vela_sigs` (incl. ClamAV `.hsb`/`.ndb` importer), `vela_inspect`, `vela_web`, `vela_vuln` (CVE/KEV + npm/Cargo/PyPI/Go lockfiles), `vela_exposure` (local port/LAN audit), `vela_hardening` (`HomeSafe`/`Strict` CIS/STIG), `vela_autoruns` (persistence/IFEO/LOLBin/masquerade), `vela_cli` (`health`, `audit-ports`, `audit-hardening`, `audit-autoruns`, `audit-vulns`, `scan`, `check-url`).
- Next: integrate `pkg/binfmt`, full mmap hash/bloom DB, SIMD Aho-Corasick, YARA-compatible compiler & bytecode VM, archive/PDF/OOXML/script unpackers, pure-Blood GBDT ML scorer (EMBER/BODMAS), and TUF Ed25519 + Merkle `intel-pipeline/` compiling AV + ClamAV + NVD/OSV/KEV + Web feeds with the Clean-Corpus Zero-FP CI Gate.

### Phase 2: Encrypted Quarantine, Atomic Remediation, Allow-List & AdwCleaner
- Encrypted quarantine vault (`XChaCha20-Poly1305` / audited backend + SQLite journal + OS keychain/DPAPI).
- Transactional rollback across files, locked files (reboot delete), registry, tasks, services, WMI, LaunchAgents, systemd, cron.
- Per-shield Allow-List & PUP/PUM policy engine.
- AdwCleaner parity module (adware, toolbars, OEM PUPs, browser prefs, HOSTS/DNS/Winsock repair).
- Rootkit cross-view scanner (raw NTFS MFT vs Win32, hidden PIDs, ADS, unsigned drivers, ESP/boot integrity).
- OS Context Menu Scan extensions (Explorer `IExplorerCommand`, Finder, Nautilus/Dolphin).
- Deep Autoruns collectors (Scheduled Tasks, Services, WMI, Browser Extensions, LaunchAgents, systemd, cron).

### Phase 3: Privileged Daemon, Tier-1 Real-Time Shields, Scheduler, Play Mode & Tamper Protection
- SCM / systemd / launchd daemon with authenticated binary IPC.
- Tier-1 Malware, Ransomware (canaries + entropy/velocity + VSS guard + CoW rollback), Web, Exploit (Process Mitigation Policies + LOLBin/injection), and Brute Force shields.
- Continuous Wazuh-style CVE & posture drift alerting (detects newly vulnerable installed apps or changed firewall/UAC/port states).
- Scan Scheduler (missed-scan catch-up, idle/AC awareness), Play Mode (fullscreen D3D/Vulkan + custom list), Tamper Protection (Argon2id PIN), Trusted Advisor health score.

### Phase 4: Native Desktop GUI (`pkg/ui`), TUI (`pkg/tui`) & System Tray
- Full unified Home PC dashboard: plain-English 0–100 Health Score, one-click Threat Scan, Safe-Fix Hardening wizard, Open Ports viewer, Autoruns reviewer, Outdated Apps/CVE list, Quarantine/History, Protection Settings, Allow-List, Scheduler, Play Mode, Diagnostics.
- Native system tray / menu-bar icon & toast notifications.
- Interactive terminal UI (`pkg/tui`) for servers and power users.

### Phase 5: Browser Guard Extension (`wasm32`)
- Chromium MV3 + Firefox WebExtension powered by Blood-compiled `engine-web`.
- Phishing & scam guard, malware download block, ad/tracker blocking (`declarativeNetRequest` + cosmetic rules), cryptominer blocker, cookie-consent auto-rejector, per-site allow-list, Native Messaging sync with daemon.

### Phase 6: Tier-2 Kernel-Mode Ring-0 Drivers
- Shared C11 ABI header generator (`drivers/abi-gen` via `pkg/abi`).
- Windows WDK drivers: `fs_minifilter.sys`, `net_wfp.sys`, `proc_guard.sys`, optional `elam.sys` + optional Windows Security Center (WSC) integration.
- Linux eBPF CO-RE LSM (`libbpf`, zero signing fees).
- macOS EndpointSecurity & NetworkExtension bridge.

### Phase 7: Installers, Auto-Updater, Ecosystem Modules & v1.0 Launch
- Signed installers & clean uninstallers (MSIX/InnoSetup, DMG/PKG, DEB/RPM/AppImage).
- TUF-verified self-updater with staged rollback.
- Optional LAN/Home-Network active scanner integration (Nmap/OpenVAS companion workflow for router/IoT checks).
- BYO-WireGuard Privacy VPN (Kill Switch, Split Tunneling, DNS Leak Protection).
- Opt-in k-anonymity Breach Monitor & Scam Guard (URL/text/QR).
- External security audit + AMTSO test verification + public v1.0 release.
