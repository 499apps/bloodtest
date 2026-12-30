# BloodTest v1.0 Roadmap

All phases are now implemented across the **26-package Blood workspace**, `browser-guard/`, `drivers/`, `installers/`, and `.github/workflows/`.

| Phase | Scope | Status |
|---|---|---|
| **Phase 0** | Toolchain (Blood `0.0.28` + LLVM `23.1.7`), public repo `499apps/bloodtest`, MIT license, docs, 3-OS CI | Done |
| **Phase 1** | Core engines: `bt_core`, `bt_platform`, `bt_sigs` (+ ClamAV `.hsb`/`.ndb`), `bt_inspect`, `bt_web`, `bt_vuln` (+ lockfiles), `bt_exposure`, `bt_hardening`, `bt_autoruns` (+ `schtasks` CSV), `bt_intel` (Ed25519 `.btfeed`), `bt_feedbuild` (Zero-FP Gate) | Done |
| **Phase 2** | `bt_quarantine` (ChaCha20-Poly1305 AEAD vault), `bt_adw` (HOSTS/proxy/PUP), `bt_rootkit` (cross-view/drivers/ADS), Windows context-menu installer | Done |
| **Phase 3** | `bt_ransom` (canary + entropy + CoW), `bt_exploit` (shielded apps/LOLBins/LSASS), `bt_bruteforce`, `bt_policy` (Argon2id PIN, Scheduler, Play Mode), `bt_ipc`, `bt_daemon` | Done |
| **Phase 4** | Interactive zero-CDN dark-mode dashboard UI (`bt_webui` + `bloodtest ui` on `127.0.0.1:4991`) | Done |
| **Phase 5** | Browser Guard (`bt_wasm_guard` compiled to `wasm32` + Chromium/Firefox MV3 extension + ad/tracker/miner rules) | Done |
| **Phase 6** | Tier-2 Kernel Driver ABI generator (`drivers/abi-gen` → `bt_driver_abi.h`) + Windows WDK (`fs_minifilter`, `net_wfp`, `proc_guard`, `elam`), Linux CO-RE eBPF LSM, macOS EndpointSecurity scaffolds | Done |
| **Phase 7** | `bt_scam` (offline scam guard + HIBP k-anon), `bt_vpn` (BYO-WireGuard auditor + kill-switch), installers (`installers/`), automated feed CI (`.github/workflows/intel-feed.yml`) | Done |

## Post-v1.0 Hardening Backlog
- Independent security audit & replacing unaudited pre-alpha `std.crypto` with audited OS/native backends (Windows CNG/DPAPI, AWS-LC).
- WDK compilation + EV/WHQL attestation signing for public Tier-2 Windows `.sys` drivers.
- Live upstream feed sync (YARA-Forge, Abuse.ch URLhaus/ThreatFox, NVD/OSV, CISA KEV) into `.github/workflows/intel-feed.yml`.
- Native GPU desktop shell (`pkg/ui`) wrapping the same `bt_daemon` IPC protocol.
