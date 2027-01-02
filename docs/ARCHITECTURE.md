# BloodTest Architecture

## Design Principles

1. **Works Beside Microsoft Defender**: BloodTest is a free, zero-telemetry PC security checkup tool. It complements Microsoft Defender with read-only posture checks, exposure visibility, software CVE checks, scam checks, and opt-in quarantine — it never claims to replace Defender or act as real-time antivirus.
2. **Zero-GC Memory Safety & Least Privilege**: Core detection, vulnerability, exposure, hardening, persistence, vault, and UI-parsing packages compile with `caps: []` in Blood — statically forbidden from touching filesystem, network, process, environment, or clock APIs.
3. **Windows 11 x64 First**: Live collectors and DPAPI key protection target Windows 11 x64. Core packages remain OS-agnostic Blood and compile/test on Linux and macOS CI.
4. **Deterministic Testability**: OS boundaries sit behind `provide { ... }` layers (`std.sys.MemFs`, `std.sys.Random.Fixed`, mock probes) so parsers and safety logic can be unit-tested and fuzzed deterministically.
5. **Fail-Closed Local Security**:
   - Vault keys go through a single shared service (`bt_keys`: Windows DPAPI `CurrentUser` via stdin-piped PowerShell, cross-process `vault.key.lock`, 16-hex `key_id`, durable writes, read-back verification, zero-key rejection, safe legacy migration).
   - Quarantine durably writes blob + metadata, reads both back, decrypts, verifies SHA-256, and only then removes the original (with a per-scan in-memory `UnremovedBackupIndex` so vault metadata is read at most once per scan).
   - `packages/key-service/bt_guard.blood` normalizes Windows 8.3 short names via cached Win32 `GetLongPathNameW`, separates transient sharing/lock violations (Windows errors `32`/`33`, retried briefly for ~2.4 s) from `permission_denied` (error `5`, never retried), re-verifies file bytes before fallback deletion, and explains refusals/failures honestly with live post-failure presence checks.
   - If final removal fails or the process crashes before removal, records are stored honestly as `original_not_removed` and listed under `needs_attention` (`quarantine list` checks original paths only for these records, reporting `original_gone_backup_kept` or `original_presence_unknown` without auto-deleting backups). Post-removal metadata update failures are reported explicitly as removed with backup kept.
   - Windows posture & proxy collector (`packages/cli/bt_cli_collectors.blood`) Base64-encodes (UTF-8) every registry value in PowerShell, decodes strictly in Blood (`std.enc.base64_decode_vec` + `std.text.from_utf8`), stops parsing security settings immediately at the first `PROXY_*` line, marks duplicate setting IDs as `RegEntryState.Duplicate` (fail-closed `Unknown`/`Failed`), and triggers the `sc.exe query WinDefend` fallback solely from parsed records (`should_run_sc_fallback`, passing `sc_av_running: Option<bool>` instead of appending raw lines).
   - Local Web UI binds `127.0.0.1` only, validates `Host` and `Origin`, requires a random session token (`HttpOnly; SameSite=Strict` cookie + CSRF header on `POST /api/scan` and `POST /api/refresh`), caps headers at 16 KB, serves clients concurrently via `PoolTasks` + `Channel<std.os.Fd>` with a 2-second non-blocking read timeout and `send_all` loop (returns `503 Service Unavailable` with `Retry-After: 1` when full), loads verified threat-intel feeds **once at startup** (zero per-connection payload clones or per-request re-parses), shares a per-area `std.sync.Mutex` coalescing checkup cache with `std.sync.Atomic<u64>` generation invalidation (`checked_at` + `cache_generation` in JSON, `POST /api/refresh`, `?refresh=1`), retries HTTP `503` up to **3 times** honoring `Retry-After`, displays **"Not checked"** + **"Try again"** on persistent errors or malformed JSON across all 8 endpoints (never `0` or `"All clear"`), preserves earlier results with an alert banner when `POST /api/refresh` fails, renders dashboard sections progressively so slow or failed areas never block others, and displays `#feed-warn` when a loaded threat-intel feed is stale (> 7 days) or future-dated (> 1 hour). `BLOODTEST_TRACE_CMDS=1` emits read-only `[bt-cmd]` collector command labels to stderr for process-count verification.
   - Pure-Blood signature scanning (`packages/engine-signatures/bt_sigs.blood`, `caps: []`) compiles pattern sets with `> 2` rules into a bounded-memory single-pass Aho-Corasick DFA (`AC_MAX_ANCHOR_LEN = 8`, `AC_MAX_DFA_STATES = 16384` = **16 MiB** max dense transition table, `AC_MAX_OUT_ENTRIES = 262144`). Anchor selection avoids repeated common bytes (`0x00`, `0xFF`, `0x20`, `0x90`); scanning prunes matched and `max_offset`-expired rules per state with lazy compaction, checks one distinctive non-anchor byte first, and exits early when `remaining == 0`. Rules exceeding either cap are stripped from every state's `state_outs` slice and pre-marked `done` without reducing `remaining` so they never stop the scan early, then run in `fallback_rules` with an exact 256-byte presence prefilter (`<= 2` rules take the direct fast path; `scan_bytes_naive` retained for parity testing). Scans get slower above about **2,000 unrelated rules** because extra rules use the slower fallback check.
   - Signed threat-intel bundles use Ed25519 **`.btfeed` / `.btfeed.gz` V2** (13-column advisory rows with explicit start+end version ranges and source tags; V2 12-column and V1 9-column readable; gzip decoded with a strict 64 MiB unpacked cap and verified before writing/loading; unknown formats or damaged column-13 syntax rejected, while well-formed unknown source tags are accepted as `unknown` for forward compatibility). Anti-downgrade state is stored **per publisher public key** (`<64-hex-pubkey>=<version>`) in `bloodtest-feed.state` (overridable via `--state-file` / `BLOODTEST_FEED_STATE`). Empty/damaged state files fail closed; read-only folders on `feed verify` warn without failing verification.

## Workspace Layout (27 Packages in `workspace.blood`)

```text
bloodtest/
├── workspace.blood                  # Pinned Blood 0.0.28 + 27 workspace members
├── packages/
│   ├── core-types/        (bt_core, caps: [])        # Works — Severity, Verdict, Detection, AllowRule
│   ├── platform-api/      (bt_platform, caps: [])    # Works — OS service traits + deterministic mocks
│   ├── engine-signatures/ (bt_sigs, caps: [])        # Works (EICAR built-in; optional signed feeds)
│   ├── engine-inspect/    (bt_inspect, caps: [])     # Works — Magic bytes, PE32/PE32+, script heuristics
│   ├── engine-web/        (bt_web, caps: [])         # Works (4 .invalid built-in; real feeds Planned)
│   ├── engine-vuln/       (bt_vuln, caps: [])        # Works (12 verified CVEs / 21 ranges, Git .windows.N, Could not compare)
│   ├── engine-exposure/   (bt_exposure, caps: [])    # Works — Loopback/LAN scope, netstat parser
│   ├── engine-hardening/  (bt_hardening, caps: [])   # Works — HomeSafe & Strict posture checks
│   ├── engine-autoruns/   (bt_autoruns, caps: [])    # Works — Run/Winlogon/AppInit/Tasks audit
│   ├── engine-adware/     (bt_adw, caps: [])         # Works — HOSTS/proxy/PUP name checks
│   ├── engine-ransomware/ (bt_ransom, caps: [])      # Experimental — Canary file helper
│   ├── engine-rootkit/    (bt_rootkit, caps: [])     # Works — Driver path drop-zone check
│   ├── engine-scam/       (bt_scam, caps: [])        # Works — Offline scam text heuristics
│   ├── threat-intel/      (bt_intel, caps: [])       # Works — Ed25519 .btfeed signer & verifier
│   ├── key-service/       (bt_keys, Fs/Env/Rnd/Proc) # Works — Unified DPAPI / protected vault key service
│   ├── quarantine/        (bt_quarantine, caps: [])  # Works — ChaCha20-Poly1305 verified vault
│   ├── webui/             (bt_webui, caps: [])       # Works — Zero-CDN HTML/CSS/JS + strict HTTP/R2 helpers
│   ├── intel-builder/     (bt_feedbuild)             # Works — Zero-FP Gate + .btfeed compiler
│   ├── cli/               (bt_cli, 7 shipped + 2 test) # Works — CLI, authenticated dashboard & test harness
│   ├── daemon/            (bt_daemon)                # Experimental — Manual --once flat-folder sweep (64 MiB limit, daemon.jsonl, exit 0/1/2/3)
│   ├── ipc/               (bt_ipc, caps: [])         # Experimental — IPC framing types
│   ├── wasm-guard/        (bt_wasm_guard)            # Experimental — wasm32 wrapper (CI build Planned Phase 3)
│   ├── vpn-wireguard/     (bt_vpn, caps: [])         # Paused / Experimental
│   ├── engine-exploit/    (bt_exploit, caps: [])     # Paused / Experimental (not wired)
│   ├── engine-bruteforce/ (bt_bruteforce, caps: [])  # Paused / Experimental (not wired)
│   └── policy/            (bt_policy, caps: [])      # Paused / Experimental (not wired)
└── drivers/
    ├── abi-gen/           (bt_abi_gen)               # Paused / Experimental — C11 ABI header generator
    ├── windows/           # Paused / Experimental WDK scaffolds (unbuilt, unsigned)
    ├── linux-ebpf/        # Paused / Experimental eBPF LSM scaffold
    └── macos-es/          # Paused / Experimental EndpointSecurity scaffold
```

## Split CLI Package Layout (`packages/cli/`)

7 shipped CLI modules plus 2 test modules:
- `bt_cli.blood` — Entry point (`main`), `VERSION`, `help_text`, generic flag helpers
- `bt_cli_format.blood` — `json_escape` and text/JSON output formatters
- `bt_cli_collectors.blood` — Read-only Windows collectors (grouped `.NET Registry` posture + proxy, `ServiceController` / `sc.exe`, `netstat.exe`, `Schedule.Service` / `schtasks.exe`, lockfiles), UTC timestamp & JSON metadata helpers (`format_utc_iso_now`, `inject_json_meta`), and `evaluate_health_collections_with_db`
- `bt_cli_scan.blood` — File walker (64 MiB / depth-32 limits), `run_scan_path_with_db`, `cmd_scan` (DPAPI key, `bt_guard.blood` check, per-file prompt)
- `bt_cli_quarantine.blood` — `quarantine list | restore [--all --to-dir <dir>] [--overwrite] [--json] | purge` (via `bt_keys`)
- `bt_cli_feed.blood` — `feed test-sign | verify | sync` (HTTPS static download, 30 s `curl` / 45 s outer timeout, V1/V2 Ed25519 verify, per-pubkey `--state-file`, read-only warning, stale/future-date warnings, lightweight `FeedHealthMeta` dashboard injector)
- `bt_cli_web.blood` — Demo routes, authenticated request router (R2), startup-only feed DB load, per-area `std.sync.Mutex` coalescing `CheckupCache` + `POST /api/refresh` + concurrent `/api/health` area lookups (N10), concurrent `PoolTasks` server with `send_all` and `503` backpressure (N6)
- `bt_cli_harness.blood` — Test-only collector-fault & version-audit harness binary (`bloodtest-test-harness`, never packaged)
- `bt_cli_tests.blood` — Unit tests for CLI parsing and formatting

## Known Limitations (Honest Status)

- Blood `0.x` (including `std.crypto`) is early pre-alpha and **unaudited**.
- Built-in detection signatures cover EICAR plus basic PE/script heuristics until Phase 1 ships a bundled, license-audited signed feed.
- Windows kernel drivers under `drivers/` are unbuilt scaffolds requiring WDK compilation and EV/WHQL signing.
