# Security Policy

## Zero-Telemetry Commitment

BloodTest is strictly **local-first and zero-telemetry**. It does not collect analytics, usage stats, hardware identifiers, browsing history, or silent sample uploads. Any future cloud lookup (such as k-anonymity hash or breach checks) is **strictly opt-in and off by default**.

## Threat Model & Architectural Defenses

1. **Hostile Input Parsing**: Scanners and format inspectors parse attacker-controlled files, archives, URLs, and network traffic.
   - Pure detection packages (`bt_core`, `bt_sigs`, `bt_inspect`, `bt_web`) enforce `caps: []` at compile time—no filesystem, network, process, or environment access.
   - Untrusted-key hash maps must use `std.SecureMap` to prevent HashDoS algorithmic complexity attacks.
   - Every binary parser uses explicit bounds checking, recursion/size caps, and property/fuzz tests (`std.Tape`).
2. **Privilege Separation & Local Boundaries**:
   - **Works today:** The CLI (`bloodtest`) and experimental manual-sweep daemon (`bloodtest-daemon`) protect per-user vault keys via `bt_keys` (Windows DPAPI `CurrentUser` scope piped over stdin, or `0600` files elsewhere). The Windows posture and proxy PowerShell collector Base64-encodes (UTF-8) every registry value so untrusted text (e.g., `HKCU` `ProxyServer` containing CR/LF or `|`) cannot inject or override posture lines; the parser stops immediately at `PROXY_*`, accepts each setting ID only once (duplicates fail closed as `Unknown`/`Failed`), and drives the `sc.exe` fallback from parsed records rather than raw substring matching. The local Web UI (`bloodtest ui`) is strictly read-only for quarantine, binds `127.0.0.1` only, checks `Host` and `Origin`, requires a random session cookie (`HttpOnly; SameSite=Strict`), and requires a CSRF header (`X-BloodTest-Token`) plus localhost `Origin` on `POST /api/scan` and `POST /api/refresh`. Setting `BLOODTEST_TRACE_CMDS=1` enables a read-only stderr diagnostic trace of collector command labels (never alters results, scores, or exit codes).
   - **Experimental / Planned:** Peer-authenticated local IPC daemon separation (`packages/ipc`, Windows Named Pipe with SDDL ACL / Unix Domain Socket) and Tamper Protection are not yet wired into shipped binaries. There is no TUI today.
3. **Secret Hygiene**:
   - **Works today:** Vault keys are protected at rest via DPAPI (`CurrentUser`, piped over stdin and never passed in command-line arguments or temp files) or `0600` files, and are never logged.
   - **Planned:** Volatile memory zeroing via `std.crypto.Secret` is not yet used by the current `[u8; 32]` vault-key paths.
4. **Supply-Chain Integrity**:
   - **Works today:** Threat-intel bundles (`.btfeed` / gzip `.btfeed.gz` V2 13-column ranged advisories with source attribution, V2 12-column and V1 backward compatibility, 64 MiB unpacked decompression cap, and `REVIEWED_REMOVALS`) are decoded and verified offline with Ed25519 signatures before use (`bt_intel`, `bloodtest feed verify`, and HTTPS-only `bloodtest feed sync` with a 30-second `curl` timeout / `--max-filesize 67108864` / 45-second outer timeout via `FEED_DOWNLOAD_TIMEOUT_NS`).
   - **Planned (Phase 1):** Merkle proofs and automated staged rollback updaters.
5. **Blood `0.x` Pre-Alpha Cryptography Notice**:
   - Per upstream Blood documentation, `std.crypto`, `pkg/tls`, and related cryptographic primitives in Blood `0.x` are early pre-alpha and unaudited. Before shipping production encrypted quarantine vaults or TUF updaters, cryptographic backends must be audited or delegated to vetted native libraries (e.g., OS CNG/DPAPI, AWS-LC, audited libsodium/ring via explicit `ffi`).

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** on `499apps/bloodtest` (`Security` tab → `Report a vulnerability`). Include:
- Affected package, commit SHA, or release version
- Reproduction steps or minimal proof-of-concept fixture (do **not** attach live destructive malware; use synthetic/benign triggers or encrypted password-protected archives only if explicitly requested)
- Expected vs. actual behavior and security impact

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
