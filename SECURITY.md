# Security Policy

## Zero-Telemetry Commitment

Vela Shield is strictly **local-first and zero-telemetry**. It does not collect analytics, usage stats, hardware identifiers, browsing history, or silent sample uploads. Any future cloud lookup (such as k-anonymity hash or breach checks) is **strictly opt-in and off by default**.

## Threat Model & Architectural Defenses

1. **Hostile Input Parsing**: Scanners and format inspectors parse attacker-controlled files, archives, URLs, and network traffic.
   - Pure detection packages (`vela_core`, `vela_sigs`, `vela_inspect`, `vela_web`) enforce `caps: []` at compile time—no filesystem, network, process, or environment access.
   - Untrusted-key hash maps must use `std.SecureMap` to prevent HashDoS algorithmic complexity attacks.
   - Every binary parser uses explicit bounds checking, recursion/size caps, and property/fuzz tests (`std.Tape`).
2. **Privilege Separation**:
   - The unprivileged GUI, TUI, and CLI never hold raw quarantine vault keys or kernel driver handles directly.
   - All privileged mutations flow over peer-authenticated local IPC (Windows Named Pipe with strict SDDL ACL; Unix Domain Socket with peer credential verification), gated by Tamper Protection when enabled.
3. **Secret Hygiene**:
   - Quarantine keys, decrypted buffers, and Tamper Protection verifiers must use volatile zeroing (`std.crypto.Secret`) and never be logged.
4. **Supply-Chain Integrity**:
   - Threat-intelligence updates will use offline-rooted Ed25519 signatures and Merkle proofs with atomic staged swaps and rollback on verification failure.
5. **Blood `0.x` Pre-Alpha Cryptography Notice**:
   - Per upstream Blood documentation, `std.crypto`, `pkg/tls`, and related cryptographic primitives in Blood `0.x` are early pre-alpha and unaudited. Before shipping production encrypted quarantine vaults or TUF updaters, cryptographic backends must be audited or delegated to vetted native libraries (e.g., OS CNG/DPAPI, AWS-LC, audited libsodium/ring via explicit `ffi`).

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** on `499apps/vela-shield` (`Security` tab → `Report a vulnerability`). Include:
- Affected package, commit SHA, or release version
- Reproduction steps or minimal proof-of-concept fixture (do **not** attach live destructive malware; use synthetic/benign triggers or encrypted password-protected archives only if explicitly requested)
- Expected vs. actual behavior and security impact

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
