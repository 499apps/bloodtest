# Contributing to Vela Shield

Thank you for helping build a 100% open-source, zero-telemetry endpoint security suite in Blood.

## Prerequisites

- **Blood `0.0.28`** (matches `toolchain` in `workspace.blood`)
- **Windows:** Clang 16+, `lld-link.exe` (`winget install LLVM.LLVM`), Visual Studio Build Tools (C++ workload), Windows 10/11 SDK
  - Note: on Blood `0.0.28`, if your checkout sits on a different drive than `%LOCALAPPDATA%\blood\cache` (e.g., `E:` vs `C:`), build to a same-volume path (`blood build vela_cli.main -o "$env:TEMP\vela-shield.exe"`) and copy to `target\vela-shield.exe`.
- **Linux:** glibc 2.27+, Clang 16+
- **macOS:** macOS 15+ Apple Silicon, Xcode Command Line Tools

Clone with LF line endings and no symlinks on Windows:

```sh
git clone -c core.autocrlf=false -c core.eol=lf -c core.symlinks=false https://github.com/499apps/vela-shield.git
```

## Engineering Rules

1. **Least Privilege (`caps: []`)**: Detection engines, type packages, and parsers must declare `caps: []` in `package.blood`. Put OS integrations behind `service` traits in `packages/platform-api`.
2. **Use `std.SecureMap` for Untrusted Keys**: Never store untrusted file paths, domain names, URLs, or binary identifiers in an unseeded `Map` or `Set`.
3. **Never Commit Live Malware**: Use synthetic byte fixtures or construct EICAR test strings dynamically at runtime in tests so contributor workstations and CI runners do not quarantine the repository.
4. **Pure Blood Conventions**:
   - Line comments `//` and `///` only (`/* */` is a syntax error).
   - `let` is mutable by default (do not write `let mut`).
   - Explicit `pub` / `priv` visibility on all items and `pub struct` fields.
   - LF line endings on all `.blood` files.
   - Prefer deterministic `provide { std.sys.MemFs }` tests and property tests (`std.Tape`) over live host mutations.
5. **Pre-PR Verification Gate**:
   ```sh
   blood load .
   blood check
   blood lint
   blood test
   blood build vela_cli.main -o target/vela-shield
   ```
6. **Platform Parity**: Keep CI green across Windows x64, Linux x64, and macOS arm64.
