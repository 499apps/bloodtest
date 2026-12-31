# BloodTest Browser Guard

> **Status: Experimental (Not Part of v1.0 Checkup Promise Yet)**
>
> - `bloodtest_guard.wasm` is **not** currently built or tracked in CI; you must build it locally with `build-wasm.ps1`.
> - Without the WASM binary, the JS fallback only checks **2 `.invalid` test domains** and sets a `"!"` toolbar badge (no full-page stop screen yet).
> - `content.js` currently includes an experimental cookie-banner auto-reject clicker scheduled for removal in Phase 3 (`R6`).

Zero-telemetry Chromium MV3 (Chrome, Edge, Brave, Vivaldi) and Firefox WebExtension prototype powered by **Blood-compiled `wasm32`** (`packages/wasm-guard` wrapping `bt_web` and `bt_scam`).

## Build the WASM Engine

```powershell
.\browser-guard\build-wasm.ps1
```

## Load Unpacked

- **Chrome / Edge / Brave:** Open `chrome://extensions` → Enable *Developer mode* → *Load unpacked* → select `browser-guard/`.
- **Firefox:** Copy `manifest.firefox.json` over `manifest.json` → `about:debugging` → *Load Temporary Add-on*.
