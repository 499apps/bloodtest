# BloodTest Browser Guard

Zero-telemetry Chromium MV3 (Chrome, Edge, Brave, Vivaldi) and Firefox WebExtension powered by **Blood-compiled `wasm32`** (`packages/wasm-guard` wrapping `bt_web` and `bt_scam`).

## Build the WASM Engine

```powershell
.\browser-guard\build-wasm.ps1
```

## Load Unpacked

- **Chrome / Edge / Brave:** Open `chrome://extensions` → Enable *Developer mode* → *Load unpacked* → select `browser-guard/`.
- **Firefox:** Copy `manifest.firefox.json` over `manifest.json` → `about:debugging` → *Load Temporary Add-on*.
