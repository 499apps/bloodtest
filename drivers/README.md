# BloodTest Tier-2 Kernel Drivers

BloodTest uses a **two-tier** protection model:

- **Tier 1 (Zero-Driver, Default):** Pure Blood + OS user-mode APIs. Works immediately with zero paid signing certificates on Windows, Linux, and macOS.
- **Tier 2 (Ring-0 Kernel Parity):** Thin, auditable C/Objective-C kernel shims sharing one ABI header generated from Blood (`drivers/abi-gen` → `drivers/include/bt_driver_abi.h`).

| Platform | Driver | Parity Role | Signing Requirement |
|---|---|---|---|
| Windows | `windows/fs_minifilter/` | File System Minifilter (`FltRegisterFilter`, pre-create/pre-write/rename, VSS guard) | Dev: Test Signing; Public: EV + Microsoft WHQL Attestation |
| Windows | `windows/net_wfp/` | WFP Callout (`FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`) | Dev: Test Signing; Public: EV + WHQL |
| Windows | `windows/proc_guard/` | `PsSetCreateProcessNotifyRoutineEx` + `ObRegisterCallbacks` self-protection + `CmRegisterCallbackEx` | Dev: Test Signing; Public: EV + WHQL |
| Windows | `windows/elam/` | Early Launch Anti-Malware boot-driver audit | Microsoft MVI membership for production |
| Linux | `linux-ebpf/bt_lsm.bpf.c` | CO-RE eBPF LSM (`bprm_check_security`, `file_open`, `socket_connect`) | **Zero signing fees** |
| macOS | `macos-es/bt_es_bridge.m` | EndpointSecurity + NetworkExtension host bridge | Apple ES entitlement for notarized public builds |

## Regenerating the Shared C11 ABI Header

The canonical header lives at `drivers/include/bt_driver_abi.h` and matches `bt_abi_gen.emit_c11_header()`. Run `blood test drivers/abi-gen/` to validate ABI consistency.
