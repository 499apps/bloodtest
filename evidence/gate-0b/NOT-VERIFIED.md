# Gate 0b — Not Verified / Platform Notes

Items that could not be fully verified on this local Windows workstation or that depend on host configuration:

- **Symlink into `FakeWindowsLongName` (N5) and symlink skip (N4)**:
  - On unprivileged Windows without Developer Mode, `fs.symlinkSync` may throw `EPERM` and that sub-check is skipped gracefully on Windows; it runs unconditionally on Linux (`ubuntu-latest`) and macOS (`macos-15`) CI runners.
- **NTFS 8.3 short-path refusal (N5)**:
  - Executes only when the local NTFS volume has 8.3 short-name generation enabled (`for %I in (...) do @echo %~sI` contains `~`).
- **PowerShell 7 -> 5.1 `PSModulePath` edge case (N5)**:
  - Fixed and verified locally by isolating `PSModulePath` via `[Environment]::GetFolderPath('System')` and explicitly importing `Microsoft.PowerShell.Security.psd1`. Verified in Windows CI runner under `pwsh`.
- **N1 native macOS/Linux check**:
  - Verified on `ubuntu-latest` and `macos-15` GitHub Actions runners (`complete=false`, `health_score=null`, exit `3`).
- **N2 50-round concurrent DPAPI stress**:
  - Verified locally on Windows (real DPAPI `vault.key.dpapi`, 50 rounds × 8 concurrent processes, `BLOODTEST_TEST_KEY_DELAY_MS=25`) and on all 3 OS GitHub Actions runners (`ubuntu-latest`, `macos-15`, `windows-latest`).
- **N3 real Windows file-in-use / antivirus lock races**:
  - Pre-delete unchanged check is verified deterministically via `BLOODTEST_TEST_PRE_DELETE_DELAY_MS=1500` modifying the file after `.btqm` creation; OS-level concurrent writer contention outside this hook is not stress-tested.
- **Live Windows Defender / SmartScreen / real `C:\Windows` binaries**:
  - No quarantine test was ever aimed at real Windows OS files or user personal files; signed Microsoft binary protection was verified on a temporary copy of `notepad.exe` (`type=Catalog`, `status=Valid`, `CN=Microsoft Windows`).
