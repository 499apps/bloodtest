# Verified Baseline CVE Advisories

Every baseline advisory shipped in `scripts/fetch-cve-feed.mjs` (`BASELINE_ADVISORIES`) and `packages/engine-vuln/bt_vuln.blood` (`default_db`) is verified against a verbatim downloaded copy of its official record stored in `tests/fixtures/official-cves/`. Automated test `PR5-Fix1` in `tests/gate0c-reliability.test.mjs` asserts that product, fixed version, rule, CVSS score, severity, and CISA KEV status match these saved records on every CI run.

**Rule:** Never write or edit a CVE entry from memory. Save the official record first and update the test fixture alongside the entry.

## Current Baseline Entries (13 in `fetch-cve-feed.mjs`, 11 in `bt_vuln.blood`)

| CVE ID | Product | Ecosystem | Fix Rule | CVSS v3.1 | Severity | CISA KEV | Official Source(s) |
|---|---|---|---|---|---|---|---|
| `CVE-2025-0411` | `7-zip` | `windows_app` | `< 24.09` | 7.0 | `high` | **true** | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-0411) · [CVE.org](https://www.cve.org/CVERecord?id=CVE-2025-0411) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| `CVE-2024-7971` | `chrome` | `windows_app` | `< 128.0.6613.84` | 9.6 | `critical` | **true** | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-7971) · [CVE.org](https://www.cve.org/CVERecord?id=CVE-2024-7971) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| `CVE-2024-9680` | `firefox` | `windows_app` | `< 131.0.2` | 9.8 | `critical` | **true** | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-9680) · [CVE.org](https://www.cve.org/CVERecord?id=CVE-2024-9680) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| `CVE-2024-11477` | `7-zip` | `windows_app` | `< 24.07` | 7.8 | `high` | false | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-11477) · [CVE.org](https://www.cve.org/CVERecord?id=CVE-2024-11477) |
| `CVE-2023-38831` | `winrar` | `windows_app` | `< 6.23` | 7.8 | `high` | **true** | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-38831) · [CVE.org](https://www.cve.org/CVERecord?id=CVE-2023-38831) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| `CVE-2023-47359` | `vlc` | `windows_app` | `< 3.0.20` | 9.8 | `critical` | false | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-47359) · [CVE.org](https://www.cve.org/CVERecord?id=CVE-2023-47359) |
| `CVE-2026-34626` | `adobe-acrobat` | `windows_app` | `< 26.001.21431` | 6.3 | `medium` | false | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-34626) · [CVE.org](https://www.cve.org/CVERecord?id=CVE-2026-34626) |
| `CVE-2022-3602` | `openssl` | `system` | `< 3.0.7` | 7.5 | `high` | false | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-3602) · [CVE.org](https://www.cve.org/CVERecord?id=CVE-2022-3602) |
| `CVE-2024-43796` | `express` | `npm` | `< 4.20.0` | 5.0 | `medium` | false | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-43796) · [CVE.org](https://www.cve.org/CVERecord?id=CVE-2024-43796) |
| `CVE-2023-49083` | `cryptography` | `pypi` | `< 41.0.6` | 5.9 | `medium` | false | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-49083) · [CVE.org](https://www.cve.org/CVERecord?id=CVE-2023-49083) |
| `CVE-2023-26964` | `h2` | `cargo` | `< 0.3.17` | 7.5 | `high` | false | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-26964) · [GHSA-f8vr-r385-rh5r](https://github.com/advisories/GHSA-f8vr-r385-rh5r) |
| `CVE-2024-32002`¹ | `git` | `windows_app` | `< 2.45.1` | 9.0 | `critical` | false | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-32002) · [CVE.org](https://www.cve.org/CVERecord?id=CVE-2024-32002) |
| `CVE-2024-31497`¹ | `putty` | `windows_app` | `< 0.81` | 5.9 | `medium` | false | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-31497) · [CVE.org](https://www.cve.org/CVERecord?id=CVE-2024-31497) |

¹ Included in `scripts/fetch-cve-feed.mjs` (`BASELINE_ADVISORIES`). `packages/engine-vuln/bt_vuln.blood` (`default_db`) ships the first 11 entries.

## Removed / Replaced Incorrect Entries (PR #5 Review)

| Wrong CVE ID | Wrongly Labeled As | Actual Official Subject | Action Taken |
|---|---|---|---|
| `CVE-2024-4577` | curl | PHP CGI argument injection | Removed |
| `CVE-2024-3094` | Notepad++ | xz / liblzma backdoor | Removed |
| `CVE-2024-6778` | PuTTY | Google Chrome | Replaced with `CVE-2024-31497` (PuTTY ECDSA nonce flaw fixed in `0.81`) |
| `CVE-2024-21626` | Wireshark | runc container breakout | Removed |
| `CVE-2024-38063` | Microsoft Edge | Windows TCP/IP RCE | Removed |
| `CVE-2024-6484` | LibreOffice | Rejected Bootstrap record | Removed |
| `CVE-2024-4181` | Adobe Acrobat | `run-llama/llama_index` (in both script & `bt_vuln.blood`) | Replaced with `CVE-2026-34626` (Adobe Acrobat/Reader) |
