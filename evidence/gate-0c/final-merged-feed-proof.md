# Final Merged Feed Proof (Local Only — Not Published)

- **Built from:** `tests/fixtures/live-feed-2026123119.btfeed` (signed with throwaway local key, never published or committed)
- **Generated at:** `2027-01-01T19:10:49.982Z`
- **CVE-2024-52006 rows present:** 13

## NVD-Range Preservation Audit (Round 4 Item 3)

| Metric | Count |
|---|---:|
| Eligible NVD ranges tested (excl. withdrawn & `REVIEWED_REMOVALS`) | **89,795** |
| Unpickable ranges | 0 |
| Lost after merge | **0** |
| Lost after exact-row pruning | **0** |
| Lost after 1 routine update | **0** |

### Round 4 Cited Version Regressions (Blood `harness audit-items` on Routine `.btfeed.gz`)

| Check | Product / Version | Expected NVD CVEs | Flagged CVEs | Missing NVD CVEs | Missing Explicit |
|---|---|---:|---:|---:|---|
| `acrobat-24.002.20991` | `adobe-acrobat` `24.002.20991` | 99 | 197 | **0** | none |
| `acrobat-23.008.20470` | `adobe-acrobat` `23.008.20470` | 132 | 231 | **0** | none |
| `firefox-52.0.2` | `firefox` `52.0.2` | 1875 | 1898 | **0** | none |

## Size, Row Count, Download Time & Windows Performance

| Metric | Full Merged Feed | After 1 Routine Update |
|---|---:|---:|
| Uncompressed `.btfeed` | 12.67 MiB (13,284,379 bytes) | 12.67 MiB (13,284,548 bytes) |
| Gzip `.btfeed.gz` | 927.3 KiB (949,584 bytes) | 927.4 KiB (949,677 bytes) |
| Advisory rows | 38,182 | 38,182 |
| Unique CVEs | 16,714 | 16,714 |
| KEV advisories | 210 | 210 |
| `exact_rows_pruned` | 59,722 | 0 |
| `empty_ranges_dropped` | 12 | 0 |
| `reconcile_empty_reverted` | 0 | 0 |
| `unusable_fresh_records` | 0 | 0 |
| `unclear_multi_branch_cves` | 1276 | 1276 |
| `reviewed_removals_applied` | 1 | 0 |
| `failed_record_downloads` | 0 | 0 |
| Routine diff (removed / added) | — | 15 / 15 |
| 5 Mbps download time (30s limit) | 1.52 s | **1.52 s** |

### Windows Runtime Measurements (`.btfeed.gz`)

- `bloodtest feed verify`: **923 ms**, peak working set **57.96 MiB**
- `bloodtest-test-harness audit-items` (all 22 tracked apps incl. Chrome): **870 ms**, peak working set **57.73 MiB**

## Per-App Advisory Counts (Tracked Windows Apps)

| App | Source Total | Records Read | Rows Kept | Unique CVEs |
|---|---:|---:|---:|---:|
| `chrome` | 25934 | 25934 | 10504 | 8675 |
| `firefox` | 11651 | 11651 | 8627 | 3443 |
| `firefox-esr` | 3038 | 3038 | 782 | 690 |
| `7-zip` | 119 | 119 | 56 | 42 |
| `winrar` | 88 | 88 | 82 | 29 |
| `vlc` | 341 | 341 | 281 | 102 |
| `adobe-acrobat` | 10992 | 10992 | 5704 | 1833 |
| `notepad++` | 112 | 112 | 20 | 20 |
| `git` | 212 | 212 | 699 | 59 |
| `vscode` | 387 | 387 | 204 | 115 |
| `obs-studio` | 2 | 2 | 3 | 1 |
| `libreoffice` | 213 | 213 | 168 | 70 |
| `wireshark` | 2385 | 2385 | 5834 | 795 |
| `putty` | 21 | 21 | 23 | 8 |
| `filezilla` | 21 | 21 | 8 | 7 |
| `zoom` | 126 | 126 | 44 | 42 |
| `discord` | 6 | 6 | 2 | 2 |
| `edge` | 2303 | 2303 | 67 | 66 |
| `python` | 429 | 429 | 859 | 143 |
| `nodejs` | 565 | 565 | 1327 | 188 |
| `openssl` | 1002 | 1002 | 810 | 271 |
| `curl` | 509 | 509 | 1028 | 169 |

## Before / After Fix Matrix (Verified in Blood via `harness audit-items`)

- **Full feed:** `29/29` PASS
- **After 1 routine update:** `29/29` PASS

| App | CVE | Before Fix | Flagged? | After Fix | Flagged? | Full | Routine |
|---|---|---|---|---|---|---|---|
| `chrome` | `CVE-2024-7965` | `127.0.6533.120` | true | `128.0.6613.84` | false | PASS | PASS |
| `chrome` | `CVE-2024-4671` | `124.0.6367.78` | true | `124.0.6367.201` | false | PASS | PASS |
| `chrome` | `CVE-2026-153096` | `159.0.8154.106` | true | `159.0.8154.107` | false | PASS | PASS |
| `git` | `CVE-2024-32004` | `2.43.0` | true | `2.43.4` | false | PASS | PASS |
| `git` | `CVE-2024-52006` | `2.47.1` | true | `2.47.2` | false | PASS | PASS |
| `git` | `CVE-2024-32002` | `2.45.0` | true | `2.45.1.windows.1` | false | PASS | PASS |
| `firefox-esr` | `CVE-2024-9680` | `115.16.0` | true | `115.16.1` | false | PASS | PASS |
| `firefox-esr` | `CVE-2024-9680` | `128.3.0` | true | `128.3.1` | false | PASS | PASS |
| `7-zip` | `CVE-2024-11477` | `24.06` | true | `24.07` | false | PASS | PASS |
| `7-zip` | `CVE-2025-0411` | `24.08` | true | `24.09` | false | PASS | PASS |
| `7-zip` | `CVE-2026-58052` | `26.02` | true | `26.03` | false | PASS | PASS |
| `firefox` | `CVE-2019-11708` | `67.0.3` | true | `67.0.4` | false | PASS | PASS |
| `winrar` | `CVE-2025-8088` | `7.12` | true | `7.13` | false | PASS | PASS |
| `vlc` | `CVE-2016-5108` | `2.2.3` | true | `2.2.4` | false | PASS | PASS |
| `adobe-acrobat` | `CVE-2021-28550` | `2021.001.20150` | true | `2021.1.20151` | false | PASS | PASS |
| `notepad++` | `CVE-2025-15556` | `8.8.8` | true | `8.8.9` | false | PASS | PASS |
| `vscode` | `CVE-2025-55319` | `1.103.0` | true | `1.104.0` | false | PASS | PASS |
| `obs-studio` | `CVE-2024-13524` | `30.0.2` | true | `30.0.3` | false | PASS | PASS |
| `libreoffice` | `CVE-2014-0247` | `4.2.4` | true | `4.2.5` | false | PASS | PASS |
| `wireshark` | `CVE-2006-3628` | `0.10` | true | `0.11` | false | PASS | PASS |
| `putty` | `CVE-2016-2563` | `0.66` | true | `0.67` | false | PASS | PASS |
| `filezilla` | `CVE-2023-53959` | `3.63.1` | true | `3.63.2` | false | PASS | PASS |
| `zoom` | `CVE-2025-62484` | `6.5.9` | true | `6.5.10` | false | PASS | PASS |
| `discord` | `CVE-2024-23739` | `0.0.291` | true | `0.0.292` | false | PASS | PASS |
| `edge` | `CVE-2022-4135` | `107.0.1418.61` | true | `107.0.1418.62` | false | PASS | PASS |
| `python` | `CVE-2008-5031` | `2.2.3` | true | `2.2.4` | false | PASS | PASS |
| `nodejs` | `CVE-2026-111497` | `22.23.3` | true | `22.23.4` | false | PASS | PASS |
| `openssl` | `CVE-2003-0545` | `0.9.7` | true | `0.9.8` | false | PASS | PASS |
| `curl` | `CVE-2016-4606` | `7.49.0` | true | `7.49.1` | false | PASS | PASS |
