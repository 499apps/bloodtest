# Full Real Per-App History Run (PR #5 Round 2 — Items 1, 2, 3, 4)

Generated on top of today's saved live public feed (`tests/fixtures/live-feed-2026123119.btfeed`, 131 advisories) with **zero page cap** and **without publishing**:

```powershell
$tmp = Join-Path $env:TEMP "bt-full-refresh.payload.txt"
node scripts/fetch-cve-feed.mjs `
  --prev-feed tests/fixtures/live-feed-2026123119.btfeed `
  --prev-pubkey tests/fixtures/live-feed-2026123119.btfeed.pub `
  --refresh-apps `
  --out $tmp `
  --meta evidence/gate-0c/backfill-real-meta.json
```

- **Generated at:** `2026-12-31T21:16:27.868Z` (run took `4m51s`)
- **Total deduplicated range rows:** **103,791** (**16,692 unique CVEs**, **231** CISA KEV rows)
- **Reviewed removals applied:** **1** (`CVE-2024-4181|adobe-acrobat` removed from live previous feed -> `HAS_CVE_2024_4181_ADOBE: false`)
- **Lower fresh fix replacement verified:** `CVE-2024-11477|7-zip` = **`['24.07', '24.06']`** (stale `24.9.0` from live feed replaced!)
- **Withdrawn/rejected removed:** **78**
- **Failed record downloads:** **0** (`warnings: []`)
- **`cvelistv5` cursor:** `2026-12-31T21:01:04.256Z` (`153` entries processed, `2,014` records fetched, zero silently skipped)
- **Payload size:** `35,667,360` bytes (**deleted after verification; NOT published** — note: see `NOT-VERIFIED.md` regarding optimizing/compressing large full-history payloads before shipping to desktop clients).
- **Sources:** `cisa_kev=1883`, `cvelistv5=6`, `ghsa=1047`, `app_history=130805` (raw extracted rows before dedup), `tweetfeed_domains=40`, `tweetfeed_hashes=37`

## Complete Per-App Coverage (`records_read == source_total` for ALL 22 Apps)

| App (`product`) | `source_total` | `records_read` | `entries_kept` (range rows) | `unique_cves_kept` | Explanation of difference (`source_total` vs kept) |
|---|---:|---:|---:|---:|---|
| `chrome` | 25,934 | 25,934 | 44,100 | 8,675 | 46 rejected; 15 non-matching CPE/edition; 3,222 lacking structured ranges; CIRCL mirrors up to 3 sources per CVE (fkie_nvd/nvd/cvelistv5) |
| `firefox` | 11,651 | 11,651 | 35,069 | 3,439 | 4 rejected; 2,686 Linux distro-only (`rpm`/`dpkg`/`deb`/`apk`); 65 non-matching CPE/edition; 3,160 lacking structured ranges |
| `adobe-acrobat` | 10,992 | 10,992 | 5,731 | 1,833 | 7,328 duplicate across `acrobat_dc`/`acrobat_reader_dc` endpoints; 1,379 lacking structured ranges |
| `firefox-esr` | 3,038 | 3,038 | 764 | 671 | 735 non-matching CPE/edition; 1,000 lacking structured ranges |
| `wireshark` | 2,385 | 2,385 | 6,074 | 795 | 1,286 lacking structured ranges |
| `edge` | 2,303 | 2,303 | 67 | 66 | 700 non-matching CPE/edition; 1,519 lacking structured ranges |
| `openssl` | 1,002 | 1,002 | 840 | 271 | 2 Linux distro-only; 67 non-matching CPE/edition; 442 lacking structured ranges |
| `nodejs` | 565 | 565 | 1,392 | 188 | 200 lacking structured ranges |
| `curl` | 509 | 509 | 5,071 | 169 | 2 rejected; 184 lacking structured ranges |
| `python` | 429 | 429 | 974 | 143 | 282 lacking structured ranges |
| `vscode` | 387 | 387 | 204 | 115 | 20 non-matching CPE/edition; 58 lacking structured ranges |
| `vlc` | 341 | 341 | 1,383 | 102 | 11 non-matching CPE/edition; 228 lacking structured ranges |
| `libreoffice` | 213 | 213 | 202 | 70 | 1 non-matching CPE/edition; 82 lacking structured ranges |
| `zoom` | 126 | 126 | 44 | 42 | 76 lacking structured ranges |
| `git` | 123 | 123 | 511 | 42 | 70 lacking structured ranges |
| `7-zip` | 117 | 117 | 91 | 41 | 50 lacking structured ranges |
| `notepad++` | 112 | 112 | 23 | 20 | 86 lacking structured ranges |
| `winrar` | 88 | 88 | 96 | 29 | 1 non-matching CPE/edition; 50 lacking structured ranges |
| `putty` | 21 | 21 | 91 | 8 | 14 lacking structured ranges |
| `filezilla` | 21 | 21 | 9 | 7 | 6 lacking structured ranges |
| `discord` | 6 | 6 | 2 | 2 | 2 lacking structured ranges |
| `obs-studio` | 2 | 2 | 3 | 1 | All records matched and kept (multi-mirror deduped to 1 unique CVE / 3 range rows) |

## Multi-Year Breakdown Check (Proves Zero 10-Page Truncation)

- **Chrome (`2005–2026`):** `2005:1, 2008:71, 2009:600, 2010:5551, 2011:2114, 2012:7015, 2013:11688, 2014:3818, 2015:161, 2016:212, 2017:210, 2018:234, 2019:240, 2020:290, 2021:342, 2022:405, 2023:492, 2024:509, 2025:395, 2026:9752`
- **Firefox (`2002–2026`):** `2002:116, 2004:65, 2005:500, 2006:621, 2007:711, 2008:1097, 2009:5120, 2010:5078, 2011:5453, 2012:4335, 2013:1703, 2014:1269, 2015:4590, 2016:853, 2017:478, 2018:339, 2019:234, 2020:221, 2021:217, 2022:296, 2023:355, 2024:347, 2025:186, 2026:885`
- **Firefox ESR (`2016–2024`):** `2016:20, 2017:126, 2018:81, 2019:59, 2020:60, 2021:56, 2022:105, 2023:126, 2024:131`

Full raw metadata JSON saved in `evidence/gate-0c/backfill-real-meta.json`. The temp payload (`35,667,360` bytes) was deleted after verification and **not** published.
