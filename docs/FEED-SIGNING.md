# Threat Feed Signing Key Setup & Rotation

BloodTest signs every published `.btfeed` bundle with **Ed25519**. Creating or rotating the signing key is always a **maintainer-only action** — automated agents never generate, read, or modify repository secrets.

## 1. Create the Signing Key (One-Time Setup)

Run this locally on a trusted machine (never commit the seed to Git):

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

1. Copy the printed 64-character hex string.
2. In GitHub: **Settings → Secrets and variables → Actions → New repository secret**.
3. Name: `BLOODTEST_FEED_SEED_HEX`
4. Value: paste the 64-character hex string.
5. Clear your terminal history / clipboard after saving.

## 2. Derive & Pin the Public Key (Safe to Publish)

```bash
node -e "
const crypto = require('crypto');
const seed = Buffer.from(process.env.BLOODTEST_FEED_SEED_HEX.trim(), 'hex');
if (seed.length !== 32) throw new Error('Expected 32-byte (64-hex) seed');
const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
const keyObj = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
const spki = crypto.createPublicKey(keyObj).export({ format: 'der', type: 'spki' });
console.log(spki.subarray(spki.length - 32).toString('hex'));
"
```

**Pin the trusted public key in GitHub Actions (required for `.github/workflows/intel-feed.yml`):**
1. Copy the printed 64-character lowercase hex public key.
2. In GitHub: **Settings → Secrets and variables → Actions → Variables → New repository variable**.
3. Name: `BLOODTEST_FEED_PUBKEY_HEX`
4. Value: paste the 64-character hex public key.

`.github/workflows/intel-feed.yml` **never** trusts `community.btfeed.pub` downloaded from the release as `--prev-pubkey`. To avoid `SIGPIPE` (exit `141`) from piping `gh api -i` into `head -n 1` under `set -o pipefail`, the workflow redirects the full reply to a temp file (`$API_RESP`) before parsing the HTTP status line. When `intel-feed-latest` exists (HTTP `200`), the workflow downloads `community.btfeed.gz` and `community.meta.json`; if `.gz` is absent, the fallback download passes **`--clobber`** so an already-downloaded `community.meta.json` does not abort the fallback to uncompressed `community.btfeed` (behaviorally verified against a fake `gh` in `tests/cve-feed.test.mjs`). It verifies the feed strictly against the pinned repository variable `BLOODTEST_FEED_PUBKEY_HEX` (failing closed if the variable is missing, malformed, or the download fails/is empty), passes `community.meta.json` if present (`--prev-meta`), publishes both `community.btfeed` and `gzip -9` `community.btfeed.gz`, and **never** silently skips records:
- **Full per-app CIRCL history** runs automatically on initial `404` creation, on first V1 → V2 upgrade on top of the existing signed feed, once every 24 hours (`last_full_app_refresh`), or manually via `workflow_dispatch` `refresh_apps=true`. It reads **all** pages (no 10-page cap) and fails closed if `records_read < source_total` or any endpoint fails.
- **Update cadence:** `.github/workflows/intel-feed.yml` uses a best-effort `cron: "0 */2 * * *"` schedule, which GitHub Actions may delay by several hours (recent scheduled runs fired 7–9 hours apart). Describe the published feed as updated **several times a day** rather than promising every 2 hours.
- **`cvelistV5` delta cursor continuation** (`cvelistv5_cursor` in `community.meta.json`) processes every pending `deltaLog.json` entry chronologically without silently slicing to 25 records; failed record downloads refuse to publish and leave the previous release unchanged.
- **V2 13-column ranged format, gzip `.btfeed.gz`, & `REVIEWED_REMOVALS`:** `[ADVISORIES]` rows store `cve_id|product|ecosystem|end_version|cvss_x10|cisa_kev|severity|summary|fix_hint|end_rule|start_version|start_rule|sources` (known source tags: `nvd`, `cve5`, `ghsa`, `osv`, `baseline`, `legacy`, `unknown`). For forward compatibility, well-formed unknown tags matching `[A-Za-z0-9_.-]{1,32}` (total column `<= 128` bytes) are **accepted** and normalized to `"unknown"` — only damaged column-13 syntax (empty, trailing/double commas, whitespace, punctuation, or oversized tokens) fails closed. V2 12-column and V1 9-column bundles remain readable. Both the client (`bt_intel.decode_feed_bytes`) and builder accept gzip-compressed `.btfeed.gz` with a strict **64 MiB** unpacked size cap (`MAX_FEED_UNPACKED_BYTES`), verifying the Ed25519 signature before writing or loading. `REVIEWED_REMOVALS` strips known-bad historical entries (including the 7 wrong CVEs from older live feeds) from both `--prev-feed` and fresh runs.
- **Per-source merge & range hygiene:** Routine updates replace **only** prior ranges from the same source(s) (plus unattributed `"legacy"` rows so lower corrected versions such as 7-Zip `24.07` still replace older wrong `24.9.0`). Fresh records yielding 0 usable ranges leave prior rows intact and increment `unusable_fresh_records` in `community.meta.json`. Chrome CVE.org entries with `version == lessThan` are parsed as `"before X"` (`start_rule=any`), zero-match empty ranges are dropped and counted (`empty_ranges_dropped`), CVE.org text ranges (`<`, `<=`, `>= .. <`, `=`) reuse `parseGhsaRangeString`, **NVD ranges are never narrowed or removed**, multi-branch splitting applies **only to `firefox-esr`** (and Rule B only when NVD has no range for that CVE and product), disagreeing `"before X"` rows on all other apps (and `firefox-esr` with unbounded NVD) are kept untouched and counted in `unclear_multi_branch_cves`, any synthesized empty split reverts to the original row (`reconcile_empty_reverted`), and exact-version rows already covered by another range are pruned (`exact_rows_pruned`) without ever merging disjoint exact versions. Note: Adobe Acrobat Classic vs Continuous track separation is **not yet verified** — both tracks' warnings are preserved rather than hiding Continuous warnings.

## 3. Rotate the Signing Key

Because both the client and `scripts/fetch-cve-feed.mjs --prev-feed` verify signatures fail-closed against the pinned public key:

1. Generate a new 32-byte seed (Step 1) and keep the old seed backed up offline until the transition finishes.
2. Keep repository variable `BLOODTEST_FEED_PUBKEY_HEX` set to the **old** public key during the transition run.
3. Update GitHub secret `BLOODTEST_FEED_SEED_HEX` to the **new** seed.
4. Manually dispatch `intel-feed.yml` via **Actions → Threat Intel Feed Pipeline → Run workflow** with **`allow_key_rotation` set to `true`**. (The workflow has no `--prev-pubkey` input — it always verifies the previous release against the pinned `BLOODTEST_FEED_PUBKEY_HEX` variable, and `allow_key_rotation=true` permits publishing the newly signed bundle with the new key.)
5. Confirm the published `community.btfeed.pub` matches the new public key, update repository variable `BLOODTEST_FEED_PUBKEY_HEX` (and any pinned client pubkeys) to the new key, and securely delete the old seed once all users have rotated.
6. Note: if a feed version is republished during rotation, keep the monotonically increasing `version` (`YYYYMMDDHH` UTC) so client anti-downgrade state files accept it cleanly.

## 4. Client Anti-Downgrade, Read-Only Folders, Stale & Future-Date Warnings

- `bloodtest feed verify` and `bloodtest feed sync` persist the highest accepted feed version **per publisher public key** (`<64-hex-pubkey>=<version>` lines) in `<feed_dir>/bloodtest-feed.state` (overridable via `--state-file` or `BLOODTEST_FEED_STATE`). One publisher's feed never blocks another publisher's feed in the same folder.
- Any feed older than the recorded version for that publisher key is refused (`downgrade_rejected`).
- If an existing state file is **empty** or **damaged**, BloodTest fails closed (exit code `2`) and explains how to repair it: delete the state file (or restore it from backup) and re-run with `--min-version <known-good-version>`.
- If `bloodtest feed verify` runs in a **read-only folder** (cannot write the state file), it still prints and returns its verification result (exit code `0`) with `"state_saved":false` and a warning to pass `--state-file <writable-path>` to persist anti-downgrade state.
- Any feed older than **7 days** emits a stale warning (`stale: true`, `age_days > 7`) in the terminal, JSON output, **and** the dashboard alert banner (`#feed-warn`).
- Any feed timestamp more than **1 hour in the future** emits a future-date warning (`future_dated: true`) in the terminal, JSON output, and the dashboard alert banner.
- `bloodtest feed sync` verifies the signature and anti-downgrade check **before** durably overwriting the existing feed file on disk.
