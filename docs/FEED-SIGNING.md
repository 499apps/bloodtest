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

## 2. Derive the Public Key (Safe to Publish)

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

The CI workflow `.github/workflows/intel-feed.yml` also prints this 64-hex public key into `community.btfeed.pub` on every run.

## 3. Rotate the Signing Key

Because both the client and `scripts/fetch-cve-feed.mjs --prev-feed` verify signatures fail-closed against the pinned public key:

1. Generate a new 32-byte seed (Step 1) and keep the old seed backed up offline until the transition finishes.
2. Save the **old** public key hex before updating `BLOODTEST_FEED_SEED_HEX`.
3. Update GitHub secret `BLOODTEST_FEED_SEED_HEX` to the new seed.
4. For the first workflow run after rotation, dispatch `intel-feed.yml` passing the **old** public key as `--prev-pubkey` so the pipeline verifies the last published feed before re-signing the updated feed with the new key.
5. Confirm the new `community.btfeed.pub` matches the new public key, update any pinned client pubkey, and securely delete the old seed once all users have rotated.
6. Note: if a feed version is republished during rotation, keep the monotonically increasing `version` (`YYYYMMDDHH` UTC) so client anti-downgrade state files accept it cleanly.

## 4. Client Anti-Downgrade & Stale Warnings

- `bloodtest feed verify` and `bloodtest feed sync` persist the highest accepted feed version in `<feed_dir>/bloodtest-feed.state` (overridable via `--state-file` or `BLOODTEST_FEED_STATE`).
- Any feed older than the recorded version is refused (`downgrade_rejected`).
- Any feed older than **7 days** emits a clear stale warning (`stale: true`, `age_days > 7`).
- `bloodtest feed sync` verifies the signature and anti-downgrade check **before** durably overwriting the existing feed file on disk.
