import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");

function findBinary(envName, candidates) {
  if (process.env[envName] && fs.existsSync(process.env[envName])) {
    return process.env[envName];
  }
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error(`Binary not found for ${envName}. Checked: ${candidates.join(", ")}`);
}

function getBins() {
  return {
    cli: findBinary("BLOODTEST_BIN", [
      path.join(ROOT, "target", "bloodtest.new.exe"),
      path.join(ROOT, "target", "bloodtest.exe"),
      path.join(ROOT, "target", "bloodtest"),
    ]),
    daemon: findBinary("BLOODTEST_DAEMON_BIN", [
      path.join(ROOT, "target", "bloodtest-daemon.exe"),
      path.join(ROOT, "target", "bloodtest-daemon"),
    ]),
  };
}

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function makeTriggerPayload(seedBytes) {
  // Harmless synthetic trigger matching HEUR-RANSOM-VSS in bt_inspect + random unique payload.
  const prefix = Buffer.from("# synthetic-r1-test vssadmin delete shadows\n", "utf8");
  return Buffer.concat([prefix, seedBytes]);
}

test("R1: 1,000 random files survive quarantine and restore byte-for-byte via CLI and daemon", () => {
  const { cli, daemon } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-r1-1000-"));
  try {
    const cliDir = path.join(tmpDir, "cli-watch");
    const daemonDir = path.join(tmpDir, "daemon-watch");
    const vaultDir = path.join(tmpDir, "vault");
    const restoreDir = path.join(tmpDir, "restored");
    fs.mkdirSync(cliDir, { recursive: true });
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(vaultDir, { recursive: true });
    fs.mkdirSync(restoreDir, { recursive: true });

    const expectedBySha = new Map();
    const expectedCount = 1000;
    for (let i = 0; i < 500; i++) {
      const len = 1 + crypto.randomInt(2048);
      const buf = makeTriggerPayload(crypto.randomBytes(len));
      expectedBySha.set(sha256(buf), (expectedBySha.get(sha256(buf)) || 0) + 1);
      fs.writeFileSync(path.join(cliDir, `cli_${String(i).padStart(4, "0")}.ps1`), buf);
    }
    for (let i = 0; i < 500; i++) {
      const len = 1 + crypto.randomInt(2048);
      const buf = makeTriggerPayload(crypto.randomBytes(len));
      expectedBySha.set(sha256(buf), (expectedBySha.get(sha256(buf)) || 0) + 1);
      fs.writeFileSync(path.join(daemonDir, `daemon_${String(i).padStart(4, "0")}.ps1`), buf);
    }

    // 1. CLI quarantines 500 files into shared vault (creates DPAPI / protected key).
    const cliRes = spawnSync(
      cli,
      ["scan", cliDir, "--quarantine", "--yes", "--vault", vaultDir, "--json"],
      { cwd: ROOT, encoding: "utf8", timeout: 120000 }
    );
    assert.equal(cliRes.status, 1, cliRes.stderr || cliRes.stdout);
    const cliJson = JSON.parse(cliRes.stdout);
    assert.equal(cliJson.scanned, 500);
    assert.equal(cliJson.threats, 500);
    const cliQuarantined = cliJson.quarantined.filter((s) => s.startsWith("quarantined:")).length;
    const cliNonQ = cliJson.quarantined.filter((s) => !s.startsWith("quarantined:")).slice(0, 5);
    assert.equal(
      cliQuarantined,
      500,
      `Expected 500 CLI quarantined files, got ${cliQuarantined}${cliNonQ.length ? ` (non-quarantined sample: ${JSON.stringify(cliNonQ)})` : ""}`
    );

    // Confirm protected key file exists and NO plain-text vault.key exists.
    if (process.platform === "win32") {
      assert.equal(fs.existsSync(path.join(vaultDir, "vault.key.dpapi")), true, "Expected DPAPI-protected vault.key.dpapi on Windows");
    } else {
      assert.equal(fs.existsSync(path.join(vaultDir, "vault.key.v2")), true, "Expected protected vault.key.v2");
    }
    assert.equal(fs.existsSync(path.join(vaultDir, "vault.key")), false, "Plain-text vault.key must NOT exist");

    // 2. Daemon quarantines 500 files into the SAME shared vault using bt_keys (F1 regression).
    const dRes = spawnSync(
      daemon,
      ["--once", "--watch", daemonDir, "--vault", vaultDir, "--quarantine", "--yes"],
      { cwd: ROOT, encoding: "utf8", timeout: 120000 }
    );
    assert.equal(dRes.status, 1, dRes.stderr || dRes.stdout);
    const dJson = JSON.parse(dRes.stdout.trim());
    assert.equal(dJson.scanned, 500);
    assert.equal(dJson.threats, 500);
    assert.equal(dJson.quarantined, 500, `Expected 500 daemon quarantined files, got ${dJson.quarantined}`);

    // 3. Batch-restore ALL 1,000 files using the CLI & verify byte-for-byte SHA-256 identity.
    const restRes = spawnSync(
      cli,
      ["quarantine", "restore", "--all", "--to-dir", restoreDir, "--vault", vaultDir, "--json"],
      { cwd: ROOT, encoding: "utf8", timeout: 120000 }
    );
    assert.equal(restRes.status, 0, restRes.stderr || restRes.stdout);
    const restJson = JSON.parse(restRes.stdout);
    assert.equal(restJson.restored, expectedCount);
    assert.equal(restJson.failed, 0);

    const restoredFiles = fs.readdirSync(restoreDir);
    assert.equal(restoredFiles.length, expectedCount);
    const actualBySha = new Map();
    for (const name of restoredFiles) {
      const h = sha256(fs.readFileSync(path.join(restoreDir, name)));
      actualBySha.set(h, (actualBySha.get(h) || 0) + 1);
    }
    assert.equal(actualBySha.size, expectedBySha.size, "SHA-256 set size mismatch across 1,000 restored files");
    for (const [h, cnt] of expectedBySha.entries()) {
      assert.equal(actualBySha.get(h), cnt, `SHA-256 mismatch for hash ${h}`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("R1: crash/stop at every quarantine stage keeps original intact or restorable copy", async () => {
  const { cli } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-r1-stages-"));
  try {
    for (const stage of [1, 2, 3, 4]) {
      const vaultDir = path.join(tmpDir, `vault-s${stage}`);
      const samplePath = path.join(tmpDir, `stage_${stage}.ps1`);
      const content = makeTriggerPayload(crypto.randomBytes(256));
      const origHash = sha256(content);
      fs.writeFileSync(samplePath, content);

      const res = spawnSync(
        cli,
        ["scan", samplePath, "--quarantine", "--yes", "--stop-stage", String(stage), "--vault", vaultDir, "--json"],
        { cwd: ROOT, encoding: "utf8", timeout: 30000 }
      );
      assert.equal(res.status, 1, res.stderr || res.stdout);
      // At every pre-removal stage, the original MUST still exist untouched with exact SHA-256.
      assert.equal(fs.existsSync(samplePath), true, `stage ${stage} removed original prematurely!`);
      assert.equal(sha256(fs.readFileSync(samplePath)), origHash, `stage ${stage} corrupted original!`);

      if (stage >= 3) {
        const listRes = spawnSync(cli, ["quarantine", "list", "--vault", vaultDir, "--json"], { cwd: ROOT, encoding: "utf8" });
        const recs = JSON.parse(listRes.stdout).records;
        assert.equal(recs.length, 1, `stage ${stage} expected 1 metadata record`);
        const outPath = path.join(tmpDir, `restored_${stage}.ps1`);
        const rRes = spawnSync(cli, ["quarantine", "restore", recs[0].id, "--to", outPath, "--vault", vaultDir], { cwd: ROOT, encoding: "utf8" });
        assert.equal(rRes.status, 0, rRes.stdout + rRes.stderr);
        assert.equal(sha256(fs.readFileSync(outPath)), origHash);
      }
    }

    // Real SIGKILL mid-batch test: every file must either still exist untouched OR be restorable!
    const killDir = path.join(tmpDir, "kill-watch");
    const killVault = path.join(tmpDir, "kill-vault");
    const killRestore = path.join(tmpDir, "kill-restore");
    fs.mkdirSync(killDir, { recursive: true });
    fs.mkdirSync(killVault, { recursive: true });
    fs.mkdirSync(killRestore, { recursive: true });

    const origFiles = [];
    for (let i = 0; i < 250; i++) {
      const p = path.join(killDir, `k_${String(i).padStart(3, "0")}.ps1`);
      const buf = makeTriggerPayload(crypto.randomBytes(512));
      fs.writeFileSync(p, buf);
      origFiles.push({ path: p, hash: sha256(buf) });
    }
    const proc = spawn(cli, ["scan", killDir, "--quarantine", "--yes", "--vault", killVault, "--json"], { stdio: "ignore" });
    let procExited = false;
    let killedMidBatch = false;
    const exited = new Promise((r) => proc.once("exit", () => { procExited = true; r(); }));
    const blobsDir = path.join(killVault, "blobs");
    const deadline = Date.now() + 5000;
    while (!procExited && Date.now() < deadline) {
      if (fs.existsSync(blobsDir) && fs.readdirSync(blobsDir).some((f) => f.endsWith(".btq"))) break;
      await new Promise((r) => setTimeout(r, 5));
    }
    if (!procExited) {
      killedMidBatch = true;
      proc.kill("SIGKILL");
    }
    await exited;
    assert.equal(killedMidBatch, true, "Scan finished before SIGKILL could fire; increase killDir file count");

    // Check vault restore for whatever made it into the vault before SIGKILL.
    const restHashes = new Set();
    const listRes = spawnSync(cli, ["quarantine", "list", "--vault", killVault, "--json"], { cwd: ROOT, encoding: "utf8" });
    const recs = JSON.parse(listRes.stdout).records || [];
    if (recs.length > 0) {
      const rAll = spawnSync(cli, ["quarantine", "restore", "--all", "--to-dir", killRestore, "--vault", killVault, "--json"], { cwd: ROOT, encoding: "utf8" });
      assert.ok(rAll.status === 0 || rAll.status === 3, rAll.stdout + rAll.stderr);
      assert.equal(JSON.parse(rAll.stdout).failed, 0, rAll.stdout);
      for (const f of fs.readdirSync(killRestore)) {
        restHashes.add(sha256(fs.readFileSync(path.join(killRestore, f))));
      }
    }
    for (const f of origFiles) {
      const existsOnDisk = fs.existsSync(f.path);
      if (existsOnDisk) {
        assert.equal(sha256(fs.readFileSync(f.path)), f.hash, `Original corrupted after SIGKILL: ${f.path}`);
      } else {
        assert.equal(restHashes.has(f.hash), true, `DATA LOSS after SIGKILL: ${f.path} missing from disk AND vault!`);
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("R1: legacy plain-text vault.key migrates safely and existing blob restores", () => {
  const { cli } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-r1-migrate-"));
  try {
    const vaultDir = path.join(tmpDir, "legacy-vault");
    const samplePath = path.join(tmpDir, "legacy_sample.ps1");
    const content = makeTriggerPayload(crypto.randomBytes(128));
    const origHash = sha256(content);
    fs.writeFileSync(samplePath, content);

    // First create a legitimate quarantined entry via CLI, then simulate a legacy plain-text vault.key.
    const qRes = spawnSync(cli, ["scan", samplePath, "--quarantine", "--yes", "--vault", vaultDir, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(qRes.status, 1, qRes.stdout + qRes.stderr);
    const listRes = spawnSync(cli, ["quarantine", "list", "--vault", vaultDir, "--json"], { cwd: ROOT, encoding: "utf8" });
    const recId = JSON.parse(listRes.stdout).records[0].id;

    // On Windows, unprotect the DPAPI key using the exact same CurrentUser scope to simulate pre-Phase-0 plain vault.key.
    const legacyKeyPath = path.join(vaultDir, "vault.key");
    if (process.platform === "win32") {
      const dpapiPath = path.join(vaultDir, "vault.key.dpapi");
      assert.equal(fs.existsSync(dpapiPath), true);
      const b64 = fs.readFileSync(dpapiPath, "utf8").trim();
      const unp = spawnSync(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", "Add-Type -AssemblyName System.Security; $s=[Console]::In.ReadToEnd().Trim(); $p=[Convert]::FromBase64String($s); $e=[Text.Encoding]::UTF8.GetBytes('BloodTestVaultKeyV1'); $b=[Security.Cryptography.ProtectedData]::Unprotect($p,$e,[Security.Cryptography.DataProtectionScope]::CurrentUser); [Console]::Out.Write(([BitConverter]::ToString($b) -replace '-','').ToLowerInvariant())"],
        { input: b64, encoding: "utf8" }
      );
      assert.equal(unp.status, 0, unp.stderr);
      fs.writeFileSync(legacyKeyPath, unp.stdout.trim(), "utf8");
      fs.rmSync(dpapiPath);
      assert.equal(fs.existsSync(dpapiPath), false);
    } else {
      const v2Path = path.join(vaultDir, "vault.key.v2");
      const raw = fs.readFileSync(v2Path, "utf8").trim().replace(/^BTK2:/, "");
      fs.writeFileSync(legacyKeyPath, raw, "utf8");
      fs.rmSync(v2Path);
    }

    // Restore MUST migrate legacy plain-text vault.key -> protected file, delete vault.key, and restore byte-for-byte!
    const restoredPath = path.join(tmpDir, "migrated_restored.ps1");
    const rRes = spawnSync(cli, ["quarantine", "restore", recId, "--to", restoredPath, "--vault", vaultDir], { cwd: ROOT, encoding: "utf8" });
    assert.equal(rRes.status, 0, rRes.stdout + rRes.stderr);
    assert.equal(sha256(fs.readFileSync(restoredPath)), origHash);
    assert.equal(fs.existsSync(legacyKeyPath), false, "Legacy plain-text vault.key must be deleted after verified migration");
    if (process.platform === "win32") {
      assert.equal(fs.existsSync(path.join(vaultDir, "vault.key.dpapi")), true);
    } else {
      assert.equal(fs.existsSync(path.join(vaultDir, "vault.key.v2")), true);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("R1: quarantine is off by default without --yes in both CLI and daemon", () => {
  const { cli, daemon } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-r1-default-off-"));
  try {
    const sample = path.join(tmpDir, "keep_me.ps1");
    const content = makeTriggerPayload(crypto.randomBytes(64));
    fs.writeFileSync(sample, content);
    const vault = path.join(tmpDir, "vault");

    // CLI without --yes refuses silent quarantine (keeps original).
    const cliRes = spawnSync(cli, ["scan", sample, "--quarantine", "--vault", vault, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(cliRes.status, 1);
    assert.equal(fs.existsSync(sample), true, "CLI must NOT quarantine without --yes / prompt confirmation");
    assert.ok(cliRes.stdout.includes("confirmation_required"));

    // Daemon without --yes exits 2 and keeps original.
    const dRes = spawnSync(daemon, ["--once", "--watch", tmpDir, "--vault", vault, "--quarantine"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(dRes.status, 2);
    assert.equal(fs.existsSync(sample), true, "Daemon must NOT quarantine without --yes");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
