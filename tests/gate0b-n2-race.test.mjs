import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");

function findCliBinary() {
  if (process.env.BLOODTEST_BIN && fs.existsSync(process.env.BLOODTEST_BIN)) {
    return path.resolve(process.env.BLOODTEST_BIN);
  }
  const candidates = [
    path.join(ROOT, "target", "bloodtest.new.exe"),
    path.join(ROOT, "target", "bloodtest.exe"),
    path.join(ROOT, "target", "bloodtest"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return path.resolve(c);
  }
  throw new Error(`CLI binary not found. Checked: ${candidates.join(", ")}`);
}

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function makeTriggerPayload(seedBytes) {
  const prefix = Buffer.from("# synthetic-n2-test vssadmin delete shadows\n", "utf8");
  return Buffer.concat([prefix, seedBytes]);
}

function parseRoundsEnv() {
  const raw = process.env.BLOODTEST_N2_ROUNDS;
  if (!raw) return 50;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1) {
    throw new Error(`Invalid BLOODTEST_N2_ROUNDS='${raw}'; expected integer >= 1`);
  }
  return n;
}

test("N2: 8 concurrent processes never create two vault keys across 50 total rounds; key_id mismatch refused", async () => {
  const cli = findCliBinary();
  const ROUNDS = parseRoundsEnv();
  const shardLabel = process.env.BLOODTEST_N2_SHARD ? ` [shard ${process.env.BLOODTEST_N2_SHARD}]` : "";
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-n2-race-"));
  try {
    const WORKERS = 8;
    let totalFiles = 0;

    for (let round = 0; round < ROUNDS; round++) {
      const vaultDir = path.join(tmpDir, `vault-r${round}`);
      const restoreDir = path.join(tmpDir, `restore-r${round}`);
      fs.mkdirSync(restoreDir, { recursive: true });
      const expected = new Map();
      const children = [];

      for (let w = 0; w < WORKERS; w++) {
        const samplePath = path.join(tmpDir, `r${round}_w${w}.ps1`);
        const buf = makeTriggerPayload(crypto.randomBytes(64 + w));
        expected.set(sha256(buf), true);
        fs.writeFileSync(samplePath, buf);
        totalFiles++;

        const p = new Promise((resolve) => {
          const env = { ...process.env, BLOODTEST_TEST_KEY_DELAY_MS: "25" };
          const cp = spawn(
            cli,
            ["scan", samplePath, "--quarantine", "--yes", "--vault", vaultDir, "--json"],
            { cwd: ROOT, env, stdio: ["ignore", "pipe", "pipe"] }
          );
          let stdout = "";
          let stderr = "";
          cp.stdout.on("data", (d) => { stdout += String(d); });
          cp.stderr.on("data", (d) => { stderr += String(d); });
          cp.once("close", (code) => resolve({ code, stdout, stderr }));
        });
        children.push(p);
      }

      const results = await Promise.all(children);
      for (const r of results) {
        assert.equal(r.code, 1, `round ${round}${shardLabel} worker failed: code=${r.code} ${r.stderr} ${r.stdout}`);
        const j = JSON.parse(r.stdout);
        assert.equal(
          j.quarantined.filter((s) => s.startsWith("quarantined:")).length,
          1,
          `round ${round}${shardLabel} not quarantined: ${r.stdout}`
        );
      }

      const keyIdFile = path.join(vaultDir, "vault.key.id");
      assert.equal(fs.existsSync(keyIdFile), true, `round ${round}${shardLabel} missing vault.key.id`);
      const singleKeyId = fs.readFileSync(keyIdFile, "utf8").trim();
      assert.ok(singleKeyId.length >= 8, `round ${round}${shardLabel} invalid key_id: ${singleKeyId}`);

      const listRes = spawnSync(cli, ["quarantine", "list", "--vault", vaultDir, "--json"], { cwd: ROOT, encoding: "utf8" });
      assert.equal(listRes.status, 0);
      const listJson = JSON.parse(listRes.stdout);
      assert.equal(listJson.records.length, WORKERS, `round ${round}${shardLabel} expected ${WORKERS} records`);
      assert.equal(listJson.needs_attention.length, 0, `round ${round}${shardLabel} unexpected vault issues`);
      for (const rec of listJson.records) {
        assert.equal(rec.key_id, singleKeyId, `round ${round}${shardLabel} key_id mismatch on ${rec.id}`);
      }

      // Restore all 8 concurrently-quarantined files and verify byte-for-byte SHA-256.
      const rAll = spawnSync(
        cli,
        ["quarantine", "restore", "--all", "--to-dir", restoreDir, "--vault", vaultDir, "--json"],
        { cwd: ROOT, encoding: "utf8" }
      );
      assert.equal(rAll.status, 0, rAll.stdout + rAll.stderr);
      const restored = fs.readdirSync(restoreDir);
      assert.equal(restored.length, WORKERS);
      for (const name of restored) {
        const h = sha256(fs.readFileSync(path.join(restoreDir, name)));
        assert.equal(expected.has(h), true, `round ${round}${shardLabel} SHA-256 mismatch on restored file`);
      }
    }
    assert.equal(totalFiles, ROUNDS * WORKERS);

    // Verify key_id mismatch is refused cleanly AND legacy empty key_id still restores.
    const vDir = path.join(tmpDir, "mismatch-vault");
    const sample = path.join(tmpDir, "mismatch.ps1");
    const payload = makeTriggerPayload(crypto.randomBytes(96));
    const origHash = sha256(payload);
    fs.writeFileSync(sample, payload);
    const qRes = spawnSync(cli, ["scan", sample, "--quarantine", "--yes", "--vault", vDir, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(qRes.status, 1);
    const listRes = spawnSync(cli, ["quarantine", "list", "--vault", vDir, "--json"], { cwd: ROOT, encoding: "utf8" });
    const recId = JSON.parse(listRes.stdout).records[0].id;
    const metaPath = path.join(vDir, "meta", `${recId}.btqm`);
    const origMeta = fs.readFileSync(metaPath, "utf8");

    // Wrong key_id -> refused (exit 2).
    fs.writeFileSync(metaPath, origMeta.replace(/^key_id=.*/m, "key_id=deadbeefdeadbeef"), "utf8");
    const badOut = path.join(tmpDir, "should-not-exist.ps1");
    const badRes = spawnSync(cli, ["quarantine", "restore", recId, "--to", badOut, "--vault", vDir], { cwd: ROOT, encoding: "utf8" });
    assert.equal(badRes.status, 2);
    assert.equal(fs.existsSync(badOut), false);
    assert.ok((badRes.stdout + badRes.stderr).toLowerCase().includes("key"), `Expected clear key mismatch message: ${badRes.stdout}${badRes.stderr}`);

    // Legacy empty key_id (pre-Gate-0b record) -> still restores byte-for-byte.
    fs.writeFileSync(metaPath, origMeta.replace(/^key_id=.*\r?\n/m, ""), "utf8");
    const legacyOut = path.join(tmpDir, "legacy-restored.ps1");
    const legRes = spawnSync(cli, ["quarantine", "restore", recId, "--to", legacyOut, "--vault", vDir], { cwd: ROOT, encoding: "utf8" });
    assert.equal(legRes.status, 0, legRes.stdout + legRes.stderr);
    assert.equal(sha256(fs.readFileSync(legacyOut)), origHash);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CI config guard: Windows N2 shards total exactly 50 rounds, use matrix.rounds, main has per-run concurrency, and test harness is never packaged", () => {
  const ciPath = path.join(ROOT, ".github", "workflows", "ci.yml");
  const ciSrc = fs.readFileSync(ciPath, "utf8");

  const shardMatches = [...ciSrc.matchAll(/\{\s*shard:\s*(\d+),\s*rounds:\s*(\d+)(?:,\s*extra:\s*"[^"]*")?\s*\}/g)];
  assert.equal(shardMatches.length, 3, `Expected exactly 3 Windows N2 shards in ci.yml, found ${shardMatches.length}`);
  const roundsList = shardMatches.map((m) => Number(m[2]));
  const total = roundsList.reduce((acc, n) => acc + n, 0);
  assert.equal(total, 50, `Windows N2 shard rounds must total exactly 50, got ${roundsList.join("+")}=${total}`);

  // Extract the windows-n2 job section and verify it actually passes matrix.rounds (never hardcoded).
  const n2Start = ciSrc.indexOf("\n  windows-n2:");
  assert.ok(n2Start !== -1, "Missing windows-n2 job in ci.yml");
  const afterN2 = ciSrc.slice(n2Start + 1);
  const nextJobMatch = afterN2.slice(1).match(/\n  [a-z][a-z0-9_-]*:/);
  const n2Block = nextJobMatch ? afterN2.slice(0, nextJobMatch.index + 1) : afterN2;
  assert.match(
    n2Block,
    /\$env:BLOODTEST_N2_ROUNDS\s*=\s*"\$\{\{\s*matrix\.rounds\s*\}\}"/,
    "windows-n2 must wire BLOODTEST_N2_ROUNDS to ${{ matrix.rounds }}"
  );
  assert.equal(
    /BLOODTEST_N2_ROUNDS\s*=\s*"?\d+"?/.test(n2Block),
    false,
    "windows-n2 must NOT hardcode BLOODTEST_N2_ROUNDS to a literal number"
  );
  assert.match(
    n2Block,
    /node\s+--test\s+tests\/gate0b-n2-race\.test\.mjs/,
    "windows-n2 must execute tests/gate0b-n2-race.test.mjs"
  );

  // Verify concurrency gives main its own per-run group using github.run_id (never cancels waiting main runs).
  const concMatch = ciSrc.match(/^concurrency:\s*\r?\n((?:[ \t]+.*\r?\n)+)/m);
  assert.ok(concMatch, "Missing concurrency block in ci.yml");
  const concBlock = concMatch[1];
  assert.match(concBlock, /refs\/heads\/main/, "concurrency block must branch on refs/heads/main");
  assert.match(concBlock, /github\.run_id/, "concurrency block must include github.run_id for per-run main groups");
  assert.match(concBlock, /cancel-in-progress:\s*\$\{\{\s*github\.ref\s*!=\s*'refs\/heads\/main'\s*\}\}/, "main runs must never set cancel-in-progress: true");

  // Ensure bloodtest-test-harness is never uploaded as a CI/release artifact or referenced in installers.
  const wfDir = path.join(ROOT, ".github", "workflows");
  for (const name of fs.readdirSync(wfDir)) {
    const txt = fs.readFileSync(path.join(wfDir, name), "utf8");
    if (txt.includes("upload-artifact") || txt.includes("gh release") || txt.includes("action-gh-release")) {
      const blocks = txt.split(/-\s+name:/).slice(1);
      for (const blk of blocks) {
        if (blk.includes("upload-artifact") || blk.includes("gh release") || blk.includes("action-gh-release")) {
          assert.equal(
            blk.includes("bloodtest-test-harness") || blk.includes("bt_cli.harness"),
            false,
            `${name} must NEVER upload or release bloodtest-test-harness`
          );
        }
      }
    }
  }
  const instDir = path.join(ROOT, "installers");
  if (fs.existsSync(instDir)) {
    const walk = (d) => {
      for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
        const full = path.join(d, ent.name);
        if (ent.isDirectory()) walk(full);
        else {
          const txt = fs.readFileSync(full, "utf8");
          assert.equal(
            txt.includes("bloodtest-test-harness") || txt.includes("bt_cli.harness"),
            false,
            `${full} must NEVER package bloodtest-test-harness`
          );
        }
      }
    };
    walk(instDir);
  }
});

test("parallel Node test runner streams finished files immediately and kills timed-out suites with a clear error", () => {
  const runner = path.join(ROOT, "scripts", "run-node-tests-parallel.mjs");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-runner-test-"));
  try {
    const fast = path.join(tmpDir, "fast.test.mjs");
    const slow = path.join(tmpDir, "slow.test.mjs");
    const hung = path.join(tmpDir, "hung.test.mjs");
    fs.writeFileSync(fast, `import test from "node:test"; test("fast-marker", () => { console.log("FAST_DONE"); });\n`);
    fs.writeFileSync(slow, `import test from "node:test"; test("slow-marker", async () => { await new Promise((r) => setTimeout(r, 700)); console.log("SLOW_DONE"); });\n`);
    fs.writeFileSync(hung, `import test from "node:test"; test("hung-marker", async () => { console.log("HUNG_STARTED"); await new Promise((r) => setTimeout(r, 30000)); });\n`);

    const baseEnv = { ...process.env };
    delete baseEnv.NODE_TEST_CONTEXT;
    const streamRes = spawnSync(process.execPath, [runner, fast, slow], {
      cwd: ROOT,
      env: { ...baseEnv, NODE_TEST_TIMEOUT_MS: "10000" },
      encoding: "utf8",
      timeout: 15000,
    });
    assert.equal(streamRes.status, 0, streamRes.stdout + streamRes.stderr);
    const fastIdx = streamRes.stdout.indexOf("fast.test.mjs (");
    const slowIdx = streamRes.stdout.indexOf("slow.test.mjs (");
    const summaryIdx = streamRes.stdout.indexOf("=== Parallel Node Test Summary ===");
    assert.ok(fastIdx !== -1 && slowIdx !== -1 && summaryIdx !== -1, streamRes.stdout);
    assert.ok(fastIdx < slowIdx && slowIdx < summaryIdx, `Expected fast file streamed before slow and before summary: ${streamRes.stdout}`);

    const t0 = Date.now();
    const toRes = spawnSync(process.execPath, [runner, hung], {
      cwd: ROOT,
      env: { ...baseEnv, NODE_TEST_TIMEOUT_MS: "1500" },
      encoding: "utf8",
      timeout: 15000,
    });
    const elapsed = Date.now() - t0;
    assert.notEqual(toRes.status, 0, "Timed-out test suite must fail runner");
    assert.match(toRes.stdout, /TIMED OUT/, `Expected TIMED OUT error message: ${toRes.stdout}`);
    assert.match(toRes.stdout, /TIMEOUT/, `Expected TIMEOUT label in summary: ${toRes.stdout}`);
    assert.ok(elapsed < 10000, `Timed-out suite must be killed promptly, took ${elapsed}ms`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
