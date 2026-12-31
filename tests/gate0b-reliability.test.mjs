import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");

function findBinary(envName, candidates) {
  if (process.env[envName] && fs.existsSync(process.env[envName])) {
    return path.resolve(process.env[envName]);
  }
  for (const c of candidates) {
    if (fs.existsSync(c)) return path.resolve(c);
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
  const prefix = Buffer.from("# synthetic-n-test vssadmin delete shadows\n", "utf8");
  return Buffer.concat([prefix, seedBytes]);
}

function findChrome() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
    return process.env.CHROME_PATH;
  }
  const candidates = [
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error("No Chromium-based browser found. Set CHROME_PATH.");
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
    srv.on("error", reject);
  });
}

async function waitForHttp(url, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url, { redirect: "manual" });
      if (r.status > 0) return r;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function withCdp(fn) {
  const chrome = findChrome();
  const port = await getFreePort();
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-g0b-cdp-"));
  const args = [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-extensions",
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${userDataDir}`,
    "about:blank",
  ];
  if (process.platform === "linux") {
    args.push("--no-sandbox", "--disable-dev-shm-usage");
  }
  const proc = spawn(chrome, args, { stdio: "ignore" });
  try {
    const verRes = await waitForHttp(`http://127.0.0.1:${port}/json/version`);
    const ver = await verRes.json();
    const listRes = await waitForHttp(`http://127.0.0.1:${port}/json/list`);
    const list = await listRes.json();
    const wsUrl = list[0]?.webSocketDebuggerUrl || ver.webSocketDebuggerUrl;
    const ws = new WebSocket(wsUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener("open", resolve, { once: true });
      ws.addEventListener("error", reject, { once: true });
    });
    let nextId = 1;
    const pending = new Map();
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && pending.has(msg.id)) {
        const { resolve, reject } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else resolve(msg.result);
      }
    });
    const send = (method, params = {}) =>
      new Promise((resolve, reject) => {
        const id = nextId++;
        pending.set(id, { resolve, reject });
        ws.send(JSON.stringify({ id, method, params }));
      });
    try {
      await send("Page.enable");
      await send("Runtime.enable");
      await fn(send);
    } finally {
      ws.close();
    }
  } finally {
    proc.kill("SIGKILL");
    await new Promise((r) => proc.once("exit", r));
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {
      // Ignore transient Chrome helper process lock on temp profile dir.
    }
  }
}

test("N1: health never scores incomplete checks across all 4 areas, failure modes, and UI", async () => {
  const { cli } = getBins();

  // Force each of the 4 areas to fail and time out.
  for (const area of ["settings", "ports", "autoruns", "apps"]) {
    for (const mode of ["failed", "timeout"]) {
      const env = { ...process.env, BLOODTEST_COLLECTOR_FAULT: `${area}=${mode}` };
      const jRes = spawnSync(cli, ["health", "--json"], { cwd: ROOT, env, encoding: "utf8", timeout: 30000 });
      const h = JSON.parse(jRes.stdout);
      const totalFindings = (h.hardening_failed || 0) + (h.port_risks || 0) + (h.autorun_risks || 0) + (h.vulnerabilities || 0);
      const expectedExit = totalFindings > 0 ? 1 : 3;
      assert.equal(jRes.status, expectedExit, `Expected exit ${expectedExit} for ${area}=${mode}, got ${jRes.status}: ${jRes.stdout}${jRes.stderr}`);
      assert.equal(h.complete, false, `${area}=${mode} must mark complete=false`);
      assert.equal(h.health_score, null, `${area}=${mode} must NOT emit an overall health_score`);
      assert.equal(h.areas_total, 4);
      const expectedStatus = mode === "timeout" ? "timed_out" : "failed";
      assert.equal(h.areas[area].status, expectedStatus);
      // On Windows all other 3 areas usually check cleanly; on Linux/macOS they are not_supported.
      if (process.platform === "win32") {
        assert.equal(h.areas_checked, 3, `Expected 3 of 4 areas checked on Windows for ${area}=${mode}, got ${h.areas_checked}`);
      } else {
        assert.ok(h.areas_checked < 4);
      }

      const tRes = spawnSync(cli, ["health"], { cwd: ROOT, env, encoding: "utf8", timeout: 30000 });
      assert.equal(tRes.status, expectedExit);
      assert.ok(
        tRes.stdout.includes(`Checkup incomplete: ${h.areas_checked} of 4 areas checked`),
        `Missing incomplete banner for ${area}=${mode}: ${tRes.stdout}`
      );
      assert.ok(tRes.stdout.includes("Not checked"), `Missing 'Not checked' label for ${area}=${mode}: ${tRes.stdout}`);
    }
  }

  // All not_supported: exit 3, 0 of 4 checked, null score.
  {
    const env = { ...process.env, BLOODTEST_COLLECTOR_FAULT: "all=not_supported" };
    const jRes = spawnSync(cli, ["health", "--json"], { cwd: ROOT, env, encoding: "utf8", timeout: 30000 });
    assert.equal(jRes.status, 3);
    const h = JSON.parse(jRes.stdout);
    assert.equal(h.complete, false);
    assert.equal(h.health_score, null);
    assert.equal(h.areas_checked, 0);
  }

  // On non-Windows hosts, native health checkup must honestly report incomplete (no invented 100/100).
  if (process.platform !== "win32") {
    const nativeRes = spawnSync(cli, ["health", "--json"], { cwd: ROOT, encoding: "utf8", timeout: 30000 });
    assert.equal(nativeRes.status, 3, `Non-Windows health must exit 3: ${nativeRes.stdout}`);
    const nh = JSON.parse(nativeRes.stdout);
    assert.equal(nh.complete, false);
    assert.equal(nh.health_score, null);
  }

  // Live UI (non-demo) with injected failures must display "Checkup incomplete", "Not checked", and "Try again".
  const port = await getFreePort();
  const uiProc = spawn(cli, ["ui", "--port", String(port), "--no-open"], {
    cwd: ROOT,
    env: { ...process.env, BLOODTEST_COLLECTOR_FAULT: "all=failed" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let outBuf = "";
  uiProc.stdout.on("data", (d) => { outBuf += String(d); });
  uiProc.stderr.on("data", (d) => { outBuf += String(d); });
  try {
    const tokenDeadline = Date.now() + 10000;
    let launchUrl = "";
    while (Date.now() < tokenDeadline) {
      const m = outBuf.match(/http:\/\/127\.0\.0\.1:\d+\/\?token=[0-9a-f]+/);
      if (m) { launchUrl = m[0]; break; }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(launchUrl, `Did not find UI launch URL in stdout: ${outBuf}`);

    await withCdp(async (send) => {
      await send("Page.navigate", { url: launchUrl });
      const waitDeadline = Date.now() + 10000;
      let txt = "";
      while (Date.now() < waitDeadline) {
        const res = await send("Runtime.evaluate", {
          expression: "document.body.innerText",
          returnByValue: true,
        });
        txt = String(res.result?.value || "");
        if (txt.includes("Checkup incomplete") && txt.includes("Not checked") && txt.includes("Try again")) break;
        await new Promise((r) => setTimeout(r, 150));
      }
      assert.ok(txt.includes("Checkup incomplete: 0 of 4 areas checked"), `UI missing incomplete banner: ${txt.slice(0, 400)}`);
      assert.ok(txt.includes("Not checked"), "UI missing 'Not checked' card label");
      assert.ok(txt.includes("Try again"), "UI missing 'Try again' button");
      const scoreRes = await send("Runtime.evaluate", {
        expression: "document.getElementById('hscore')?.textContent",
        returnByValue: true,
      });
      assert.equal(scoreRes.result?.value, "--", "UI must show '--' when checkup is incomplete");
    });
  } finally {
    uiProc.kill("SIGKILL");
    await new Promise((r) => uiProc.once("exit", r));
  }
});

test("N2: 8 concurrent processes never create two vault keys across 50 rounds; key_id mismatch refused", async () => {
  const { cli } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-n2-race-"));
  try {
    const ROUNDS = 50;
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
        assert.equal(r.code, 1, `round ${round} worker failed: code=${r.code} ${r.stderr} ${r.stdout}`);
        const j = JSON.parse(r.stdout);
        assert.equal(j.quarantined.filter((s) => s.startsWith("quarantined:")).length, 1, `round ${round} not quarantined: ${r.stdout}`);
      }

      const keyIdFile = path.join(vaultDir, "vault.key.id");
      assert.equal(fs.existsSync(keyIdFile), true, `round ${round} missing vault.key.id`);
      const singleKeyId = fs.readFileSync(keyIdFile, "utf8").trim();
      assert.ok(singleKeyId.length >= 8, `round ${round} invalid key_id: ${singleKeyId}`);

      const listRes = spawnSync(cli, ["quarantine", "list", "--vault", vaultDir, "--json"], { cwd: ROOT, encoding: "utf8" });
      assert.equal(listRes.status, 0);
      const listJson = JSON.parse(listRes.stdout);
      assert.equal(listJson.records.length, WORKERS, `round ${round} expected ${WORKERS} records`);
      assert.equal(listJson.needs_attention.length, 0, `round ${round} unexpected vault issues`);
      for (const rec of listJson.records) {
        assert.equal(rec.key_id, singleKeyId, `round ${round} key_id mismatch on ${rec.id}`);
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
        assert.equal(expected.has(h), true, `round ${round} SHA-256 mismatch on restored file`);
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

test("N3: no-overwrite restore, crash stages, pre-delete file-changed guard, and needs_attention listing", async () => {
  const { cli } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-n3-safe-"));
  try {
    // 1. Restore NEVER overwrites an existing file without --overwrite.
    const vault1 = path.join(tmpDir, "vault1");
    const orig1 = path.join(tmpDir, "report.ps1");
    const origBuf = makeTriggerPayload(Buffer.from("ORIGINAL-QUARANTINED-CONTENT"));
    fs.writeFileSync(orig1, origBuf);
    const q1 = spawnSync(cli, ["scan", orig1, "--quarantine", "--yes", "--vault", vault1, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(q1.status, 1);
    const rec1 = JSON.parse(spawnSync(cli, ["quarantine", "list", "--vault", vault1, "--json"], { cwd: ROOT, encoding: "utf8" }).stdout).records[0].id;

    // User creates newer work at the original path.
    const newerWork = Buffer.from("NEWER-USER-WORK-MUST-SURVIVE");
    fs.writeFileSync(orig1, newerWork);

    const noOv = spawnSync(cli, ["quarantine", "restore", rec1, "--vault", vault1], { cwd: ROOT, encoding: "utf8" });
    assert.equal(noOv.status, 2, `Restore without --overwrite must fail: ${noOv.stdout}${noOv.stderr}`);
    assert.deepEqual(fs.readFileSync(orig1), newerWork, "Newer user file MUST NOT be overwritten!");
    assert.ok((noOv.stdout + noOv.stderr).includes("--to") || (noOv.stdout + noOv.stderr).includes("--overwrite"));

    // Explicit --overwrite succeeds cleanly and restores exact original bytes.
    const yesOv = spawnSync(cli, ["quarantine", "restore", rec1, "--overwrite", "--vault", vault1], { cwd: ROOT, encoding: "utf8" });
    assert.equal(yesOv.status, 0, yesOv.stdout + yesOv.stderr);
    assert.deepEqual(fs.readFileSync(orig1), origBuf);

    // 2. Restore crash stages 1, 2, 3 leave no corruption and remain restorable.
    for (const st of [1, 2, 3]) {
      const v = path.join(tmpDir, `vault-rs${st}`);
      const p = path.join(tmpDir, `rs_${st}.ps1`);
      const buf = makeTriggerPayload(crypto.randomBytes(80));
      fs.writeFileSync(p, buf);
      assert.equal(spawnSync(cli, ["scan", p, "--quarantine", "--yes", "--vault", v, "--json"], { cwd: ROOT, encoding: "utf8" }).status, 1);
      const rid = JSON.parse(spawnSync(cli, ["quarantine", "list", "--vault", v, "--json"], { cwd: ROOT, encoding: "utf8" }).stdout).records[0].id;
      const out = path.join(tmpDir, `rs_out_${st}.ps1`);
      const crashRes = spawnSync(cli, ["quarantine", "restore", rid, "--to", out, "--restore-stop-stage", String(st), "--vault", v], { cwd: ROOT, encoding: "utf8" });
      assert.equal(crashRes.status, 0, `restore-stop-stage ${st} exited unexpectedly: ${crashRes.stdout}${crashRes.stderr}`);
      const midRecs = JSON.parse(spawnSync(cli, ["quarantine", "list", "--vault", v, "--json"], { cwd: ROOT, encoding: "utf8" }).stdout).records;
      assert.equal(midRecs[0].status, "quarantined", `restore-stop-stage ${st} must leave status as quarantined`);
      if (st === 1 || st === 2) {
        assert.equal(fs.existsSync(out), false, `restore-stop-stage ${st} must not leak temp file to destination`);
      } else {
        assert.equal(fs.existsSync(out), true, `restore-stop-stage 3 should have placed verified destination file`);
        assert.equal(sha256(fs.readFileSync(out)), sha256(buf), `restore-stop-stage 3 placed corrupted bytes`);
        const dupRes = spawnSync(cli, ["quarantine", "restore", rid, "--to", out, "--vault", v], { cwd: ROOT, encoding: "utf8" });
        assert.equal(dupRes.status, 2, `Second restore to existing stage-3 file without --overwrite must exit 2`);
      }
      const finalOut = path.join(tmpDir, `rs_final_${st}.ps1`);
      const okRes = spawnSync(cli, ["quarantine", "restore", rid, "--to", finalOut, "--overwrite", "--vault", v], { cwd: ROOT, encoding: "utf8" });
      assert.equal(okRes.status, 0, `recovery after restore-stop-stage ${st} failed: ${okRes.stdout}${okRes.stderr}`);
      assert.deepEqual(fs.readFileSync(finalOut), buf);
    }

    // 3. Pre-delete unchanged check: modifying file during pre-delete delay prevents deletion!
    const vaultCh = path.join(tmpDir, "vault-changed");
    const changingFile = path.join(tmpDir, "changing.ps1");
    fs.writeFileSync(changingFile, makeTriggerPayload(Buffer.from("INITIAL-VERSION")));
    const modifiedContent = Buffer.from("USER-MODIFIED-MID-SCAN-MUST-SURVIVE");

    const chPromise = new Promise((resolve) => {
      const env = { ...process.env, BLOODTEST_TEST_PRE_DELETE_DELAY_MS: "1500" };
      const cp = spawn(cli, ["scan", changingFile, "--quarantine", "--yes", "--vault", vaultCh, "--json"], {
        cwd: ROOT,
        env,
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      let modified = false;
      cp.stdout.on("data", (d) => { stdout += String(d); });
      cp.stderr.on("data", (d) => { stderr += String(d); });
      const metaDir = path.join(vaultCh, "meta");
      const timer = setInterval(() => {
        if (modified) return;
        try {
          if (fs.existsSync(metaDir) && fs.readdirSync(metaDir).some((f) => f.endsWith(".btqm"))) {
            fs.writeFileSync(changingFile, modifiedContent);
            modified = true;
            clearInterval(timer);
          }
        } catch { /* retry */ }
      }, 10);
      cp.once("close", (code) => {
        clearInterval(timer);
        resolve({ code, stdout, stderr, modified });
      });
    });
    const chRes = await chPromise;
    assert.equal(chRes.modified, true, "Test failed to modify file during pre-delete window");
    assert.equal(fs.existsSync(changingFile), true, `Modified file was deleted! ${chRes.stdout}${chRes.stderr}`);
    assert.deepEqual(fs.readFileSync(changingFile), modifiedContent, "Modified file contents altered!");
    assert.ok(chRes.stdout.includes("file_changed") || chRes.stdout.includes("changed"), `Expected file_changed notice: ${chRes.stdout}`);

    // 4. Damaged .btqm and orphan .btq appear under needs_attention.
    const vDmg = path.join(tmpDir, "vault-dmg");
    fs.mkdirSync(path.join(vDmg, "meta"), { recursive: true });
    fs.mkdirSync(path.join(vDmg, "blobs"), { recursive: true });
    fs.writeFileSync(path.join(vDmg, "meta", "badrec.btqm"), "not-valid-metadata", "utf8");
    fs.writeFileSync(path.join(vDmg, "blobs", "orphan99.btq"), Buffer.from("orphan-bytes"));

    const listDmg = spawnSync(cli, ["quarantine", "list", "--vault", vDmg, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(listDmg.status, 0);
    const dmgJson = JSON.parse(listDmg.stdout);
    assert.ok(dmgJson.needs_attention.length >= 2, `Expected >=2 needs_attention items, got ${JSON.stringify(dmgJson)}`);
    const kinds = dmgJson.needs_attention.map((x) => x.kind);
    assert.ok(kinds.some((k) => k.includes("damaged") || k.includes("corrupt")), `Missing damaged meta issue: ${JSON.stringify(dmgJson.needs_attention)}`);
    assert.ok(kinds.some((k) => k.includes("orphan")), `Missing orphan blob issue: ${JSON.stringify(dmgJson.needs_attention)}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("N4: scan reports skipped reasons separately, exit codes 0/1/2/3, and missing dir exits 2 on CLI and daemon", () => {
  const { cli, daemon } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-n4-scan-"));
  const lockedDir = path.join(tmpDir, "locked");
  try {
    const scanDir = path.join(tmpDir, "mixed");
    const skipOnlyDir = path.join(tmpDir, "skip-only");
    fs.mkdirSync(scanDir, { recursive: true });
    fs.mkdirSync(skipOnlyDir, { recursive: true });
    fs.mkdirSync(lockedDir, { recursive: true });

    // Clean file + threat file + 70 MB oversized file + symlink (if permitted).
    fs.writeFileSync(path.join(scanDir, "clean.txt"), "hello world\n");
    fs.writeFileSync(path.join(scanDir, "threat.ps1"), makeTriggerPayload(Buffer.from("n4-threat")));
    const bigPath = path.join(scanDir, "big.bin");
    const fd = fs.openSync(bigPath, "w");
    fs.ftruncateSync(fd, 70 * 1024 * 1024);
    fs.closeSync(fd);

    // Big file in skip-only folder.
    const bigSkip = path.join(skipOnlyDir, "big-only.bin");
    const fd2 = fs.openSync(bigSkip, "w");
    fs.ftruncateSync(fd2, 70 * 1024 * 1024);
    fs.closeSync(fd2);

    // Optional symlink test (POSIX or Windows Developer Mode).
    let symlinkCreated = false;
    try {
      fs.symlinkSync(path.join(scanDir, "clean.txt"), path.join(scanDir, "link.txt"));
      symlinkCreated = true;
    } catch {
      // Unprivileged Windows without Developer Mode cannot create symlinks; OK.
    }

    // Threat + skip -> exit 1 (threat wins over incomplete 3).
    const mRes = spawnSync(cli, ["scan", scanDir, "--json"], { cwd: ROOT, encoding: "utf8", timeout: 30000 });
    assert.equal(mRes.status, 1, `Expected exit 1 (threat wins over skip): ${mRes.stdout}${mRes.stderr}`);
    const mJson = JSON.parse(mRes.stdout);
    assert.equal(mJson.threats, 1);
    assert.equal(mJson.scanned, 2);
    assert.ok(mJson.skipped >= (symlinkCreated ? 2 : 1), `Expected skipped items: ${mRes.stdout}`);
    assert.ok(mJson.skipped_items.some((x) => x.reason === "too_large"), `Missing too_large reason: ${mRes.stdout}`);
    if (symlinkCreated) {
      assert.ok(mJson.skipped_items.some((x) => x.reason === "symlink_not_followed"), `Missing symlink_not_followed: ${mRes.stdout}`);
    }

    // Skip-only -> exit 3 (incomplete, 0 threats).
    const sRes = spawnSync(cli, ["scan", skipOnlyDir, "--json"], { cwd: ROOT, encoding: "utf8", timeout: 30000 });
    assert.equal(sRes.status, 3, `Expected exit 3 for skip-only folder: ${sRes.stdout}${sRes.stderr}`);
    const sJson = JSON.parse(sRes.stdout);
    assert.equal(sJson.threats, 0);
    assert.equal(sJson.skipped, 1);
    assert.equal(sJson.skipped_items[0].reason, "too_large");

    // Permission-denied folder (POSIX chmod 000 when non-root; Windows icacls /deny).
    const secretFile = path.join(lockedDir, "secret.txt");
    fs.writeFileSync(secretFile, "locked");
    let lockedApplied = false;
    if (process.platform === "win32") {
      const user = process.env.USERNAME || "";
      if (user) {
        const ic = spawnSync("icacls", [lockedDir, "/deny", `${user}:(OI)(CI)(R)`], { encoding: "utf8" });
        lockedApplied = ic.status === 0;
      }
    } else if (typeof process.getuid === "function" && process.getuid() !== 0) {
      fs.chmodSync(lockedDir, 0o000);
      lockedApplied = true;
    }
    if (lockedApplied) {
      const lRes = spawnSync(cli, ["scan", lockedDir, "--json"], { cwd: ROOT, encoding: "utf8", timeout: 30000 });
      assert.equal(lRes.status, 3, `Expected exit 3 on unreadable folder: ${lRes.stdout}${lRes.stderr}`);
      const lJson = JSON.parse(lRes.stdout);
      assert.ok(lJson.skipped >= 1);
      assert.ok(lJson.skipped_items.some((x) => x.reason === "no_permission"), `Expected no_permission: ${lRes.stdout}`);
    }

    // Missing directory exits 2 on BOTH CLI and daemon.
    const missing = path.join(tmpDir, "does-not-exist-anywhere");
    assert.equal(spawnSync(cli, ["scan", missing, "--json"], { cwd: ROOT, encoding: "utf8" }).status, 2);
    assert.equal(spawnSync(daemon, ["--once", "--watch", missing], { cwd: ROOT, encoding: "utf8" }).status, 2);
  } finally {
    if (process.platform === "win32") {
      const user = process.env.USERNAME || "";
      if (user) spawnSync("icacls", [lockedDir, "/remove:d", user], { encoding: "utf8" });
    } else {
      try { fs.chmodSync(lockedDir, 0o700); } catch { /* ignore */ }
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("N5: single shared quarantine guard blocks OS paths, relative/case/8.3/symlink, sig timeout, and dashboard is read-only", async () => {
  const { cli, daemon } = getBins();

  // Static check: neither CLI nor daemon calls bt_quarantine.quarantine_file* directly.
  for (const dir of [path.join(ROOT, "packages", "cli"), path.join(ROOT, "packages", "daemon")]) {
    for (const file of fs.readdirSync(dir)) {
      if (!file.endsWith(".blood")) continue;
      const src = fs.readFileSync(path.join(dir, file), "utf8");
      assert.equal(
        /bt_quarantine\.quarantine_file/.test(src),
        false,
        `${dir}/${file} must NOT call bt_quarantine.quarantine_file* directly; use bt_keys.safe_quarantine_file_stop_at`
      );
    }
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-n5-guard-"));
  try {
    const vault = path.join(tmpDir, "vault");
    const fakeWinDir = path.join(tmpDir, "FakeWindowsLongName");
    fs.mkdirSync(fakeWinDir, { recursive: true });
    const fakeFile = path.join(fakeWinDir, "trigger.ps1");
    const trigPayload = makeTriggerPayload(Buffer.from("n5-fake-windows-file"));
    fs.writeFileSync(fakeFile, trigPayload);
    // Keep real SystemRoot so Windows PowerShell/.NET assemblies still load cleanly;
    // set WINDIR to designate fakeWinDir as the protected Windows folder.
    const fakeEnv = { ...process.env, WINDIR: fs.realpathSync(fakeWinDir) };

    // 1. Relative path into FakeWindowsLongName -> CLI and daemon refuse, file preserved.
    const cliRel = spawnSync(cli, ["scan", "./FakeWindowsLongName/trigger.ps1", "--quarantine", "--yes", "--vault", vault, "--json"], {
      cwd: tmpDir,
      env: fakeEnv,
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(fs.existsSync(fakeFile), true, `CLI deleted relative protected file! ${cliRel.stdout}${cliRel.stderr}`);
    assert.ok(cliRel.stdout.includes("protected_system_file"), `CLI missing protected_system_file refusal: ${cliRel.stdout}`);

    const dRel = spawnSync(daemon, ["--once", "--watch", "./FakeWindowsLongName", "--quarantine", "--yes", "--vault", vault], {
      cwd: tmpDir,
      env: fakeEnv,
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(fs.existsSync(fakeFile), true, `Daemon deleted relative protected file! ${dRel.stdout}${dRel.stderr}`);
    assert.ok(dRel.stdout.includes("protected") || dRel.stdout.includes("refused"), `Daemon missing protected refusal: ${dRel.stdout}`);

    // 2. Mixed upper/lower case (Windows / macOS case-insensitive filesystems).
    if (process.platform === "win32" || process.platform === "darwin") {
      const mixedPath = path.join(tmpDir, "fAkEwInDoWsLoNgNaMe", "TrIgGeR.pS1");
      const cliMix = spawnSync(cli, ["scan", mixedPath, "--quarantine", "--yes", "--vault", vault, "--json"], {
        cwd: tmpDir,
        env: fakeEnv,
        encoding: "utf8",
        timeout: 30000,
      });
      assert.equal(fs.existsSync(fakeFile), true, `CLI deleted mixed-case protected file! ${cliMix.stdout}${cliMix.stderr}`);
      assert.ok(cliMix.stdout.includes("protected_system_file"), `CLI missing mixed-case refusal: ${cliMix.stdout}`);
    }

    // 3. Windows 8.3 short name (if enabled on the NTFS volume).
    if (process.platform === "win32") {
      const shortRes = spawnSync("cmd.exe", ["/c", `for %I in ("${fakeFile}") do @echo %~sI`], {
        encoding: "utf8",
        timeout: 10000,
      });
      const shortPath = (shortRes.stdout || "").trim();
      if (shortPath && shortPath.includes("~") && fs.existsSync(shortPath)) {
        const cliShort = spawnSync(cli, ["scan", shortPath, "--quarantine", "--yes", "--vault", vault, "--json"], {
          cwd: tmpDir,
          env: fakeEnv,
          encoding: "utf8",
          timeout: 30000,
        });
        assert.equal(fs.existsSync(fakeFile), true, `CLI deleted 8.3 protected file! ${cliShort.stdout}${cliShort.stderr}`);
        assert.ok(cliShort.stdout.includes("protected_system_file"), `CLI missing 8.3 refusal: ${cliShort.stdout}`);
      }
    }

    // 4. Symlink into FakeWindowsLongName (when symlink creation succeeds).
    const linkPath = path.join(tmpDir, "link_to_fake_win.ps1");
    let symlinkCreated = false;
    try {
      fs.symlinkSync(fakeFile, linkPath);
      symlinkCreated = true;
    } catch {
      // Unprivileged Windows without Developer Mode cannot create symlinks.
    }
    if (symlinkCreated) {
      const cliSym = spawnSync(cli, ["scan", linkPath, "--quarantine", "--yes", "--vault", vault, "--json"], {
        cwd: tmpDir,
        env: fakeEnv,
        encoding: "utf8",
        timeout: 30000,
      });
      assert.equal(fs.existsSync(fakeFile), true, `CLI deleted symlink target! ${cliSym.stdout}${cliSym.stderr}`);
      assert.ok(
        cliSym.stdout.includes("symlink_not_followed") || cliSym.stdout.includes("protected_system_file"),
        `CLI unexpected symlink response: ${cliSym.stdout}`
      );
    }

    // 5. Signature timeout (BLOODTEST_TEST_SIG_TIMEOUT=1) on BOTH CLI and daemon -> could_not_tell, file preserved!
    const sigDir = path.join(tmpDir, "sig-timeout");
    fs.mkdirSync(sigDir, { recursive: true });
    const sigScript = path.join(sigDir, "signed_like.ps1");
    fs.writeFileSync(
      sigScript,
      "# synthetic-n5 vssadmin delete shadows\n# SIG # Begin signature block\n# dummy\n# SIG # End signature block\n",
      "utf8"
    );
    const sigEnv = { ...process.env, BLOODTEST_TEST_SIG_TIMEOUT: "1" };

    const cliTo = spawnSync(cli, ["scan", sigScript, "--quarantine", "--yes", "--vault", vault, "--json"], {
      cwd: ROOT,
      env: sigEnv,
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(fs.existsSync(sigScript), true, `CLI deleted file on sig timeout! ${cliTo.stdout}${cliTo.stderr}`);
    assert.ok(cliTo.stdout.includes("could_not_tell") || cliTo.stdout.includes("refused"), `CLI missing could_not_tell refusal: ${cliTo.stdout}`);

    const dTo = spawnSync(daemon, ["--once", "--watch", sigDir, "--quarantine", "--yes", "--vault", vault], {
      cwd: ROOT,
      env: sigEnv,
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(fs.existsSync(sigScript), true, `Daemon deleted file on sig timeout! ${dTo.stdout}${dTo.stderr}`);
    assert.ok(dTo.stdout.includes("could_not_tell") || dTo.stdout.includes("refused"), `Daemon missing could_not_tell refusal: ${dTo.stdout}`);

    // 6. Dashboard /api/scan is strictly read-only even on a malicious trigger file.
    const dashDir = path.join(tmpDir, "dash-ro");
    fs.mkdirSync(dashDir, { recursive: true });
    const dashFile = path.join(dashDir, "dash_trigger.ps1");
    fs.writeFileSync(dashFile, makeTriggerPayload(Buffer.from("n5-dashboard-readonly")));
    const port = await getFreePort();
    const uiProc = spawn(cli, ["ui", "--port", String(port), "--no-open"], {
      cwd: ROOT,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let outBuf = "";
    uiProc.stdout.on("data", (d) => { outBuf += String(d); });
    uiProc.stderr.on("data", (d) => { outBuf += String(d); });
    try {
      const deadline = Date.now() + 10000;
      let token = "";
      while (Date.now() < deadline) {
        const m = outBuf.match(/\?token=([0-9a-f]+)/);
        if (m) { token = m[1]; break; }
        await new Promise((r) => setTimeout(r, 100));
      }
      assert.ok(token, `UI token not printed: ${outBuf}`);
      const bootRes = await fetch(`http://127.0.0.1:${port}/?token=${token}`, { redirect: "manual" });
      assert.equal(bootRes.status, 302);
      const setCookie = bootRes.headers.get("set-cookie") || "";
      const cookieVal = setCookie.split(";")[0];
      assert.ok(cookieVal.startsWith("bt_session="), `Missing session cookie: ${setCookie}`);

      const scanRes = await fetch(`http://127.0.0.1:${port}/api/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Origin": `http://127.0.0.1:${port}`,
          "Cookie": cookieVal,
          "X-BloodTest-Token": token,
        },
        body: JSON.stringify({ path: dashFile }),
      });
      assert.equal(scanRes.status, 200);
      const scanJson = await scanRes.json();
      assert.equal(scanJson.threats, 1);
      assert.equal(fs.existsSync(dashFile), true, "Dashboard /api/scan must NEVER delete or quarantine files");
    } finally {
      uiProc.kill("SIGKILL");
      await new Promise((r) => uiProc.once("exit", r));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
