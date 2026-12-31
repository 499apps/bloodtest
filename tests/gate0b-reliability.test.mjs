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

function getHarnessBin() {
  return findBinary("BLOODTEST_HARNESS_BIN", [
    path.join(ROOT, "target", "bloodtest-test-harness.exe"),
    path.join(ROOT, "target", "bloodtest-test-harness"),
  ]);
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
      const totalFindings =
        (h.hardening_failed ?? h.hardening_failed_so_far ?? 0) +
        (h.port_risks ?? h.port_risks_so_far ?? 0) +
        (h.autorun_risks ?? h.autorun_risks_so_far ?? 0) +
        (h.vulnerabilities ?? h.vulnerabilities_so_far ?? 0);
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
    assert.equal(listDmg.status, 3, `Expected exit 3 when vault has needs_attention items: ${listDmg.stdout}`);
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

  // Static check: neither CLI nor daemon calls bt_quarantine.quarantine_file* directly,
  // both call bt_keys.safe_quarantine_file_with_guard, neither constructs GuardCheck directly,
  // and every guard argument comes strictly from bt_keys.check_may_quarantine_cached.
  let cliGuardCalls = 0;
  let daemonGuardCalls = 0;
  for (const [label, dir] of [["cli", path.join(ROOT, "packages", "cli")], ["daemon", path.join(ROOT, "packages", "daemon")]]) {
    for (const file of fs.readdirSync(dir)) {
      if (!file.endsWith(".blood")) continue;
      const src = fs.readFileSync(path.join(dir, file), "utf8");
      assert.equal(
        /bt_quarantine\.quarantine_file/.test(src),
        false,
        `${dir}/${file} must NOT call bt_quarantine.quarantine_file* directly; use bt_keys.safe_quarantine_file_with_guard`
      );
      assert.equal(
        /GuardCheck\s*\{/.test(src),
        false,
        `${dir}/${file} must NOT construct GuardCheck directly; obtain it from bt_keys.check_may_quarantine_cached`
      );
      const cachedAssigned = new Set(
        [...src.matchAll(/let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*bt_keys\.check_may_quarantine_cached\s*\(/g)].map((m) => m[1])
      );
      for (const m of src.matchAll(/bt_keys\.safe_quarantine_file_with_guard\s*\(\s*[^,]+,\s*([A-Za-z_][A-Za-z0-9_]*)\s*,/g)) {
        const argVar = m[1];
        assert.ok(
          cachedAssigned.has(argVar),
          `${dir}/${file} passed '${argVar}' to bt_keys.safe_quarantine_file_with_guard without obtaining it from bt_keys.check_may_quarantine_cached`
        );
        if (label === "cli") cliGuardCalls++;
        else daemonGuardCalls++;
      }
    }
  }
  assert.ok(cliGuardCalls >= 1, "CLI must call bt_keys.safe_quarantine_file_with_guard");
  assert.ok(daemonGuardCalls >= 1, "Daemon must call bt_keys.safe_quarantine_file_with_guard");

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

    // 3. Windows 8.3 short name (if enabled on the NTFS volume):
    //    test short protected folder + long file, long protected folder + short file, and both short,
    //    for BOTH CLI and daemon — plus unresolvable WINDIR refusing to quarantine.
    if (process.platform === "win32") {
      const toShort = (p) => (spawnSync("cmd.exe", ["/c", `for %I in ("${p}") do @echo %~sI`], {
        encoding: "utf8",
        timeout: 10000,
      }).stdout || "").trim();
      const shortWinDir = toShort(fakeWinDir);
      const shortFile = toShort(fakeFile);
      const longWinDir = fs.realpathSync(fakeWinDir);
      const cases = [];
      if (shortWinDir && shortWinDir.includes("~") && fs.existsSync(shortWinDir)) {
        cases.push({ label: "short-windir-long-file", windir: shortWinDir, target: fakeFile, daemonWatch: fakeWinDir });
      }
      if (shortFile && shortFile.includes("~") && fs.existsSync(shortFile)) {
        cases.push({ label: "long-windir-short-file", windir: longWinDir, target: shortFile, daemonWatch: shortWinDir || fakeWinDir });
      }
      if (shortWinDir && shortFile && shortWinDir.includes("~") && shortFile.includes("~") && fs.existsSync(shortWinDir) && fs.existsSync(shortFile)) {
        cases.push({ label: "short-windir-short-file", windir: shortWinDir, target: shortFile, daemonWatch: shortWinDir });
      }
      for (const c of cases) {
        const cEnv = { ...process.env, WINDIR: c.windir };
        const cliC = spawnSync(cli, ["scan", c.target, "--quarantine", "--yes", "--vault", vault, "--json"], {
          cwd: tmpDir,
          env: cEnv,
          encoding: "utf8",
          timeout: 30000,
        });
        assert.equal(fs.existsSync(fakeFile), true, `CLI deleted protected file (${c.label})! ${cliC.stdout}${cliC.stderr}`);
        assert.ok(cliC.stdout.includes("protected_system_file"), `CLI missing protected_system_file (${c.label}): ${cliC.stdout}`);

        const dC = spawnSync(daemon, ["--once", "--watch", c.daemonWatch, "--quarantine", "--yes", "--vault", vault], {
          cwd: tmpDir,
          env: cEnv,
          encoding: "utf8",
          timeout: 30000,
        });
        assert.equal(fs.existsSync(fakeFile), true, `Daemon deleted protected file (${c.label})! ${dC.stdout}${dC.stderr}`);
        assert.ok(dC.stdout.includes("protected_system_file") || dC.stdout.includes("refused"), `Daemon missing protected refusal (${c.label}): ${dC.stdout}`);
      }

      // Unresolvable WINDIR must fail closed (never treated as "not protected").
      const unresDir = path.join(tmpDir, "unres-watch");
      fs.mkdirSync(unresDir, { recursive: true });
      const unresFile = path.join(unresDir, "trigger.ps1");
      fs.writeFileSync(unresFile, trigPayload);
      const bogusWinDir = path.join(tmpDir, "does-not-exist-windir-n5");
      const unresEnv = { ...process.env, WINDIR: bogusWinDir };
      const cliUnres = spawnSync(cli, ["scan", unresFile, "--quarantine", "--yes", "--vault", vault, "--json"], {
        cwd: tmpDir,
        env: unresEnv,
        encoding: "utf8",
        timeout: 30000,
      });
      assert.equal(fs.existsSync(unresFile), true, `CLI deleted file with unresolvable WINDIR! ${cliUnres.stdout}${cliUnres.stderr}`);
      assert.ok(cliUnres.stdout.includes("protected_root_unresolvable"), `CLI missing protected_root_unresolvable: ${cliUnres.stdout}`);

      const dUnres = spawnSync(daemon, ["--once", "--watch", unresDir, "--quarantine", "--yes", "--vault", vault], {
        cwd: tmpDir,
        env: unresEnv,
        encoding: "utf8",
        timeout: 30000,
      });
      assert.equal(fs.existsSync(unresFile), true, `Daemon deleted file with unresolvable WINDIR! ${dUnres.stdout}${dUnres.stderr}`);
      assert.ok(dUnres.stdout.includes("protected_root_unresolvable") || dUnres.stdout.includes("refused"), `Daemon missing protected_root_unresolvable: ${dUnres.stdout}`);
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

test("Fix 1 (N1): partial settings failure blocks score/grade; 1-of-12 readable shows no score in CLI, JSON, UI; normal Windows PC scores", async () => {
  const { cli } = getBins();

  if (process.platform === "win32") {
    // Normal Windows PC (including values confirmed missing) must still get a valid score.
    const normH = spawnSync(cli, ["health", "--json"], { cwd: ROOT, encoding: "utf8", timeout: 45000 });
    const nh = JSON.parse(normH.stdout);
    assert.equal(nh.complete, true, `Normal Windows PC should complete checkup: ${normH.stdout}`);
    assert.equal(typeof nh.health_score, "number", `Normal Windows PC should get a health_score: ${normH.stdout}`);
    assert.equal(typeof nh.hardening_score, "number", `Normal Windows PC should get a hardening_score: ${normH.stdout}`);

    const normA = spawnSync(cli, ["audit-hardening", "--json"], { cwd: ROOT, encoding: "utf8", timeout: 30000 });
    const na = JSON.parse(normA.stdout);
    assert.equal(na.collector_status, "checked", `Normal Windows PC hardening should be checked: ${normA.stdout}`);
    assert.equal(typeof na.score, "number");
    assert.notEqual(na.grade, null);

    // Every scored HomeSafe setting forced to failed and timed_out, one at a time -> no score or grade.
    const homeIds = [
      "win-fw-priv", "win-fw-pub", "win-uac", "win-av-rt", "win-smbv1",
      "win-rdp-off", "win-rdp-nla", "win-wdigest", "win-autorun", "win-secboot",
    ];
    for (const id of homeIds) {
      for (const mode of ["failed", "timeout"]) {
        const env = { ...process.env, BLOODTEST_COLLECTOR_FAULT: `setting:${id}=${mode}` };
        const res = spawnSync(cli, ["audit-hardening", "--json"], { cwd: ROOT, env, encoding: "utf8", timeout: 30000 });
        const j = JSON.parse(res.stdout);
        assert.equal(j.score, null, `${id}=${mode} must NOT give a score: ${res.stdout}`);
        assert.equal(j.grade, null, `${id}=${mode} must NOT give a grade: ${res.stdout}`);
        assert.equal(j.collector_status, mode === "timeout" ? "timed_out" : "failed");
        assert.ok(Array.isArray(j.checks) && j.checks.length === 12);
      }
    }

    // 1 of 12 readable (leave only win-secboot readable; fail all other 11).
    const fail11 = [
      "win-fw-priv", "win-fw-pub", "win-uac", "win-av-rt", "win-smbv1",
      "win-rdp-off", "win-rdp-nla", "win-wdigest", "win-autorun", "win-llmnr", "win-ps-log",
    ].map((x) => `setting:${x}=failed`).join(",");
    const env11 = { ...process.env, BLOODTEST_COLLECTOR_FAULT: fail11 };

    const tRes = spawnSync(cli, ["health"], { cwd: ROOT, env: env11, encoding: "utf8", timeout: 45000 });
    assert.ok(tRes.stdout.includes("Checkup incomplete"), `Text missing incomplete banner: ${tRes.stdout}`);
    assert.ok(!tRes.stdout.includes("Health Score:"), `Text must NOT show Health Score: ${tRes.stdout}`);
    assert.ok(!tRes.stdout.includes("Grade "), `Text must NOT show Grade: ${tRes.stdout}`);

    const jRes = spawnSync(cli, ["health", "--json"], { cwd: ROOT, env: env11, encoding: "utf8", timeout: 45000 });
    const hj = JSON.parse(jRes.stdout);
    assert.equal(hj.complete, false);
    assert.equal(hj.health_score, null);
    assert.equal(hj.hardening_score, null);
    assert.equal(hj.hardening_grade, null);

    // Live CDP dashboard with 1 of 12 readable shows "--" and "Not checked", still listing readable checks.
    const port = await getFreePort();
    const uiProc = spawn(cli, ["ui", "--port", String(port), "--no-open"], {
      cwd: ROOT,
      env: env11,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let outBuf = "";
    uiProc.stdout.on("data", (d) => { outBuf += String(d); });
    uiProc.stderr.on("data", (d) => { outBuf += String(d); });
    try {
      const deadline = Date.now() + 10000;
      let launchUrl = "";
      while (Date.now() < deadline) {
        const m = outBuf.match(/http:\/\/127\.0\.0\.1:\d+\/\?token=[0-9a-f]+/);
        if (m) { launchUrl = m[0]; break; }
        await new Promise((r) => setTimeout(r, 100));
      }
      assert.ok(launchUrl);
      await withCdp(async (send) => {
        await send("Page.navigate", { url: launchUrl });
        const wd = Date.now() + 15000;
        let txt = "";
        while (Date.now() < wd) {
          const ev = await send("Runtime.evaluate", { expression: "document.body.innerText", returnByValue: true });
          txt = String(ev.result?.value || "");
          if (txt.includes("Checkup incomplete") && (txt.includes("Not fully checked") || txt.includes("Not checked"))) break;
          await new Promise((r) => setTimeout(r, 150));
        }
        assert.ok(txt.includes("Checkup incomplete"), `UI missing incomplete banner: ${txt.slice(0, 400)}`);
        const sc = await send("Runtime.evaluate", { expression: "document.getElementById('hscore')?.textContent", returnByValue: true });
        assert.equal(sc.result?.value, "--");
      });
    } finally {
      uiProc.kill("SIGKILL");
      await new Promise((r) => uiProc.once("exit", r));
    }
  }
});

test("Fix 2 (N3): unreadable vault never looks empty across list, restore --all, and dashboard API", async () => {
  const { cli } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-fix2-vault-"));
  const metaDir = path.join(tmpDir, "unreadable-both", "meta");
  const blobsDir = path.join(tmpDir, "unreadable-both", "blobs");
  const mOnlyMeta = path.join(tmpDir, "unreadable-meta", "meta");
  const bOnlyBlobs = path.join(tmpDir, "unreadable-blobs", "blobs");

  const lockDir = (dir) => {
    if (process.platform === "win32") {
      const user = process.env.USERNAME || "";
      if (!user) return false;
      return spawnSync("icacls", [dir, "/deny", `${user}:(OI)(CI)(R)`], { encoding: "utf8" }).status === 0;
    }
    if (typeof process.getuid === "function" && process.getuid() === 0) return false;
    fs.chmodSync(dir, 0o000);
    return true;
  };
  const unlockDir = (dir) => {
    if (!fs.existsSync(dir)) return;
    if (process.platform === "win32") {
      const user = process.env.USERNAME || "";
      if (user) spawnSync("icacls", [dir, "/remove:d", user], { encoding: "utf8" });
    } else {
      try { fs.chmodSync(dir, 0o700); } catch { /* ignore */ }
    }
  };

  try {
    // 1. No vault yet -> empty, exit 0.
    const noVault = path.join(tmpDir, "does-not-exist-vault");
    const nvRes = spawnSync(cli, ["quarantine", "list", "--vault", noVault, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(nvRes.status, 0);
    const nvJson = JSON.parse(nvRes.stdout);
    assert.equal(nvJson.readable, true);
    assert.equal(nvJson.records.length, 0);

    // 2. Empty existing vault -> empty, exit 0.
    const emptyVault = path.join(tmpDir, "empty-vault");
    fs.mkdirSync(path.join(emptyVault, "meta"), { recursive: true });
    fs.mkdirSync(path.join(emptyVault, "blobs"), { recursive: true });
    const evRes = spawnSync(cli, ["quarantine", "list", "--vault", emptyVault, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(evRes.status, 0);
    const evJson = JSON.parse(evRes.stdout);
    assert.equal(evJson.readable, true);
    assert.equal(evJson.records.length, 0);

    // Helper to seed a valid vault with 1 quarantined file.
    const seedVault = (vDir, name) => {
      fs.mkdirSync(vDir, { recursive: true });
      const sPath = path.join(tmpDir, `${name}.ps1`);
      fs.writeFileSync(sPath, makeTriggerPayload(Buffer.from(name)));
      const q = spawnSync(cli, ["scan", sPath, "--quarantine", "--yes", "--vault", vDir, "--json"], { cwd: ROOT, encoding: "utf8" });
      assert.equal(q.status, 1, q.stdout + q.stderr);
    };

    const vMeta = path.join(tmpDir, "unreadable-meta");
    const vBlobs = path.join(tmpDir, "unreadable-blobs");
    const vBoth = path.join(tmpDir, "unreadable-both");
    seedVault(vMeta, "seed_m");
    seedVault(vBlobs, "seed_b");
    seedVault(vBoth, "seed_both");

    // 3. meta unreadable -> exit 2, partial=true, readable=false, never empty.
    if (lockDir(mOnlyMeta)) {
      const lm = spawnSync(cli, ["quarantine", "list", "--vault", vMeta, "--json"], { cwd: ROOT, encoding: "utf8" });
      assert.equal(lm.status, 2, `Expected exit 2 for unreadable meta: ${lm.stdout}`);
      const lmj = JSON.parse(lm.stdout);
      assert.equal(lmj.readable, false);
      assert.equal(lmj.partial, true);
      assert.ok(lmj.error.includes("The vault could not be read"));
      const rm = spawnSync(cli, ["quarantine", "restore", "--all", "--to-dir", path.join(tmpDir, "out_m"), "--vault", vMeta], { cwd: ROOT, encoding: "utf8" });
      assert.equal(rm.status, 2);
      assert.ok(rm.stdout.includes("The vault could not be read"));
    }

    // 4. blobs unreadable -> exit 2, partial=true, readable=false, never says missing_blob.
    if (lockDir(bOnlyBlobs)) {
      const lb = spawnSync(cli, ["quarantine", "list", "--vault", vBlobs, "--json"], { cwd: ROOT, encoding: "utf8" });
      assert.equal(lb.status, 2, `Expected exit 2 for unreadable blobs: ${lb.stdout}`);
      const lbj = JSON.parse(lb.stdout);
      assert.equal(lbj.readable, false);
      assert.equal(lbj.partial, true);
      assert.ok(!lbj.needs_attention.some((x) => x.kind === "missing_blob"), `Must NOT claim missing_blob when blobs unreadable: ${lb.stdout}`);
      assert.ok(lbj.needs_attention.some((x) => x.kind === "blob_unreadable"), `Expected blob_unreadable issue: ${lb.stdout}`);
      const rb = spawnSync(cli, ["quarantine", "restore", "--all", "--to-dir", path.join(tmpDir, "out_b"), "--vault", vBlobs], { cwd: ROOT, encoding: "utf8" });
      assert.equal(rb.status, 2);
    }

    // 5. both unreadable -> exit 2, readable=false, partial=false, dashboard /api/quarantine reports error.
    if (lockDir(metaDir) && lockDir(blobsDir)) {
      const l2 = spawnSync(cli, ["quarantine", "list", "--vault", vBoth], { cwd: ROOT, encoding: "utf8" });
      assert.equal(l2.status, 2);
      assert.ok(l2.stdout.includes("The vault could not be read"));
      const r2 = spawnSync(cli, ["quarantine", "restore", "--all", "--to-dir", path.join(tmpDir, "out_both"), "--vault", vBoth], { cwd: ROOT, encoding: "utf8" });
      assert.equal(r2.status, 2);

      const port = await getFreePort();
      const uiProc = spawn(cli, ["ui", "--port", String(port), "--vault", vBoth, "--no-open"], {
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
        assert.ok(token);
        const res = await fetch(`http://127.0.0.1:${port}/api/quarantine`, {
          headers: { "X-BloodTest-Token": token },
        });
        assert.equal(res.status, 200);
        const qj = await res.json();
        assert.equal(qj.readable, false);
        assert.ok(qj.error.includes("The vault could not be read"));
      } finally {
        uiProc.kill("SIGKILL");
        await new Promise((r) => uiProc.once("exit", r));
      }
    }
  } finally {
    unlockDir(mOnlyMeta);
    unlockDir(bOnlyBlobs);
    unlockDir(metaDir);
    unlockDir(blobsDir);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Fix 3 (N1): locale-independent netstat parsing via fake DE/FR/ES netstat.exe on PATH", {
  skip: process.platform === "win32"
    ? "POSIX shell netstat.exe shim test (Windows real netstat + DE/FR/ES samples covered by bt_exposure & bt_cli Blood tests)"
    : false,
}, () => {
  const { cli } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-fix3-locale-"));
  try {
    const samples = {
      de: "Aktive Verbindungen\n  Proto  Lokale Adresse         Remoteadresse          Status           PID\n  TCP    0.0.0.0:3389           0.0.0.0:0              ABHÖREN          1024\n",
      fr: "Connexions actives\n  Proto  Adresse locale         Adresse distante       État             PID\n  TCP    0.0.0.0:3389           0.0.0.0:0              ÉCOUTE           1024\n",
      es: "Conexiones activas\n  Proto  Dirección local        Dirección remota       Estado           PID\n  TCP    0.0.0.0:3389           0.0.0.0:0              ESCUCHANDO       1024\n",
    };
    const fakeBin = path.join(tmpDir, "netstat.exe");
    for (const [loc, txt] of Object.entries(samples)) {
      const sampleFile = path.join(tmpDir, `${loc}.txt`);
      fs.writeFileSync(sampleFile, txt, "utf8");
      fs.writeFileSync(fakeBin, `#!/bin/sh\ncat "${sampleFile}"\n`, "utf8");
      fs.chmodSync(fakeBin, 0o755);
      const env = { ...process.env, OS: "Windows_NT", PATH: `${tmpDir}:${process.env.PATH}` };
      const res = spawnSync(cli, ["audit-ports", "--json"], { cwd: ROOT, env, encoding: "utf8" });
      assert.equal(res.status, 1, `Expected exit 1 (port 3389 risk) for ${loc}: ${res.stdout}${res.stderr}`);
      const j = JSON.parse(res.stdout);
      assert.equal(j.collector_status, "checked");
      assert.equal(j.listening_ports, 1);
      assert.equal(j.exposure_findings[0].port, 3389);
    }

    // Unparseable output must return failed (exit 3), never 0 listening.
    const badFile = path.join(tmpDir, "bad.txt");
    fs.writeFileSync(badFile, "Zugriff verweigert\n", "utf8");
    fs.writeFileSync(fakeBin, `#!/bin/sh\ncat "${badFile}"\n`, "utf8");
    fs.chmodSync(fakeBin, 0o755);
    const badEnv = { ...process.env, OS: "Windows_NT", PATH: `${tmpDir}:${process.env.PATH}` };
    const badRes = spawnSync(cli, ["audit-ports", "--json"], { cwd: ROOT, env: badEnv, encoding: "utf8" });
    assert.equal(badRes.status, 3, `Expected exit 3 on garbage netstat output: ${badRes.stdout}`);
    const bj = JSON.parse(badRes.stdout);
    assert.equal(bj.collector_status, "failed");
    assert.equal(bj.listening_ports, null);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Fix 4 (N1): single commands say 'Not checked' with null counts/score for not_supported, timed_out, failed", () => {
  const { cli } = getBins();
  const specs = [
    ["audit-hardening", ["score", "grade", "passed", "failed"]],
    ["audit-ports", ["listening_ports"]],
    ["audit-autoruns", ["entries_scanned"]],
    ["audit-vulns", ["items_scanned"]],
  ];
  const modes = [
    ["not_supported", "not_supported"],
    ["timeout", "timed_out"],
    ["failed", "failed"],
  ];

  for (const [mode, expectedStatus] of modes) {
    const env = { ...process.env, BLOODTEST_COLLECTOR_FAULT: `all=${mode}` };
    for (const [cmd, nullKeys] of specs) {
      const tRes = spawnSync(cli, [cmd], { cwd: ROOT, env, encoding: "utf8", timeout: 20000 });
      assert.equal(tRes.status, 3, `${cmd} ${mode} text exit must be 3: ${tRes.stdout}`);
      assert.ok(tRes.stdout.includes("Not checked"), `${cmd} ${mode} missing 'Not checked': ${tRes.stdout}`);
      assert.ok(!tRes.stdout.includes("listening=0"), `${cmd} ${mode} must not print listening=0`);
      assert.ok(!tRes.stdout.includes("entries=0"), `${cmd} ${mode} must not print entries=0`);
      assert.ok(!tRes.stdout.includes("items=0"), `${cmd} ${mode} must not print items=0`);
      assert.ok(!tRes.stdout.includes("score=0/100"), `${cmd} ${mode} must not print score=0/100`);

      const jRes = spawnSync(cli, [cmd, "--json"], { cwd: ROOT, env, encoding: "utf8", timeout: 20000 });
      assert.equal(jRes.status, 3, `${cmd} ${mode} json exit must be 3: ${jRes.stdout}`);
      const j = JSON.parse(jRes.stdout);
      assert.equal(j.collector_status, expectedStatus, `${cmd} ${mode} wrong collector_status`);
      assert.ok(typeof j.collector_reason === "string" && j.collector_reason.length > 0);
      for (const k of nullKeys) {
        assert.equal(j[k], null, `${cmd} ${mode} field '${k}' must be null, got ${j[k]}`);
      }
    }
  }
});

test("Round 2 Fix 2: healthy defaults score 100 exit 0 in Home, 2 failed exit 1 in Strict, 1 failed exit 1 with UAC off", async () => {
  const cli = getHarnessBin();
  const baseFault = "ports=clean_empty,autoruns=clean_empty,apps=clean_empty";
  const homeEnv = { ...process.env, BLOODTEST_COLLECTOR_FAULT: `settings=defaults_home,${baseFault}` };
  const uacOffEnv = { ...process.env, BLOODTEST_COLLECTOR_FAULT: `settings=defaults_home_uac_off,${baseFault}` };

  // 1. Home profile, normal defaults -> score 100, 0 failed, exit 0 (text + JSON).
  const ht = spawnSync(cli, ["health", "--profile", "home"], { cwd: ROOT, env: homeEnv, encoding: "utf8", timeout: 20000 });
  assert.equal(ht.status, 0, `Home normal defaults must exit 0: ${ht.stdout}${ht.stderr}`);
  assert.ok(ht.stdout.includes("100/100"), ht.stdout);
  assert.ok(ht.stdout.includes("0 failed"), ht.stdout);
  const hjRes = spawnSync(cli, ["health", "--profile", "home", "--json"], { cwd: ROOT, env: homeEnv, encoding: "utf8", timeout: 20000 });
  assert.equal(hjRes.status, 0, hjRes.stdout);
  const hj = JSON.parse(hjRes.stdout);
  assert.equal(hj.complete, true);
  assert.equal(hj.health_score, 100);
  assert.equal(hj.hardening_score, 100);
  assert.equal(hj.hardening_failed, 0);

  // audit-hardening --profile home marks Strict-only checks Optional, not scored (never FAIL).
  const ah = spawnSync(cli, ["audit-hardening", "--profile", "home"], { cwd: ROOT, env: homeEnv, encoding: "utf8", timeout: 20000 });
  assert.equal(ah.status, 0, ah.stdout);
  assert.ok(ah.stdout.includes("OPTIONAL, NOT SCORED"), ah.stdout);
  assert.ok(!ah.stdout.includes("[FAIL]"), `Home defaults must not mark Strict checks as [FAIL]: ${ah.stdout}`);

  // 2. Strict profile, same PC -> 2 failed, exit 1 (text + JSON).
  const st = spawnSync(cli, ["health", "--profile", "strict"], { cwd: ROOT, env: homeEnv, encoding: "utf8", timeout: 20000 });
  assert.equal(st.status, 1, `Strict normal defaults must exit 1: ${st.stdout}${st.stderr}`);
  assert.ok(st.stdout.includes("2 failed"), st.stdout);
  const sjRes = spawnSync(cli, ["health", "--profile", "strict", "--json"], { cwd: ROOT, env: homeEnv, encoding: "utf8", timeout: 20000 });
  assert.equal(sjRes.status, 1, sjRes.stdout);
  const sj = JSON.parse(sjRes.stdout);
  assert.equal(sj.hardening_failed, 2);

  // 3. Home profile, UAC off -> 1 failed, exit 1 (text + JSON).
  const ut = spawnSync(cli, ["health", "--profile", "home"], { cwd: ROOT, env: uacOffEnv, encoding: "utf8", timeout: 20000 });
  assert.equal(ut.status, 1, `Home UAC off must exit 1: ${ut.stdout}${ut.stderr}`);
  assert.ok(ut.stdout.includes("1 failed"), ut.stdout);
  const ujRes = spawnSync(cli, ["health", "--profile", "home", "--json"], { cwd: ROOT, env: uacOffEnv, encoding: "utf8", timeout: 20000 });
  assert.equal(ujRes.status, 1, ujRes.stdout);
  const uj = JSON.parse(ujRes.stdout);
  assert.equal(uj.hardening_failed, 1);

  // 4. Dashboard checks for Home defaults, Strict, and Home UAC off.
  const port = await getFreePort();
  const uiProc = spawn(cli, ["ui", "--port", String(port), "--no-open"], {
    cwd: ROOT,
    env: homeEnv,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let outBuf = "";
  uiProc.stdout.on("data", (d) => { outBuf += String(d); });
  uiProc.stderr.on("data", (d) => { outBuf += String(d); });
  try {
    const deadline = Date.now() + 10000;
    let launchUrl = "";
    while (Date.now() < deadline) {
      const m = outBuf.match(/http:\/\/127\.0\.0\.1:\d+\/\?token=[0-9a-f]+/);
      if (m) { launchUrl = m[0]; break; }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(launchUrl, `UI URL missing: ${outBuf}`);
    await withCdp(async (send) => {
      await send("Page.navigate", { url: launchUrl });
      const wd = Date.now() + 15000;
      while (Date.now() < wd) {
        const ev = await send("Runtime.evaluate", {
          expression: "document.getElementById('hscore')?.textContent + '|' + document.getElementById('k-hard-sub')?.textContent",
          returnByValue: true,
        });
        if (String(ev.result?.value || "") === "100|Grade A · 0 failed") break;
        await new Promise((r) => setTimeout(r, 150));
      }
      const homeVals = await send("Runtime.evaluate", {
        expression: "JSON.stringify({score:document.getElementById('hscore')?.textContent,kh:document.getElementById('k-hard-sub')?.textContent,dashBadges:document.getElementById('hbadges')?.textContent,hardHtml:document.getElementById('hard-body')?.innerText})",
        returnByValue: true,
      });
      const hv = JSON.parse(String(homeVals.result?.value || "{}"));
      assert.equal(hv.score, "100");
      assert.equal(hv.kh, "Grade A · 0 failed");
      assert.ok(hv.dashBadges.includes("0 active findings"), `Expected 0 active findings on Home defaults: ${hv.dashBadges}`);
      assert.ok(hv.hardHtml.includes("Optional, not scored"), `Expected Optional, not scored in hardening table: ${hv.hardHtml.slice(0, 400)}`);

      // Switch dropdown to Strict and verify 2 failed.
      await send("Runtime.evaluate", {
        expression: "const sel=document.getElementById('profile');sel.value='strict';sel.dispatchEvent(new Event('change'));",
        returnByValue: true,
      });
      const wd2 = Date.now() + 10000;
      let sTxt = "";
      while (Date.now() < wd2) {
        const ev = await send("Runtime.evaluate", { expression: "document.getElementById('k-hard-sub')?.textContent", returnByValue: true });
        sTxt = String(ev.result?.value || "");
        if (sTxt.includes("2 failed")) break;
        await new Promise((r) => setTimeout(r, 150));
      }
      assert.ok(sTxt.includes("2 failed"), `Dashboard Strict profile should show 2 failed: ${sTxt}`);
    });
  } finally {
    uiProc.kill("SIGKILL");
    await new Promise((r) => uiProc.once("exit", r));
  }
});

test("Round 2 Fix 3: incomplete areas show 'Not fully checked' + findings so far in health and dashboard; empty shows 'Not checked'", async () => {
  const cli = getHarnessBin();
  const faultEnv = {
    ...process.env,
    BLOODTEST_COLLECTOR_FAULT: "settings=defaults_home,ports=failed,autoruns=partial_threat,apps=partial_vuln",
  };

  // health text & JSON.
  const ht = spawnSync(cli, ["health", "--profile", "home"], { cwd: ROOT, env: faultEnv, encoding: "utf8", timeout: 20000 });
  assert.equal(ht.status, 1, `Findings must exit 1 even when incomplete: ${ht.stdout}`);
  assert.ok(ht.stdout.includes("Checkup incomplete: 1 of 4 areas checked"), ht.stdout);
  assert.ok(!ht.stdout.includes("Health Score:"), ht.stdout);
  assert.ok(ht.stdout.includes("Open Ports:     Not checked"), ht.stdout);
  assert.ok(ht.stdout.includes("Autoruns:       Not fully checked"), ht.stdout);
  assert.ok(ht.stdout.includes("TempUpdater"), `Missing partial autorun finding in text: ${ht.stdout}`);
  assert.ok(ht.stdout.includes("Installed Apps: Not fully checked"), ht.stdout);
  assert.ok(ht.stdout.includes("CVE-2025-0411"), `Missing partial CVE finding in text: ${ht.stdout}`);

  const hjRes = spawnSync(cli, ["health", "--profile", "home", "--json"], { cwd: ROOT, env: faultEnv, encoding: "utf8", timeout: 20000 });
  assert.equal(hjRes.status, 1, hjRes.stdout);
  const hj = JSON.parse(hjRes.stdout);
  assert.equal(hj.complete, false);
  assert.equal(hj.health_score, null);
  assert.equal(hj.listening_ports, null);
  assert.equal(hj.port_risks, null);
  assert.equal(hj.port_risks_so_far, null);
  assert.equal(hj.areas.ports.partial_data, false);
  assert.equal(hj.autorun_entries, null);
  assert.equal(hj.autorun_risks, null);
  assert.ok(hj.autorun_risks_so_far >= 1, `Expected >= 1 autorun finding so far: ${hjRes.stdout}`);
  assert.equal(hj.autorun_risks_so_far, hj.areas.autoruns.findings.length);
  assert.equal(hj.areas.autoruns.partial_data, true);
  assert.ok(hj.areas.autoruns.findings.some((f) => f.name === "TempUpdater"));
  assert.equal(hj.installed_apps, null);
  assert.equal(hj.vulnerabilities, null);
  assert.ok(hj.vulnerabilities_so_far >= 1, `Expected >= 1 vulnerability finding so far: ${hjRes.stdout}`);
  assert.equal(hj.vulnerabilities_so_far, hj.areas.apps.findings.length);
  assert.equal(hj.areas.apps.partial_data, true);
  assert.ok(hj.areas.apps.findings.some((f) => f.cve === "CVE-2025-0411"));

  // Live dashboard check.
  const port = await getFreePort();
  const uiProc = spawn(cli, ["ui", "--port", String(port), "--no-open"], {
    cwd: ROOT,
    env: faultEnv,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let outBuf = "";
  uiProc.stdout.on("data", (d) => { outBuf += String(d); });
  uiProc.stderr.on("data", (d) => { outBuf += String(d); });
  try {
    const deadline = Date.now() + 10000;
    let launchUrl = "";
    while (Date.now() < deadline) {
      const m = outBuf.match(/http:\/\/127\.0\.0\.1:\d+\/\?token=[0-9a-f]+/);
      if (m) { launchUrl = m[0]; break; }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(launchUrl, `UI URL missing: ${outBuf}`);
    await withCdp(async (send) => {
      await send("Page.navigate", { url: launchUrl });
      const wd = Date.now() + 15000;
      let snap = null;
      while (Date.now() < wd) {
        const ev = await send("Runtime.evaluate", {
          expression: "JSON.stringify({score:document.getElementById('hscore')?.textContent,kp:document.getElementById('k-ports')?.textContent,ka:document.getElementById('k-auto')?.textContent,kv:document.getElementById('k-vuln')?.textContent,dash:document.getElementById('dash-findings-body')?.innerText,auto:document.getElementById('auto-body')?.innerText,vulns:document.getElementById('vulns-body')?.innerText})",
          returnByValue: true,
        });
        snap = JSON.parse(String(ev.result?.value || "{}"));
        if (snap.dash && snap.dash.includes("TempUpdater") && snap.dash.includes("CVE-2025-0411") && snap.ka === "Not fully checked" && snap.kv === "Not fully checked") break;
        await new Promise((r) => setTimeout(r, 150));
      }
      assert.equal(snap.score, "--");
      assert.equal(snap.kp, "Not checked");
      assert.equal(snap.ka, "Not fully checked");
      assert.equal(snap.kv, "Not fully checked");
      assert.ok(snap.dash.includes("TempUpdater"), `Dashboard findings missing TempUpdater: ${snap.dash}`);
      assert.ok(snap.dash.includes("CVE-2025-0411"), `Dashboard findings missing CVE-2025-0411: ${snap.dash}`);
      assert.ok(snap.auto.includes("Not fully checked") && snap.auto.includes("TempUpdater"), `Autoruns section incomplete: ${snap.auto}`);
      assert.ok(snap.vulns.includes("Not fully checked") && snap.vulns.includes("CVE-2025-0411"), `Vulns section incomplete: ${snap.vulns}`);
    });
  } finally {
    uiProc.kill("SIGKILL");
    await new Promise((r) => uiProc.once("exit", r));
  }
});

test("Round 2 Fix 4: unreadable/damaged vault records exit 3 reported once, restore good record, failed restore and unreadable vault exit 2", () => {
  const { cli } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-r2-fix4-"));
  const lockedPaths = [];
  const lockFile = (fp) => {
    if (process.platform === "win32") {
      const user = process.env.USERNAME || "";
      if (!user) return false;
      const r = spawnSync("icacls", [fp, "/deny", `${user}:(R)`], { encoding: "utf8" });
      if (r.status === 0) { lockedPaths.push(fp); return true; }
      return false;
    }
    if (typeof process.getuid === "function" && process.getuid() === 0) return false;
    fs.chmodSync(fp, 0o000);
    lockedPaths.push(fp);
    return true;
  };
  const unlockAll = () => {
    for (const fp of lockedPaths) {
      if (!fs.existsSync(fp)) continue;
      if (process.platform === "win32") {
        const user = process.env.USERNAME || "";
        if (user) spawnSync("icacls", [fp, "/remove:d", user], { encoding: "utf8" });
      } else {
        try { fs.chmodSync(fp, 0o700); } catch { /* ignore */ }
      }
    }
  };
  const seed = (vDir, name) => {
    const p = path.join(tmpDir, `${name}.ps1`);
    const content = makeTriggerPayload(Buffer.from(name));
    fs.writeFileSync(p, content);
    const q = spawnSync(cli, ["scan", p, "--quarantine", "--yes", "--vault", vDir, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(q.status, 1, q.stdout + q.stderr);
    const m = q.stdout.match(/quarantined:([0-9a-f]+)/);
    assert.ok(m, `Missing record id: ${q.stdout}`);
    return { id: m[1], hash: sha256(content) };
  };

  try {
    // 1. All records good -> list exit 0, restore --all exit 0.
    const vGood = path.join(tmpDir, "v-good");
    const good1 = seed(vGood, "all-good");
    assert.equal(spawnSync(cli, ["quarantine", "list", "--vault", vGood, "--json"], { cwd: ROOT, encoding: "utf8" }).status, 0);
    assert.equal(spawnSync(cli, ["quarantine", "restore", "--all", "--to-dir", path.join(tmpDir, "out-good"), "--vault", vGood], { cwd: ROOT, encoding: "utf8" }).status, 0);
    assert.equal(sha256(fs.readFileSync(path.join(tmpDir, "out-good", `${good1.id}.restored`))), good1.hash);

    // 2. One unreadable record + one good record -> reported ONCE as unreadable_record ("could not read"), exit 3, good restored!
    const vUnr = path.join(tmpDir, "v-unr");
    const badRec = seed(vUnr, "unr-bad");
    const okRec = seed(vUnr, "unr-good");
    const badMetaPath = path.join(vUnr, "meta", `${badRec.id}.btqm`);
    if (lockFile(badMetaPath)) {
      const lt = spawnSync(cli, ["quarantine", "list", "--vault", vUnr], { cwd: ROOT, encoding: "utf8" });
      assert.equal(lt.status, 3, `Unreadable record list must exit 3: ${lt.stdout}`);
      assert.ok(lt.stdout.includes("could not read"), `Text must say 'could not read': ${lt.stdout}`);
      assert.ok(!lt.stdout.includes("damaged"), `Text must NOT call unreadable record 'damaged': ${lt.stdout}`);
      assert.ok(lt.stdout.includes("1 need(s) attention"), `Expected exactly 1 need attention: ${lt.stdout}`);

      const lj = spawnSync(cli, ["quarantine", "list", "--vault", vUnr, "--json"], { cwd: ROOT, encoding: "utf8" });
      assert.equal(lj.status, 3, lj.stdout);
      const ljson = JSON.parse(lj.stdout);
      assert.equal(ljson.needs_attention.length, 1, `Unreadable record must be reported ONCE: ${lj.stdout}`);
      assert.equal(ljson.needs_attention[0].kind, "unreadable_record");

      const outUnr = path.join(tmpDir, "out-unr");
      const ra = spawnSync(cli, ["quarantine", "restore", "--all", "--to-dir", outUnr, "--vault", vUnr, "--json"], { cwd: ROOT, encoding: "utf8" });
      assert.equal(ra.status, 3, `restore --all with 1 unreadable + 1 good must exit 3: ${ra.stdout}`);
      const raj = JSON.parse(ra.stdout);
      assert.equal(raj.restored, 1);
      assert.equal(raj.failed, 0);
      assert.equal(raj.needs_attention, 1);
      assert.equal(sha256(fs.readFileSync(path.join(outUnr, `${okRec.id}.restored`))), okRec.hash);
    }

    // 3. One damaged record with matching blob -> reported once as damaged_record, exit 3.
    const vDmg = path.join(tmpDir, "v-dmg");
    const dRec = seed(vDmg, "dmg-one");
    fs.writeFileSync(path.join(vDmg, "meta", `${dRec.id}.btqm`), "not-valid-meta", "utf8");
    const ld = spawnSync(cli, ["quarantine", "list", "--vault", vDmg, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(ld.status, 3, ld.stdout);
    const ldj = JSON.parse(ld.stdout);
    assert.equal(ldj.needs_attention.length, 1, `Damaged record with blob must be reported once: ${ld.stdout}`);
    assert.equal(ldj.needs_attention[0].kind, "damaged_record");
    const rd = spawnSync(cli, ["quarantine", "restore", "--all", "--to-dir", path.join(tmpDir, "out-dmg"), "--vault", vDmg], { cwd: ROOT, encoding: "utf8" });
    assert.equal(rd.status, 3, rd.stdout);

    // 4. One failed restore (corrupted blob) -> exit 2.
    const vFail = path.join(tmpDir, "v-fail");
    const fRec = seed(vFail, "fail-blob");
    const fBlob = path.join(vFail, "blobs", `${fRec.id}.btq`);
    const b = fs.readFileSync(fBlob);
    b[b.length - 1] ^= 0xff;
    fs.writeFileSync(fBlob, b);
    const rf = spawnSync(cli, ["quarantine", "restore", "--all", "--to-dir", path.join(tmpDir, "out-fail"), "--vault", vFail, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(rf.status, 2, `Failed restore must exit 2: ${rf.stdout}`);
    assert.equal(JSON.parse(rf.stdout).failed, 1);

    // 5. Unreadable vault (meta dir locked) -> list exit 2, restore --all exit 2.
    const vLock = path.join(tmpDir, "v-lock");
    seed(vLock, "lock-vault");
    if (lockFile(path.join(vLock, "meta"))) {
      assert.equal(spawnSync(cli, ["quarantine", "list", "--vault", vLock], { cwd: ROOT, encoding: "utf8" }).status, 2);
      assert.equal(spawnSync(cli, ["quarantine", "restore", "--all", "--to-dir", path.join(tmpDir, "out-lock"), "--vault", vLock], { cwd: ROOT, encoding: "utf8" }).status, 2);
    }
  } finally {
    unlockAll();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Round 2 Fix 5: shipped bloodtest binary ignores fake-result BLOODTEST_COLLECTOR_FAULT values alone and together in CLI and dashboard", async () => {
  const { cli } = getBins();

  const fakeValues = [
    "settings=defaults_home",
    "settings=defaults_home_uac_off",
    "ports=clean_empty",
    "autoruns=clean_empty",
    "autoruns=partial_threat",
    "apps=clean_empty",
    "apps=partial_vuln",
    "settings=defaults_home,ports=clean_empty,autoruns=clean_empty,apps=clean_empty",
  ];

  // Static check: shipped bt_cli source files must not contain fake-result values or harness references.
  const shippedFiles = [
    "bt_cli.blood",
    "bt_cli_collectors.blood",
    "bt_cli_format.blood",
    "bt_cli_web.blood",
    "bt_cli_scan.blood",
    "bt_cli_quarantine.blood",
    "bt_cli_feed.blood",
  ];
  const forbiddenTokens = [
    "defaults_home",
    "defaults_home_uac_off",
    "clean_empty",
    "partial_threat",
    "partial_vuln",
    "bt_cli.harness",
  ];
  for (const name of shippedFiles) {
    const src = fs.readFileSync(path.join(ROOT, "packages", "cli", name), "utf8");
    for (const tok of forbiddenTokens) {
      assert.equal(src.includes(tok), false, `Shipped packages/cli/${name} must NOT contain '${tok}'`);
    }
  }

  // Binary check: compiled shipped binary must not contain fake-result preset tokens.
  const binBytes = fs.readFileSync(cli);
  for (const tok of ["defaults_home_uac_off", "partial_threat", "partial_vuln"]) {
    assert.equal(binBytes.includes(Buffer.from(tok, "utf8")), false, `Shipped binary must NOT contain '${tok}'`);
  }

  const pickHealth = (status, h) => ({
    status,
    complete: h.complete,
    health_score: h.health_score,
    hardening_score: h.hardening_score,
    hardening_failed: h.hardening_failed,
    port_risks: h.port_risks,
    autorun_risks: h.autorun_risks,
    vulnerabilities: h.vulnerabilities,
    areaStatuses: {
      settings: h.areas?.settings?.status,
      ports: h.areas?.ports?.status,
      autoruns: h.areas?.autoruns?.status,
      apps: h.areas?.apps?.status,
    },
  });

  // Baseline CLI health with BLOODTEST_COLLECTOR_FAULT unset.
  const baseEnv = { ...process.env };
  delete baseEnv.BLOODTEST_COLLECTOR_FAULT;
  const baseCli = spawnSync(cli, ["health", "--json"], { cwd: ROOT, env: baseEnv, encoding: "utf8", timeout: 45000 });
  const baseHealth = pickHealth(baseCli.status, JSON.parse(baseCli.stdout));

  // Every fake value alone and combined must produce identical CLI health result.
  for (const spec of fakeValues) {
    const env = { ...baseEnv, BLOODTEST_COLLECTOR_FAULT: spec };
    const r = spawnSync(cli, ["health", "--json"], { cwd: ROOT, env, encoding: "utf8", timeout: 45000 });
    const got = pickHealth(r.status, JSON.parse(r.stdout));
    assert.deepEqual(got, baseHealth, `Shipped CLI health changed with BLOODTEST_COLLECTOR_FAULT='${spec}'`);
  }

  // Dashboard check helper.
  const fetchDashHealth = async (faultSpec) => {
    const port = await getFreePort();
    const env = { ...baseEnv };
    if (faultSpec) env.BLOODTEST_COLLECTOR_FAULT = faultSpec;
    const uiProc = spawn(cli, ["ui", "--port", String(port), "--no-open"], {
      cwd: ROOT,
      env,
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
      assert.ok(token, `UI token missing: ${outBuf}`);
      const hRes = await fetch(`http://127.0.0.1:${port}/api/health`, {
        headers: { "X-BloodTest-Token": token },
      });
      assert.equal(hRes.status, 200);
      const hj = await hRes.json();
      const aRes = await fetch(`http://127.0.0.1:${port}/api/autoruns`, {
        headers: { "X-BloodTest-Token": token },
      });
      const vRes = await fetch(`http://127.0.0.1:${port}/api/vulns`, {
        headers: { "X-BloodTest-Token": token },
      });
      return {
        health: pickHealth(200, hj),
        autorunsText: await aRes.text(),
        vulnsText: await vRes.text(),
      };
    } finally {
      uiProc.kill("SIGKILL");
      await new Promise((r) => uiProc.once("exit", r));
    }
  };

  const dashBase = await fetchDashHealth("");
  for (const spec of [
    "settings=defaults_home,ports=clean_empty,autoruns=clean_empty,apps=clean_empty",
    "settings=defaults_home_uac_off,autoruns=partial_threat,apps=partial_vuln",
  ]) {
    const dashGot = await fetchDashHealth(spec);
    assert.deepEqual(dashGot.health, dashBase.health, `Shipped dashboard /api/health changed with BLOODTEST_COLLECTOR_FAULT='${spec}'`);
    if (!dashBase.autorunsText.includes("TempUpdater")) {
      assert.equal(dashGot.autorunsText.includes("TempUpdater"), false, `Shipped dashboard injected fake TempUpdater with '${spec}'`);
    }
    if (!dashBase.vulnsText.includes("CVE-2025-0411")) {
      assert.equal(dashGot.vulnsText.includes("CVE-2025-0411"), false, `Shipped dashboard injected fake CVE-2025-0411 with '${spec}'`);
    }
  }
});

test("Pre-0c Fix 1: delayed 8.3 long-path lookup still quarantines .txt quickly and unresolvable root refuses in plain English", {
  skip: process.platform !== "win32" ? "Windows-only 8.3 short-path lookup test" : false,
}, () => {
  const { cli } = getBins();

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pre0c-longpath-12345-"));
  try {
    const shortRes = spawnSync(`for %I in ("${tmpDir}") do @echo %~sI`, { shell: "cmd.exe", encoding: "utf8" });
    const shortDir = (shortRes.stdout || "").trim();
    assert.ok(shortDir && fs.existsSync(shortDir), `Failed to resolve 8.3 path for ${tmpDir}`);

    const threatPath = path.join(shortDir, "sample_threat.txt");
    const payload = makeTriggerPayload(Buffer.from("pre0c-delayed-path-txt"));
    fs.writeFileSync(threatPath, payload);

    // Compile a slow powershell.exe shim that delays 7s ONLY when invoked for GetLongPathName.
    const fakePsDir = path.join(tmpDir, "slow-ps");
    fs.mkdirSync(fakePsDir, { recursive: true });
    const shimSrc = path.join(fakePsDir, "slow_ps.c");
    const shimExe = path.join(fakePsDir, "powershell.exe");
    fs.writeFileSync(
      shimSrc,
      [
        "#define WIN32_LEAN_AND_MEAN",
        "#include <windows.h>",
        "#include <stdio.h>",
        "#include <string.h>",
        "int main(void) {",
        "  const char *cmd = GetCommandLineA();",
        "  if (cmd && strstr(cmd, \"GetLongPathName\")) { Sleep(7000); return 1; }",
        "  STARTUPINFOA si; PROCESS_INFORMATION pi;",
        "  ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);",
        "  ZeroMemory(&pi, sizeof(pi));",
        "  char buf[8192];",
        "  const char *args = strstr(cmd, \" \");",
        "  snprintf(buf, sizeof(buf), \"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe%s\", args ? args : \"\");",
        "  if (!CreateProcessA(NULL, buf, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return 99;",
        "  WaitForSingleObject(pi.hProcess, INFINITE);",
        "  DWORD ec = 1; GetExitCodeProcess(pi.hProcess, &ec);",
        "  CloseHandle(pi.hProcess); CloseHandle(pi.hThread);",
        "  return (int)ec;",
        "}",
      ].join("\n"),
      "utf8"
    );
    const cc = spawnSync("clang", ["-O1", shimSrc, "-o", shimExe], { encoding: "utf8" });
    assert.equal(cc.status, 0, `Failed to compile slow-ps shim: ${cc.stderr}`);

    const vaultDir = path.join(tmpDir, "vault-fast");
    const env = { ...process.env, PATH: `${fakePsDir}${path.delimiter}${process.env.PATH}` };
    const t0 = Date.now();
    const q = spawnSync(cli, ["scan", threatPath, "--quarantine", "--yes", "--vault", vaultDir, "--json"], {
      cwd: ROOT,
      env,
      encoding: "utf8",
      timeout: 30000,
    });
    const elapsed = Date.now() - t0;
    assert.equal(q.status, 1, q.stdout + q.stderr);
    const qj = JSON.parse(q.stdout);
    assert.equal(qj.threats, 1);
    assert.ok(
      qj.quarantined.length === 1 && qj.quarantined[0].startsWith("quarantined:"),
      `Expected quarantine to succeed despite slow powershell.exe GetLongPathName, got: ${JSON.stringify(qj.quarantined)}`
    );
    assert.equal(fs.existsSync(threatPath), false, "Threat file must be removed after quarantine");
    assert.ok(elapsed < 6000, `Direct Win32 path lookup should finish well under 6000ms, took ${elapsed}ms`);

    // Fail-closed check: an unresolvable WINDIR must still refuse quarantine with a plain-English message.
    const badPath = path.join(tmpDir, "sample_refuse.txt");
    fs.writeFileSync(badPath, makeTriggerPayload(Buffer.from("pre0c-unresolvable-root")));
    const badEnv = { ...process.env, WINDIR: path.join(tmpDir, "missing-windir-xyz") };
    const rq = spawnSync(cli, ["scan", badPath, "--quarantine", "--yes", "--vault", path.join(tmpDir, "vault-refuse"), "--json"], {
      cwd: ROOT,
      env: badEnv,
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(rq.status, 1, rq.stdout + rq.stderr);
    const rj = JSON.parse(rq.stdout);
    assert.equal(fs.existsSync(badPath), true, "File must stay untouched when WINDIR cannot be resolved");
    assert.ok(rj.quarantined[0].startsWith("refused:could_not_tell:"), `Expected fail-closed refusal, got ${JSON.stringify(rj.quarantined)}`);
    assert.ok(Array.isArray(rj.quarantine_notices) && rj.quarantine_notices.length === 1, `Expected quarantine_notices in JSON: ${rq.stdout}`);
    assert.equal(rj.quarantine_notices[0].file_still_present, true);
    assert.match(rj.quarantine_notices[0].message, /still on your PC/i);
    assert.match(rj.quarantine_notices[0].message, /Next:/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Pre-0c Fix 2 & 3: brief file lock retries safely, persistent lock explains plainly, and modified file is never deleted", {
  skip: process.platform !== "win32" ? "Windows-only FileShare.Read lock test" : false,
}, async () => {
  const { cli } = getBins();

  const holdReadLock = async (filePath, holdMs) => {
    const escaped = filePath.replace(/'/g, "''");
    const proc = spawn(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        `$fs=[System.IO.File]::Open('${escaped}', [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read); Write-Output 'LOCKED'; [Console]::Out.Flush(); Start-Sleep -Milliseconds ${holdMs}; $fs.Close()`,
      ],
      { stdio: ["ignore", "pipe", "pipe"] }
    );
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("Locker process did not print LOCKED in time")), 8000);
      let buf = "";
      proc.stdout.on("data", (d) => {
        buf += String(d);
        if (buf.includes("LOCKED")) {
          clearTimeout(t);
          resolve();
        }
      });
      proc.once("exit", (code) => {
        clearTimeout(t);
        if (!buf.includes("LOCKED")) reject(new Error(`Locker exited early (${code})`));
      });
    });
    return proc;
  };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pre0c-lock-"));
  const procs = [];
  try {
    // 1. Brief FileShare.Read lock (1400ms) -> bounded retry (~2.4s window) succeeds, original removed, restore matches byte-for-byte.
    const briefFile = path.join(tmpDir, "brief_locked.txt");
    const briefBuf = makeTriggerPayload(Buffer.from("pre0c-brief-lock-content"));
    fs.writeFileSync(briefFile, briefBuf);
    const briefVault = path.join(tmpDir, "vault-brief");
    const locker1 = await holdReadLock(briefFile, 1400);
    procs.push(locker1);
    const q1 = spawnSync(cli, ["scan", briefFile, "--quarantine", "--yes", "--vault", briefVault, "--json"], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(q1.status, 1, q1.stdout + q1.stderr);
    const j1 = JSON.parse(q1.stdout);
    assert.ok(
      j1.quarantined.length === 1 && j1.quarantined[0].startsWith("quarantined:"),
      `Brief lock retry must succeed, got: ${JSON.stringify(j1.quarantined)} notices=${JSON.stringify(j1.quarantine_notices)}`
    );
    assert.equal(fs.existsSync(briefFile), false, "Briefly locked file must be removed once lock releases");
    const recId = j1.quarantined[0].split(":")[1];
    const restored = path.join(tmpDir, "brief_restored.txt");
    const rs = spawnSync(cli, ["quarantine", "restore", recId, "--to", restored, "--vault", briefVault], {
      cwd: ROOT,
      encoding: "utf8",
    });
    assert.equal(rs.status, 0, rs.stdout + rs.stderr);
    assert.equal(sha256(fs.readFileSync(restored)), sha256(briefBuf));

    // 2. Persistent FileShare.Read lock (12000ms > retry window, killed right after CLI returns) -> fails cleanly, file intact, plain-English notice in JSON and text.
    const permFile = path.join(tmpDir, "perm_locked.txt");
    fs.writeFileSync(permFile, makeTriggerPayload(Buffer.from("pre0c-perm-lock-content")));
    const locker2 = await holdReadLock(permFile, 12000);
    procs.push(locker2);
    const q2 = spawnSync(cli, ["scan", permFile, "--quarantine", "--yes", "--vault", path.join(tmpDir, "vault-perm"), "--json"], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(q2.status, 1, q2.stdout + q2.stderr);
    const j2 = JSON.parse(q2.stdout);
    assert.equal(fs.existsSync(permFile), true, "Persistently locked file must remain on disk");
    assert.ok(
      j2.quarantined.length === 1 && j2.quarantined[0].startsWith("quarantine_failed:"),
      `Expected quarantine_failed for persistent lock, got ${JSON.stringify(j2.quarantined)}`
    );
    assert.ok(Array.isArray(j2.quarantine_notices) && j2.quarantine_notices.length === 1, `Expected quarantine_notices: ${q2.stdout}`);
    assert.equal(j2.quarantine_notices[0].file_still_present, true);
    assert.match(j2.quarantine_notices[0].message, /still on your PC/i);
    assert.match(j2.quarantine_notices[0].message, /another program|in use|locked/i);
    assert.match(j2.quarantine_notices[0].message, /Next:/i);
    try { locker2.kill("SIGKILL"); } catch { /* ignore */ }
    await new Promise((r) => setTimeout(r, 150));

    // Text output also explains in plain words.
    const q2tLocker = await holdReadLock(permFile, 12000);
    procs.push(q2tLocker);
    const q2t = spawnSync(cli, ["scan", permFile, "--quarantine", "--yes", "--vault", path.join(tmpDir, "vault-perm-txt")], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(q2t.status, 1, q2t.stdout + q2t.stderr);
    assert.match(q2t.stdout, /still on your PC/i);
    assert.match(q2t.stdout, /Next:/i);
    try { q2tLocker.kill("SIGKILL"); } catch { /* ignore */ }
    await new Promise((r) => setTimeout(r, 150));

    // 3. Modified file during pre-delete delay -> never deleted, new bytes preserved, plain-English notice.
    const modFile = path.join(tmpDir, "modified_threat.txt");
    fs.writeFileSync(modFile, makeTriggerPayload(Buffer.from("pre0c-before-modify")));
    const modVault = path.join(tmpDir, "vault-mod");
    const newBytes = Buffer.from("USER-MODIFIED-DO-NOT-DELETE");
    const modEnv = { ...process.env, BLOODTEST_TEST_PRE_DELETE_DELAY_MS: "1500" };
    const scanProc = spawn(cli, ["scan", modFile, "--quarantine", "--yes", "--vault", modVault, "--json"], {
      cwd: ROOT,
      env: modEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let modOut = "";
    let modErr = "";
    scanProc.stdout.on("data", (d) => { modOut += String(d); });
    scanProc.stderr.on("data", (d) => { modErr += String(d); });
    // Wait until the vault metadata file exists (staging+verify complete, now inside pre-delete sleep window).
    const metaDir = path.join(modVault, "meta");
    const waitDeadline = Date.now() + 10000;
    let staged = false;
    while (Date.now() < waitDeadline) {
      if (fs.existsSync(metaDir) && fs.readdirSync(metaDir).some((n) => n.endsWith(".btqm"))) {
        staged = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 30));
    }
    assert.equal(staged, true, "Timed out waiting for staged .btqm metadata file before modifying target");
    fs.writeFileSync(modFile, newBytes);
    const modCode = await new Promise((resolve) => scanProc.once("close", resolve));
    assert.equal(modCode, 1, modOut + modErr);
    const mj = JSON.parse(modOut);
    assert.equal(fs.existsSync(modFile), true, "Modified file must NEVER be deleted");
    assert.deepEqual(fs.readFileSync(modFile), newBytes, "Modified file bytes must stay intact");
    assert.equal(mj.quarantined[0], "quarantine_failed:file_changed");
    assert.ok(Array.isArray(mj.quarantine_notices) && mj.quarantine_notices.length === 1);
    assert.match(mj.quarantine_notices[0].message, /still on your PC/i);
    assert.match(mj.quarantine_notices[0].message, /changed/i);
    assert.match(mj.quarantine_notices[0].message, /Next:/i);
  } finally {
    for (const p of procs) {
      try { p.kill("SIGKILL"); } catch { /* ignore */ }
    }
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Pre-0c Fix 3: daemon refused_details explain in plain words that file is still there, why, and what to do next", () => {
  const { daemon } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pre0c-daemon-"));
  try {
    const watchDir = path.join(tmpDir, "watch");
    const vaultDir = path.join(tmpDir, "vault");
    fs.mkdirSync(watchDir, { recursive: true });
    fs.writeFileSync(path.join(watchDir, "sample.txt"), makeTriggerPayload(Buffer.from("pre0c-daemon-refuse")));

    const env = { ...process.env };
    if (process.platform === "win32") {
      env.WINDIR = path.join(tmpDir, "missing-windir-xyz");
    } else {
      // Trigger a fail-closed refusal on POSIX via BLOODTEST_TEST_SIG_TIMEOUT=1 on a .ps1 with signature marker
      fs.writeFileSync(
        path.join(watchDir, "signed.ps1"),
        makeTriggerPayload(Buffer.from("# SIG # Begin signature block\n"))
      );
      env.BLOODTEST_TEST_SIG_TIMEOUT = "1";
    }
    const r = spawnSync(daemon, ["--once", "--watch", watchDir, "--vault", vaultDir, "--quarantine", "--yes"], {
      cwd: ROOT,
      env,
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(r.status, 1, r.stdout + r.stderr);
    const j = JSON.parse(r.stdout.trim());
    assert.ok(Array.isArray(j.refused_details) && j.refused_details.length >= 1, `Expected refused_details in daemon JSON: ${r.stdout}`);
    assert.equal(j.refused_details[0].file_still_present, true);
    assert.match(j.refused_details[0].message, /still on your PC/i);
    assert.match(j.refused_details[0].message, /Next:/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function setDenyDelete(dirPath, filePath, denied) {
  if (process.platform === "win32") {
    const user = process.env.USERNAME || "";
    if (!user) return false;
    if (denied) {
      // Use explicit FileSystemAccessRule WITHOUT Synchronize (icacls /deny u:(D) also denies
      // Synchronize, which blocks synchronous reads). Denying Delete on the file plus
      // DeleteSubdirectoriesAndFiles on its parent keeps reading allowed and fails DeleteFileW
      // with ERROR_ACCESS_DENIED (5).
      const dEsc = dirPath.replace(/'/g, "''");
      const fEsc = filePath.replace(/'/g, "''");
      const uEsc = user.replace(/'/g, "''");
      const ps = [
        `$env:PSModulePath=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\\v1.0\\Modules';`,
        `$d='${dEsc}'; $f='${fEsc}'; $u='${uEsc}';`,
        `$da=Get-Acl -LiteralPath $d; $da.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($u,'DeleteSubdirectoriesAndFiles','Deny'))); Set-Acl -LiteralPath $d $da;`,
        `$fa=Get-Acl -LiteralPath $f; $fa.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($u,'Delete','Deny'))); Set-Acl -LiteralPath $f $fa;`,
      ].join(" ");
      const r = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", ps], { encoding: "utf8" });
      if (r.status !== 0) {
        console.error("setDenyDelete failed:", r.status, r.stderr);
      }
      return r.status === 0;
    }
    spawnSync("icacls", [filePath, "/remove:d", user], { encoding: "utf8" });
    spawnSync("icacls", [dirPath, "/remove:d", user], { encoding: "utf8" });
    return true;
  }
  if (typeof process.getuid === "function" && process.getuid() === 0) return false;
  fs.chmodSync(dirPath, denied ? 0o555 : 0o755);
  return true;
}

test("PR3 Review: no permission to delete reports permission_denied (not file_locked), honest original_not_removed status, and restorable backup (CLI + daemon)", (t) => {
  const { cli, daemon } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr3-perm-"));
  const cliDir = path.join(tmpDir, "cli-watch");
  const cliFile = path.join(cliDir, "deny_del_cli.txt");
  const cliVault = path.join(tmpDir, "vault-cli");
  const dDir = path.join(tmpDir, "daemon-watch");
  const dFile = path.join(dDir, "deny_del_daemon.txt");
  const dVault = path.join(tmpDir, "vault-daemon");
  let cliLocked = false;
  let dLocked = false;
  try {
    fs.mkdirSync(cliDir, { recursive: true });
    fs.mkdirSync(dDir, { recursive: true });
    const cliPayload = makeTriggerPayload(Buffer.from("pr3-deny-delete-cli"));
    const dPayload = makeTriggerPayload(Buffer.from("pr3-deny-delete-daemon"));
    fs.writeFileSync(cliFile, cliPayload);
    fs.writeFileSync(dFile, dPayload);
    cliLocked = setDenyDelete(cliDir, cliFile, true);
    dLocked = setDenyDelete(dDir, dFile, true);
    if (!cliLocked || !dLocked) {
      t.skip("Cannot deny delete permission in this environment (e.g. root or missing USERNAME)");
      return;
    }

    // 1. CLI scan --quarantine --yes
    const q = spawnSync(cli, ["scan", cliFile, "--quarantine", "--yes", "--vault", cliVault, "--json"], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(q.status, 1, q.stdout + q.stderr);
    const qj = JSON.parse(q.stdout);
    assert.equal(fs.existsSync(cliFile), true, "Unremovable file must stay on disk");
    assert.equal(qj.quarantined[0], "quarantine_failed:permission_denied", `Expected permission_denied, got ${JSON.stringify(qj.quarantined)}`);
    assert.ok(Array.isArray(qj.quarantine_notices) && qj.quarantine_notices.length === 1, `Missing quarantine_notices: ${q.stdout}`);
    const notice = qj.quarantine_notices[0];
    assert.equal(notice.reason, "permission_denied");
    assert.equal(notice.file_still_present, true);
    assert.equal(notice.file_presence, "present");
    assert.match(notice.message, /still on your PC/i);
    assert.match(notice.message, /permission/i);
    assert.doesNotMatch(notice.message, /file locked|another program kept/i);
    assert.match(notice.message, /Next:/i);

    const listJ = spawnSync(cli, ["quarantine", "list", "--vault", cliVault, "--json"], {
      cwd: ROOT,
      encoding: "utf8",
    });
    assert.equal(listJ.status, 3, `List with original_not_removed must exit 3: ${listJ.stdout}`);
    const lj = JSON.parse(listJ.stdout);
    assert.equal(lj.records.length, 1);
    assert.equal(lj.records[0].status, "original_not_removed");
    assert.ok(lj.needs_attention.some((x) => x.kind === "original_not_removed"), `Expected original_not_removed in needs_attention: ${listJ.stdout}`);

    const listT = spawnSync(cli, ["quarantine", "list", "--vault", cliVault], {
      cwd: ROOT,
      encoding: "utf8",
    });
    assert.equal(listT.status, 3, listT.stdout);
    assert.match(listT.stdout, /original[_ ]not[_ ]removed/i);

    const restoredCli = path.join(tmpDir, "restored_cli.txt");
    const rs = spawnSync(cli, ["quarantine", "restore", lj.records[0].id, "--to", restoredCli, "--vault", cliVault], {
      cwd: ROOT,
      encoding: "utf8",
    });
    assert.equal(rs.status, 0, rs.stdout + rs.stderr);
    assert.equal(sha256(fs.readFileSync(restoredCli)), sha256(cliPayload));

    // 2. Daemon --once --quarantine --yes
    const dr = spawnSync(daemon, ["--once", "--watch", dDir, "--vault", dVault, "--quarantine", "--yes"], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(dr.status, 1, dr.stdout + dr.stderr);
    const dj = JSON.parse(dr.stdout.trim());
    assert.equal(fs.existsSync(dFile), true, "Unremovable file must stay on disk after daemon sweep");
    assert.equal(dj.refused[0], "quarantine_failed:permission_denied", `Daemon expected permission_denied, got ${JSON.stringify(dj.refused)}`);
    assert.ok(Array.isArray(dj.refused_details) && dj.refused_details.length === 1, `Missing daemon refused_details: ${dr.stdout}`);
    const dd = dj.refused_details[0];
    assert.equal(dd.reason, "permission_denied");
    assert.equal(dd.file_still_present, true);
    assert.equal(dd.file_presence, "present");
    assert.match(dd.message, /still on your PC/i);
    assert.match(dd.message, /permission/i);
    assert.doesNotMatch(dd.message, /file locked|another program kept/i);
    assert.match(dd.message, /Next:/i);

    const dList = spawnSync(cli, ["quarantine", "list", "--vault", dVault, "--json"], {
      cwd: ROOT,
      encoding: "utf8",
    });
    assert.equal(dList.status, 3, dList.stdout);
    const dlj = JSON.parse(dList.stdout);
    assert.equal(dlj.records.length, 1);
    assert.equal(dlj.records[0].status, "original_not_removed");
    assert.ok(dlj.needs_attention.some((x) => x.kind === "original_not_removed"));
  } finally {
    if (cliLocked) setDenyDelete(cliDir, cliFile, false);
    if (dLocked) setDenyDelete(dDir, dFile, false);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR3 Review: two scans of an unremovable file reuse one backup and promote once permission is restored", (t) => {
  const { cli } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr3-dedup-"));
  const watchDir = path.join(tmpDir, "watch");
  const target = path.join(watchDir, "sticky_threat.txt");
  const vault = path.join(tmpDir, "vault");
  let locked = false;
  try {
    fs.mkdirSync(watchDir, { recursive: true });
    const payload = makeTriggerPayload(Buffer.from("pr3-dedup-unchanged-file"));
    fs.writeFileSync(target, payload);
    locked = setDenyDelete(watchDir, target, true);
    if (!locked) {
      t.skip("Cannot deny delete permission in this environment");
      return;
    }

    // Scan #1 -> 1 backup with status original_not_removed.
    const s1 = spawnSync(cli, ["scan", target, "--quarantine", "--yes", "--vault", vault, "--json"], { cwd: ROOT, encoding: "utf8", timeout: 30000 });
    assert.equal(s1.status, 1, s1.stdout + s1.stderr);
    const l1 = JSON.parse(spawnSync(cli, ["quarantine", "list", "--vault", vault, "--json"], { cwd: ROOT, encoding: "utf8" }).stdout);
    assert.equal(l1.records.length, 1);
    assert.equal(l1.records[0].status, "original_not_removed");
    const recId = l1.records[0].id;
    assert.equal(fs.readdirSync(path.join(vault, "blobs")).filter((n) => n.endsWith(".btq")).length, 1);
    assert.equal(fs.readdirSync(path.join(vault, "meta")).filter((n) => n.endsWith(".btqm")).length, 1);

    // Scan #2 -> MUST NOT create a second copy or second record.
    const s2 = spawnSync(cli, ["scan", target, "--quarantine", "--yes", "--vault", vault, "--json"], { cwd: ROOT, encoding: "utf8", timeout: 30000 });
    assert.equal(s2.status, 1, s2.stdout + s2.stderr);
    const l2Res = spawnSync(cli, ["quarantine", "list", "--vault", vault, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(l2Res.status, 3, l2Res.stdout);
    const l2 = JSON.parse(l2Res.stdout);
    assert.equal(l2.records.length, 1, `Second scan created duplicate record: ${l2Res.stdout}`);
    assert.equal(l2.records[0].id, recId, "Second scan must reuse the existing backup record ID");
    assert.equal(l2.records[0].status, "original_not_removed");
    assert.equal(fs.readdirSync(path.join(vault, "blobs")).filter((n) => n.endsWith(".btq")).length, 1, "Second scan created duplicate .btq blob");
    assert.equal(fs.readdirSync(path.join(vault, "meta")).filter((n) => n.endsWith(".btqm")).length, 1, "Second scan created duplicate .btqm metadata");

    // Restore delete permission -> Scan #3 promotes the same record to quarantined and removes the file.
    setDenyDelete(watchDir, target, false);
    locked = false;
    const s3 = spawnSync(cli, ["scan", target, "--quarantine", "--yes", "--vault", vault, "--json"], { cwd: ROOT, encoding: "utf8", timeout: 30000 });
    assert.equal(s3.status, 1, s3.stdout + s3.stderr);
    const s3j = JSON.parse(s3.stdout);
    assert.equal(s3j.quarantined[0], `quarantined:${recId}`, `Third scan should promote same record: ${s3.stdout}`);
    assert.equal(fs.existsSync(target), false, "Original file should be removed once permission is restored");
    const l3Res = spawnSync(cli, ["quarantine", "list", "--vault", vault, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(l3Res.status, 0, `Promoted vault should list exit 0: ${l3Res.stdout}`);
    const l3 = JSON.parse(l3Res.stdout);
    assert.equal(l3.records.length, 1);
    assert.equal(l3.records[0].id, recId);
    assert.equal(l3.records[0].status, "quarantined");
    assert.equal(l3.needs_attention.length, 0);

    const restored = path.join(tmpDir, "promoted_restored.txt");
    const rr = spawnSync(cli, ["quarantine", "restore", recId, "--to", restored, "--vault", vault], { cwd: ROOT, encoding: "utf8" });
    assert.equal(rr.status, 0, rr.stdout + rr.stderr);
    assert.equal(sha256(fs.readFileSync(restored)), sha256(payload));
  } finally {
    if (locked) setDenyDelete(watchDir, target, false);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR3 Review: file removed by another program before final step reports gone and keeps restorable backup (CLI + daemon)", async () => {
  const { cli, daemon } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr3-gone-"));
  const waitForMetaAndDelete = async (metaDir, targetPath) => {
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline) {
      if (fs.existsSync(metaDir) && fs.readdirSync(metaDir).some((n) => n.endsWith(".btqm"))) {
        fs.unlinkSync(targetPath);
        return true;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    return false;
  };
  try {
    // 1. CLI
    const cliFile = path.join(tmpDir, "vanish_cli.txt");
    const cliVault = path.join(tmpDir, "vault-cli");
    const cliPayload = makeTriggerPayload(Buffer.from("pr3-vanished-cli"));
    fs.writeFileSync(cliFile, cliPayload);
    const cliEnv = { ...process.env, BLOODTEST_TEST_PRE_DELETE_DELAY_MS: "1500" };
    const cp = spawn(cli, ["scan", cliFile, "--quarantine", "--yes", "--vault", cliVault, "--json"], {
      cwd: ROOT,
      env: cliEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let cliOut = "";
    let cliErr = "";
    cp.stdout.on("data", (d) => { cliOut += String(d); });
    cp.stderr.on("data", (d) => { cliErr += String(d); });
    assert.equal(await waitForMetaAndDelete(path.join(cliVault, "meta"), cliFile), true, "Timed out waiting for CLI .btqm");
    const cliCode = await new Promise((resolve) => cp.once("close", resolve));
    assert.equal(cliCode, 1, cliOut + cliErr);
    const cj = JSON.parse(cliOut);
    assert.equal(cj.quarantined[0], "quarantine_failed:file_missing", `Expected file_missing, got ${JSON.stringify(cj.quarantined)}`);
    assert.ok(Array.isArray(cj.quarantine_notices) && cj.quarantine_notices.length === 1, cliOut);
    assert.equal(cj.quarantine_notices[0].file_still_present, false);
    assert.equal(cj.quarantine_notices[0].file_presence, "gone");
    assert.match(cj.quarantine_notices[0].message, /no longer there/i);
    assert.match(cj.quarantine_notices[0].message, /BloodTest did not remove it/i);
    assert.match(cj.quarantine_notices[0].message, /Next:/i);

    const cliList = spawnSync(cli, ["quarantine", "list", "--vault", cliVault, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(cliList.status, 3, cliList.stdout);
    const clj = JSON.parse(cliList.stdout);
    assert.equal(clj.records[0].status, "original_gone_backup_kept");
    assert.equal(clj.records[0].original_presence, "gone");
    assert.equal(clj.records[0].status_message, "original no longer there, backup kept");
    assert.ok(clj.needs_attention.some((x) => x.kind === "original_gone_backup_kept" && x.reason === "original no longer there, backup kept"));

    const cliRestored = path.join(tmpDir, "vanish_cli_restored.txt");
    const crs = spawnSync(cli, ["quarantine", "restore", clj.records[0].id, "--to", cliRestored, "--vault", cliVault], { cwd: ROOT, encoding: "utf8" });
    assert.equal(crs.status, 0, crs.stdout + crs.stderr);
    assert.equal(sha256(fs.readFileSync(cliRestored)), sha256(cliPayload));

    // 2. Daemon
    const dWatch = path.join(tmpDir, "daemon-watch");
    const dVault = path.join(tmpDir, "vault-daemon");
    fs.mkdirSync(dWatch, { recursive: true });
    const dFile = path.join(dWatch, "vanish_daemon.txt");
    const dPayload = makeTriggerPayload(Buffer.from("pr3-vanished-daemon"));
    fs.writeFileSync(dFile, dPayload);
    const dEnv = { ...process.env, BLOODTEST_TEST_PRE_DELETE_DELAY_MS: "1500" };
    const dp = spawn(daemon, ["--once", "--watch", dWatch, "--vault", dVault, "--quarantine", "--yes"], {
      cwd: ROOT,
      env: dEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let dOut = "";
    let dErr = "";
    dp.stdout.on("data", (d) => { dOut += String(d); });
    dp.stderr.on("data", (d) => { dErr += String(d); });
    assert.equal(await waitForMetaAndDelete(path.join(dVault, "meta"), dFile), true, "Timed out waiting for daemon .btqm");
    const dCode = await new Promise((resolve) => dp.once("close", resolve));
    assert.equal(dCode, 1, dOut + dErr);
    const dj = JSON.parse(dOut.trim());
    assert.equal(dj.refused[0], "quarantine_failed:file_missing", dOut);
    assert.ok(Array.isArray(dj.refused_details) && dj.refused_details.length === 1, dOut);
    assert.equal(dj.refused_details[0].file_still_present, false);
    assert.equal(dj.refused_details[0].file_presence, "gone");
    assert.match(dj.refused_details[0].message, /no longer there/i);
    assert.match(dj.refused_details[0].message, /BloodTest did not remove it/i);

    const dList = spawnSync(cli, ["quarantine", "list", "--vault", dVault, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(dList.status, 3, dList.stdout);
    const dlj = JSON.parse(dList.stdout);
    assert.equal(dlj.records[0].status, "original_gone_backup_kept");
    assert.equal(dlj.records[0].original_presence, "gone");
    assert.equal(dlj.records[0].status_message, "original no longer there, backup kept");
    assert.ok(dlj.needs_attention.some((x) => x.kind === "original_gone_backup_kept" && x.reason === "original no longer there, backup kept"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR3 Review: crash before removal (--stop-stage 3 and --stop-stage 4) records original_not_removed honestly", () => {
  const { cli } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr3-crash-"));
  try {
    for (const st of [3, 4]) {
      const vault = path.join(tmpDir, `vault-stage-${st}`);
      const target = path.join(tmpDir, `crash_stage_${st}.txt`);
      const payload = makeTriggerPayload(Buffer.from(`pr3-crash-stage-${st}`));
      fs.writeFileSync(target, payload);
      const q = spawnSync(cli, ["scan", target, "--quarantine", "--yes", "--stop-stage", String(st), "--vault", vault, "--json"], {
        cwd: ROOT,
        encoding: "utf8",
        timeout: 30000,
      });
      assert.equal(q.status, 1, q.stdout + q.stderr);
      assert.equal(fs.existsSync(target), true, `stop-stage ${st} must leave original intact`);
      assert.deepEqual(fs.readFileSync(target), payload);

      const listRes = spawnSync(cli, ["quarantine", "list", "--vault", vault, "--json"], { cwd: ROOT, encoding: "utf8" });
      assert.equal(listRes.status, 3, `stop-stage ${st} list must exit 3: ${listRes.stdout}`);
      const lj = JSON.parse(listRes.stdout);
      assert.equal(lj.records.length, 1);
      assert.equal(lj.records[0].status, "original_not_removed", `stop-stage ${st} must record original_not_removed, not quarantined`);
      assert.ok(lj.needs_attention.some((x) => x.kind === "original_not_removed"), `stop-stage ${st} missing original_not_removed in needs_attention: ${listRes.stdout}`);

      const restored = path.join(tmpDir, `restored_stage_${st}.txt`);
      const rs = spawnSync(cli, ["quarantine", "restore", lj.records[0].id, "--to", restored, "--vault", vault], { cwd: ROOT, encoding: "utf8" });
      assert.equal(rs.status, 0, rs.stdout + rs.stderr);
      assert.equal(sha256(fs.readFileSync(restored)), sha256(payload));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function setDenyMetaWrite(metaDir, denied) {
  if (process.platform === "win32") {
    const user = process.env.USERNAME || "";
    if (!user) return false;
    if (denied) {
      const mEsc = metaDir.replace(/'/g, "''");
      const uEsc = user.replace(/'/g, "''");
      const ps = [
        `$env:PSModulePath=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\\v1.0\\Modules';`,
        `$m='${mEsc}'; $u='${uEsc}';`,
        `$a=Get-Acl -LiteralPath $m; $a.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($u,'Write','Deny'))); Set-Acl -LiteralPath $m $a;`,
      ].join(" ");
      const r = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", ps], { encoding: "utf8" });
      if (r.status !== 0) {
        console.error("setDenyMetaWrite failed:", r.status, r.stderr);
      }
      return r.status === 0;
    }
    spawnSync("icacls", [metaDir, "/remove:d", user], { encoding: "utf8" });
    return true;
  }
  if (typeof process.getuid === "function" && process.getuid() === 0) return false;
  fs.chmodSync(metaDir, denied ? 0o555 : 0o755);
  return true;
}

function setDenyLstat(subDir, filePath, denied) {
  if (process.platform === "win32") {
    const user = process.env.USERNAME || "";
    if (!user) return false;
    if (denied) {
      const r1 = spawnSync("icacls", [filePath, "/deny", `${user}:(F)`], { encoding: "utf8" });
      const r2 = spawnSync("icacls", [subDir, "/deny", `${user}:(F)`], { encoding: "utf8" });
      return r1.status === 0 && r2.status === 0;
    }
    // Unlock parent directory FIRST so icacls can access the child file.
    spawnSync("icacls", [subDir, "/remove:d", user], { encoding: "utf8" });
    spawnSync("icacls", [filePath, "/remove:d", user], { encoding: "utf8" });
    return true;
  }
  if (typeof process.getuid === "function" && process.getuid() === 0) return false;
  fs.chmodSync(subDir, denied ? 0o000 : 0o755);
  return true;
}

async function waitForMetaAndRun(metaDir, onFound) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (fs.existsSync(metaDir) && fs.readdirSync(metaDir).some((n) => n.endsWith(".btqm"))) {
      await onFound();
      return true;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  return false;
}

test("PR3 R2 Point 1: CLI and daemon read vault at most once per scan across many threats and still reuse verified unremoved backups", () => {
  const { cli, daemon } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr3-r2-p1-"));
  try {
    const runSide = (label, isDaemon) => {
      const scanDir = path.join(tmpDir, `${label}-dir`);
      const vault = path.join(tmpDir, `${label}-vault`);
      fs.mkdirSync(scanDir, { recursive: true });
      const seededFile = path.join(scanDir, "t_00_seeded.txt");
      const seededPayload = makeTriggerPayload(Buffer.from(`${label}-seeded-00`));
      fs.writeFileSync(seededFile, seededPayload);
      const seedRes = spawnSync(cli, ["scan", seededFile, "--quarantine", "--yes", "--stop-stage", "4", "--vault", vault, "--json"], {
        cwd: ROOT,
        encoding: "utf8",
        timeout: 30000,
      });
      assert.equal(seedRes.status, 1, seedRes.stdout + seedRes.stderr);
      const preList = JSON.parse(spawnSync(cli, ["quarantine", "list", "--vault", vault, "--json"], { cwd: ROOT, encoding: "utf8" }).stdout);
      assert.equal(preList.records.length, 1);
      assert.equal(preList.records[0].status, "original_not_removed");
      const seededId = preList.records[0].id;

      for (let i = 1; i <= 25; i++) {
        fs.writeFileSync(
          path.join(scanDir, `t_${String(i).padStart(2, "0")}.txt`),
          makeTriggerPayload(Buffer.from(`${label}-threat-${i}`))
        );
      }

      if (!isDaemon) {
        const q = spawnSync(cli, ["scan", scanDir, "--quarantine", "--yes", "--vault", vault, "--json"], {
          cwd: ROOT,
          encoding: "utf8",
          timeout: 60000,
        });
        assert.equal(q.status, 1, q.stdout + q.stderr);
        const qj = JSON.parse(q.stdout);
        assert.equal(qj.vault_reads, 1, `CLI must read vault exactly once per scan, got ${qj.vault_reads}: ${q.stdout.slice(0, 400)}`);
        assert.equal(qj.threats, 26);
        assert.equal(qj.quarantined.length, 26);
        assert.ok(qj.quarantined.includes(`quarantined:${seededId}`), `CLI must reuse seeded backup ${seededId}`);
      } else {
        const d = spawnSync(daemon, ["--once", "--watch", scanDir, "--vault", vault, "--quarantine", "--yes"], {
          cwd: ROOT,
          encoding: "utf8",
          timeout: 60000,
        });
        assert.equal(d.status, 1, d.stdout + d.stderr);
        const dj = JSON.parse(d.stdout.trim());
        assert.equal(dj.vault_reads, 1, `Daemon must read vault exactly once per scan, got ${dj.vault_reads}: ${d.stdout}`);
        assert.equal(dj.threats, 26);
        assert.equal(dj.quarantined, 26);
      }

      const listRes = spawnSync(cli, ["quarantine", "list", "--vault", vault, "--json"], { cwd: ROOT, encoding: "utf8" });
      assert.equal(listRes.status, 0, `${label} final list must exit 0: ${listRes.stdout}`);
      const lj = JSON.parse(listRes.stdout);
      assert.equal(lj.records.length, 26, `${label} must have 26 records (zero duplicates)`);
      assert.equal(lj.needs_attention.length, 0);
      assert.ok(lj.records.some((r) => r.id === seededId && r.status === "quarantined"), `${label} seeded backup must be promoted`);
      assert.equal(fs.readdirSync(path.join(vault, "blobs")).filter((n) => n.endsWith(".btq")).length, 26);
      assert.equal(fs.readdirSync(path.join(vault, "meta")).filter((n) => n.endsWith(".btqm")).length, 26);
    };

    runSide("cli", false);
    runSide("daemon", true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR3 R2 Point 2: post-removal mark_record_quarantined failure says BloodTest removed the file, backup is safe, and record could not be updated (CLI + daemon)", async (t) => {
  const { cli, daemon } = getBins();
  if (process.platform !== "win32" && typeof process.getuid === "function" && process.getuid() === 0) {
    t.skip("POSIX root ignores chmod 0555 write denial");
    return;
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr3-r2-p2-"));
  const unlockDirs = [];
  try {
    // 1. CLI
    const cliFile = path.join(tmpDir, "meta_fail_cli.txt");
    const cliVault = path.join(tmpDir, "vault-cli");
    const cliMeta = path.join(cliVault, "meta");
    const cliPayload = makeTriggerPayload(Buffer.from("pr3-r2-meta-fail-cli"));
    fs.writeFileSync(cliFile, cliPayload);
    const cliEnv = { ...process.env, BLOODTEST_TEST_PRE_DELETE_DELAY_MS: "1500" };
    const cp = spawn(cli, ["scan", cliFile, "--quarantine", "--yes", "--vault", cliVault, "--json"], {
      cwd: ROOT,
      env: cliEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let cliOut = "";
    let cliErr = "";
    cp.stdout.on("data", (d) => { cliOut += String(d); });
    cp.stderr.on("data", (d) => { cliErr += String(d); });
    let cliDenied = false;
    const cliFound = await waitForMetaAndRun(cliMeta, () => {
      cliDenied = setDenyMetaWrite(cliMeta, true);
      if (cliDenied) unlockDirs.push(cliMeta);
    });
    assert.equal(cliFound, true, "Timed out waiting for CLI .btqm");
    assert.equal(cliDenied, true, "Failed to deny write on CLI vault/meta");
    const cliCode = await new Promise((resolve) => cp.once("close", resolve));
    setDenyMetaWrite(cliMeta, false);
    assert.equal(cliCode, 1, cliOut + cliErr);
    assert.equal(fs.existsSync(cliFile), false, "CLI must have removed the target file before meta promotion failed");
    const cj = JSON.parse(cliOut);
    assert.equal(cj.quarantined[0], "quarantine_failed:meta_update_failed", cliOut);
    assert.ok(Array.isArray(cj.quarantine_notices) && cj.quarantine_notices.length === 1, cliOut);
    const cn = cj.quarantine_notices[0];
    assert.equal(cn.reason, "meta_update_failed");
    assert.equal(cn.removed_by_bloodtest, true);
    assert.equal(cn.file_still_present, false);
    assert.equal(cn.file_presence, "gone");
    assert.match(cn.message, /BloodTest removed/i);
    assert.match(cn.message, /backup.*safe/i);
    assert.match(cn.message, /vault record could not be updated/i);
    assert.doesNotMatch(cn.message, /BloodTest did not remove it/i);
    const cList = JSON.parse(spawnSync(cli, ["quarantine", "list", "--vault", cliVault, "--json"], { cwd: ROOT, encoding: "utf8" }).stdout);
    const cRestored = path.join(tmpDir, "meta_fail_cli_restored.txt");
    assert.equal(spawnSync(cli, ["quarantine", "restore", cList.records[0].id, "--to", cRestored, "--vault", cliVault], { cwd: ROOT, encoding: "utf8" }).status, 0);
    assert.equal(sha256(fs.readFileSync(cRestored)), sha256(cliPayload));

    // 2. Daemon
    const dWatch = path.join(tmpDir, "daemon-watch");
    const dVault = path.join(tmpDir, "vault-daemon");
    const dMeta = path.join(dVault, "meta");
    fs.mkdirSync(dWatch, { recursive: true });
    const dFile = path.join(dWatch, "meta_fail_daemon.txt");
    const dPayload = makeTriggerPayload(Buffer.from("pr3-r2-meta-fail-daemon"));
    fs.writeFileSync(dFile, dPayload);
    const dEnv = { ...process.env, BLOODTEST_TEST_PRE_DELETE_DELAY_MS: "1500" };
    const dp = spawn(daemon, ["--once", "--watch", dWatch, "--vault", dVault, "--quarantine", "--yes"], {
      cwd: ROOT,
      env: dEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let dOut = "";
    let dErr = "";
    dp.stdout.on("data", (d) => { dOut += String(d); });
    dp.stderr.on("data", (d) => { dErr += String(d); });
    let dDenied = false;
    const dFound = await waitForMetaAndRun(dMeta, () => {
      dDenied = setDenyMetaWrite(dMeta, true);
      if (dDenied) unlockDirs.push(dMeta);
    });
    assert.equal(dFound, true, "Timed out waiting for daemon .btqm");
    assert.equal(dDenied, true, "Failed to deny write on daemon vault/meta");
    const dCode = await new Promise((resolve) => dp.once("close", resolve));
    setDenyMetaWrite(dMeta, false);
    assert.equal(dCode, 1, dOut + dErr);
    assert.equal(fs.existsSync(dFile), false, "Daemon must have removed the target file before meta promotion failed");
    const dj = JSON.parse(dOut.trim());
    assert.equal(dj.refused[0], "quarantine_failed:meta_update_failed", dOut);
    assert.ok(Array.isArray(dj.refused_details) && dj.refused_details.length === 1, dOut);
    const dd = dj.refused_details[0];
    assert.equal(dd.reason, "meta_update_failed");
    assert.equal(dd.removed_by_bloodtest, true);
    assert.equal(dd.file_still_present, false);
    assert.equal(dd.file_presence, "gone");
    assert.match(dd.message, /BloodTest removed/i);
    assert.match(dd.message, /backup.*safe/i);
    assert.match(dd.message, /vault record could not be updated/i);
    assert.doesNotMatch(dd.message, /BloodTest did not remove it/i);
    const dList = JSON.parse(spawnSync(cli, ["quarantine", "list", "--vault", dVault, "--json"], { cwd: ROOT, encoding: "utf8" }).stdout);
    const dRestored = path.join(tmpDir, "meta_fail_daemon_restored.txt");
    assert.equal(spawnSync(cli, ["quarantine", "restore", dList.records[0].id, "--to", dRestored, "--vault", dVault], { cwd: ROOT, encoding: "utf8" }).status, 0);
    assert.equal(sha256(fs.readFileSync(dRestored)), sha256(dPayload));
  } finally {
    for (const dir of unlockDirs) setDenyMetaWrite(dir, false);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR3 R2 Point 3: quarantine list checks original path only for original_not_removed records (gone -> original no longer there, backup kept; unreadable -> could not tell; never deletes backup)", (t) => {
  const { cli } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr3-r2-p3-"));
  let bSub = "";
  let bFile = "";
  let bDenied = false;
  try {
    // Case A: OriginalNotRemoved, original file is gone -> original no longer there, backup kept (does NOT claim who removed it).
    const vGone = path.join(tmpDir, "vault-gone");
    const fGone = path.join(tmpDir, "gone_orig.txt");
    const pGone = makeTriggerPayload(Buffer.from("pr3-r2-p3-gone"));
    fs.writeFileSync(fGone, pGone);
    assert.equal(spawnSync(cli, ["scan", fGone, "--quarantine", "--yes", "--stop-stage", "4", "--vault", vGone, "--json"], { cwd: ROOT, encoding: "utf8" }).status, 1);
    fs.unlinkSync(fGone);

    const listGoneJ = spawnSync(cli, ["quarantine", "list", "--vault", vGone, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(listGoneJ.status, 3, listGoneJ.stdout);
    const gj = JSON.parse(listGoneJ.stdout);
    assert.equal(gj.records.length, 1);
    assert.equal(gj.records[0].status, "original_gone_backup_kept");
    assert.equal(gj.records[0].original_presence, "gone");
    assert.equal(gj.records[0].status_message, "original no longer there, backup kept");
    assert.equal(gj.needs_attention[0].reason, "original no longer there, backup kept");
    assert.doesNotMatch(listGoneJ.stdout, /BloodTest removed|BloodTest did not remove|user removed/i);

    const listGoneT = spawnSync(cli, ["quarantine", "list", "--vault", vGone], { cwd: ROOT, encoding: "utf8" });
    assert.equal(listGoneT.status, 3, listGoneT.stdout);
    assert.ok(listGoneT.stdout.includes("original no longer there, backup kept"), listGoneT.stdout);
    assert.doesNotMatch(listGoneT.stdout, /BloodTest removed|BloodTest did not remove|user removed/i);

    const rGone = path.join(tmpDir, "gone_restored.txt");
    assert.equal(spawnSync(cli, ["quarantine", "restore", gj.records[0].id, "--to", rGone, "--vault", vGone], { cwd: ROOT, encoding: "utf8" }).status, 0);
    assert.equal(sha256(fs.readFileSync(rGone)), sha256(pGone));

    // Case C: Already Quarantined, original gone -> not re-checked, exits 0, zero needs_attention.
    const vDone = path.join(tmpDir, "vault-done");
    const fDone = path.join(tmpDir, "done_orig.txt");
    fs.writeFileSync(fDone, makeTriggerPayload(Buffer.from("pr3-r2-p3-done")));
    assert.equal(spawnSync(cli, ["scan", fDone, "--quarantine", "--yes", "--vault", vDone, "--json"], { cwd: ROOT, encoding: "utf8" }).status, 1);
    assert.equal(fs.existsSync(fDone), false);
    const listDoneJ = spawnSync(cli, ["quarantine", "list", "--vault", vDone, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(listDoneJ.status, 0, listDoneJ.stdout);
    const dj = JSON.parse(listDoneJ.stdout);
    assert.equal(dj.records[0].status, "quarantined");
    assert.equal(dj.records[0].original_presence, "not_checked");
    assert.equal(dj.needs_attention.length, 0);

    // Case B: OriginalNotRemoved, lstat on original fails -> could not tell; backup kept and restorable.
    if (process.platform !== "win32" && typeof process.getuid === "function" && process.getuid() === 0) {
      t.skip("Case B skipped: POSIX root bypasses chmod 0000 on directory");
      return;
    }
    const vUnk = path.join(tmpDir, "vault-unk");
    bSub = path.join(tmpDir, "unk-sub");
    fs.mkdirSync(bSub, { recursive: true });
    bFile = path.join(bSub, "threat.txt");
    const pUnk = makeTriggerPayload(Buffer.from("pr3-r2-p3-unk"));
    fs.writeFileSync(bFile, pUnk);
    assert.equal(spawnSync(cli, ["scan", bFile, "--quarantine", "--yes", "--stop-stage", "4", "--vault", vUnk, "--json"], { cwd: ROOT, encoding: "utf8" }).status, 1);
    bDenied = setDenyLstat(bSub, bFile, true);
    assert.equal(bDenied, true, "Failed to block lstat on Case B directory/file");

    const listUnkJ = spawnSync(cli, ["quarantine", "list", "--vault", vUnk, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(listUnkJ.status, 3, listUnkJ.stdout);
    const uj = JSON.parse(listUnkJ.stdout);
    assert.equal(uj.records[0].status, "original_presence_unknown");
    assert.equal(uj.records[0].original_presence, "unknown");
    assert.match(uj.records[0].status_message, /could not tell/i);
    assert.match(uj.needs_attention[0].reason, /could not tell/i);

    const listUnkT = spawnSync(cli, ["quarantine", "list", "--vault", vUnk], { cwd: ROOT, encoding: "utf8" });
    assert.equal(listUnkT.status, 3, listUnkT.stdout);
    assert.match(listUnkT.stdout, /could not tell/i);

    setDenyLstat(bSub, bFile, false);
    bDenied = false;
    const rUnk = path.join(tmpDir, "unk_restored.txt");
    assert.equal(spawnSync(cli, ["quarantine", "restore", uj.records[0].id, "--to", rUnk, "--vault", vUnk], { cwd: ROOT, encoding: "utf8" }).status, 0);
    assert.equal(sha256(fs.readFileSync(rUnk)), sha256(pUnk));
  } finally {
    if (bDenied) setDenyLstat(bSub, bFile, false);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR3 R2 Point 4: Windows FileShare.None lock after backup retries and reports file_locked (not permission_denied)", {
  skip: process.platform !== "win32" ? "Windows-only FileShare.None lock test" : false,
}, async () => {
  const { cli } = getBins();
  const holdExclusiveLock = async (filePath, holdMs) => {
    const escaped = filePath.replace(/'/g, "''");
    const proc = spawn(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        `$fs=[System.IO.File]::Open('${escaped}', [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None); Write-Output 'LOCKED_NONE'; [Console]::Out.Flush(); Start-Sleep -Milliseconds ${holdMs}; $fs.Close()`,
      ],
      { stdio: ["ignore", "pipe", "pipe"] }
    );
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("FileShare.None locker timed out")), 8000);
      let buf = "";
      proc.stdout.on("data", (d) => {
        buf += String(d);
        if (buf.includes("LOCKED_NONE")) {
          clearTimeout(t);
          resolve();
        }
      });
      proc.once("exit", (code) => {
        clearTimeout(t);
        if (!buf.includes("LOCKED_NONE")) reject(new Error(`FileShare.None locker exited early (${code})`));
      });
    });
    return proc;
  };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr3-r2-p4-"));
  const procs = [];
  try {
    // 1. Brief FileShare.None lock acquired AFTER backup is created -> retries and succeeds.
    const briefFile = path.join(tmpDir, "brief_none.txt");
    const briefVault = path.join(tmpDir, "vault-brief");
    const briefBuf = makeTriggerPayload(Buffer.from("pr3-r2-fileshare-none-brief"));
    fs.writeFileSync(briefFile, briefBuf);
    const cp1 = spawn(cli, ["scan", briefFile, "--quarantine", "--yes", "--vault", briefVault, "--json"], {
      cwd: ROOT,
      env: { ...process.env, BLOODTEST_TEST_PRE_DELETE_DELAY_MS: "1200" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out1 = "";
    let err1 = "";
    cp1.stdout.on("data", (d) => { out1 += String(d); });
    cp1.stderr.on("data", (d) => { err1 += String(d); });
    let locker1 = null;
    const found1 = await waitForMetaAndRun(path.join(briefVault, "meta"), async () => {
      locker1 = await holdExclusiveLock(briefFile, 900);
      procs.push(locker1);
    });
    assert.equal(found1, true, "Timed out waiting for brief .btqm");
    const code1 = await new Promise((resolve) => cp1.once("close", resolve));
    assert.equal(code1, 1, out1 + err1);
    const j1 = JSON.parse(out1);
    assert.ok(j1.quarantined.length === 1 && j1.quarantined[0].startsWith("quarantined:"), `Brief FileShare.None must retry and succeed: ${out1}`);
    assert.equal(fs.existsSync(briefFile), false);
    const rec1 = j1.quarantined[0].split(":")[1];
    const rest1 = path.join(tmpDir, "brief_none_restored.txt");
    assert.equal(spawnSync(cli, ["quarantine", "restore", rec1, "--to", rest1, "--vault", briefVault], { cwd: ROOT, encoding: "utf8" }).status, 0);
    assert.equal(sha256(fs.readFileSync(rest1)), sha256(briefBuf));

    // 2. Persistent FileShare.None lock acquired AFTER backup is created -> retries and reports file_locked (NOT permission_denied).
    const permFile = path.join(tmpDir, "perm_none.txt");
    const permVault = path.join(tmpDir, "vault-perm");
    const permBuf = makeTriggerPayload(Buffer.from("pr3-r2-fileshare-none-perm"));
    fs.writeFileSync(permFile, permBuf);
    const cp2 = spawn(cli, ["scan", permFile, "--quarantine", "--yes", "--vault", permVault, "--json"], {
      cwd: ROOT,
      env: { ...process.env, BLOODTEST_TEST_PRE_DELETE_DELAY_MS: "1200" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out2 = "";
    let err2 = "";
    cp2.stdout.on("data", (d) => { out2 += String(d); });
    cp2.stderr.on("data", (d) => { err2 += String(d); });
    let locker2 = null;
    const found2 = await waitForMetaAndRun(path.join(permVault, "meta"), async () => {
      locker2 = await holdExclusiveLock(permFile, 10000);
      procs.push(locker2);
    });
    assert.equal(found2, true, "Timed out waiting for persistent .btqm");
    const code2 = await new Promise((resolve) => cp2.once("close", resolve));
    if (locker2) { try { locker2.kill("SIGKILL"); } catch { /* ignore */ } }
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(code2, 1, out2 + err2);
    const j2 = JSON.parse(out2);
    assert.equal(fs.existsSync(permFile), true);
    assert.equal(j2.quarantined[0], "quarantine_failed:file_locked", `FileShare.None must report file_locked, not permission_denied: ${out2}`);
    assert.equal(j2.quarantine_notices[0].reason, "file_locked");
    assert.equal(j2.quarantine_notices[0].file_still_present, true);
    assert.equal(j2.quarantine_notices[0].file_presence, "present");
    assert.match(j2.quarantine_notices[0].message, /still on your PC/i);
    assert.match(j2.quarantine_notices[0].message, /locked/i);
    assert.doesNotMatch(j2.quarantine_notices[0].message, /does not have permission/i);

    const list2 = spawnSync(cli, ["quarantine", "list", "--vault", permVault, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(list2.status, 3, list2.stdout);
    const l2j = JSON.parse(list2.stdout);
    assert.equal(l2j.records[0].status, "original_not_removed");
    const rest2 = path.join(tmpDir, "perm_none_restored.txt");
    assert.equal(spawnSync(cli, ["quarantine", "restore", l2j.records[0].id, "--to", rest2, "--vault", permVault], { cwd: ROOT, encoding: "utf8" }).status, 0);
    assert.equal(sha256(fs.readFileSync(rest2)), sha256(permBuf));
  } finally {
    for (const p of procs) {
      try { p.kill("SIGKILL"); } catch { /* ignore */ }
    }
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
