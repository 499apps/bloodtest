import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import * as feedMod from "../scripts/fetch-cve-feed.mjs";
import { launchCdpBrowser } from "./cdp-helper.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const N8_FIXTURES = JSON.parse(
  fs.readFileSync(path.join(ROOT, "tests", "fixtures", "version-pairs-n8.json"), "utf8")
);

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
    feedbuild: findBinary("BLOODTEST_FEEDBUILD_BIN", [
      path.join(ROOT, "target", "bloodtest-feedbuild.exe"),
      path.join(ROOT, "target", "bloodtest-feedbuild"),
    ]),
  };
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function runAsync(bin, args, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const cp = spawn(bin, args, { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      try { cp.kill("SIGKILL"); } catch { /* ignore */ }
      reject(new Error(`runAsync timed out after ${timeoutMs}ms: ${args.join(" ")}`));
    }, timeoutMs);
    cp.stdout.on("data", (d) => { stdout += String(d); });
    cp.stderr.on("data", (d) => { stderr += String(d); });
    cp.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    cp.once("close", (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
  });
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

function startUiServer(cli, port, extraArgs = []) {
  return new Promise((resolve, reject) => {
    const proc = spawn(cli, ["ui", "--port", String(port), ...extraArgs], {
      cwd: ROOT,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    let errOut = "";
    const timer = setTimeout(() => {
      proc.kill("SIGKILL");
      reject(new Error(`Timed out waiting for UI startup token. stdout=${out} stderr=${errOut}`));
    }, 10000);
    proc.stdout.on("data", (d) => {
      out += d.toString("utf8");
      const m = out.match(/http:\/\/127\.0\.0\.1:\d+\/\?token=([0-9a-f]{64})/i);
      if (m) {
        clearTimeout(timer);
        resolve({ proc, token: m[1] });
      }
    });
    proc.stderr.on("data", (d) => {
      errOut += d.toString("utf8");
    });
    proc.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

async function stopProc(proc) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
  const exited = new Promise((r) => proc.once("exit", r));
  try {
    proc.kill("SIGTERM");
  } catch {
    // ignore
  }
  let t;
  const ok = await Promise.race([
    exited.then(() => true),
    new Promise((r) => { t = setTimeout(() => r(false), 600); }),
  ]);
  clearTimeout(t);
  if (!ok && proc.exitCode === null && proc.signalCode === null) {
    try {
      proc.kill("SIGKILL");
    } catch {
      // ignore
    }
    let kt;
    await Promise.race([
      exited,
      new Promise((r) => { kt = setTimeout(r, 3000); }),
    ]);
    clearTimeout(kt);
  }
}

function getProcessRssBytes(pid) {
  try {
    if (process.platform === "win32") {
      const r = spawnSync("powershell.exe", [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        `(Get-Process -Id ${pid} -ErrorAction Stop).WorkingSet64`,
      ], { encoding: "utf8", timeout: 5000 });
      const n = Number((r.stdout || "").trim());
      return Number.isFinite(n) && n > 0 ? n : null;
    }
    if (process.platform === "linux") {
      const txt = fs.readFileSync(`/proc/${pid}/status`, "utf8");
      const m = txt.match(/^VmRSS:\s+(\d+)\s+kB/m);
      return m ? Number(m[1]) * 1024 : null;
    }
    const r = spawnSync("ps", ["-o", "rss=", "-p", String(pid)], { encoding: "utf8", timeout: 5000 });
    const kb = Number((r.stdout || "").trim());
    return Number.isFinite(kb) && kb > 0 ? kb * 1024 : null;
  } catch {
    return null;
  }
}

function countPortSockets(port) {
  try {
    const portSuffix = `:${port}`;
    if (process.platform === "win32") {
      const r = spawnSync("netstat", ["-ano", "-p", "tcp"], { encoding: "utf8", timeout: 4000 });
      let active = 0;
      for (const line of (r.stdout || "").split(/\r?\n/)) {
        if (!line.includes(portSuffix)) continue;
        const parts = line.trim().split(/\s+/);
        const state = (parts[3] || "").toUpperCase();
        if (state && state !== "TIME_WAIT" && state !== "LISTENING") active++;
      }
      return active;
    }
    const r = spawnSync("ss", ["-tan"], { encoding: "utf8", timeout: 4000 });
    const out = r.status === 0 && r.stdout ? r.stdout : (spawnSync("netstat", ["-an"], { encoding: "utf8", timeout: 4000 }).stdout || "");
    let active = 0;
    for (const line of out.split(/\r?\n/)) {
      if (!line.includes(portSuffix) && !line.includes(`.${port}`)) continue;
      const up = line.toUpperCase();
      if (up.includes("TIME-WAIT") || up.includes("TIME_WAIT") || up.includes("LISTEN")) continue;
      active++;
    }
    return active;
  } catch {
    return null;
  }
}

function readHttpRaw(port, reqText, { throttleMs = 0, initialDelayMs = 0, timeoutMs = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, "127.0.0.1");
    const chunks = [];
    let closed = false;
    let resumeTimer = null;
    let delayTimer = null;
    const hardTimer = setTimeout(() => {
      if (!closed) {
        closed = true;
        sock.destroy();
        reject(new Error(`readHttpRaw timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);

    sock.on("connect", () => {
      if (initialDelayMs > 0) sock.pause();
      sock.write(reqText);
      if (initialDelayMs > 0) {
        delayTimer = setTimeout(() => {
          if (!closed && !sock.destroyed) sock.resume();
        }, initialDelayMs);
      }
    });
    sock.on("data", (buf) => {
      chunks.push(buf);
      if (throttleMs > 0) {
        sock.pause();
        resumeTimer = setTimeout(() => {
          if (!closed && !sock.destroyed) sock.resume();
        }, throttleMs);
      }
    });
    sock.on("end", () => {
      if (delayTimer) clearTimeout(delayTimer);
      if (resumeTimer) clearTimeout(resumeTimer);
      clearTimeout(hardTimer);
      closed = true;
      resolve(Buffer.concat(chunks));
    });
    sock.on("error", (err) => {
      if (delayTimer) clearTimeout(delayTimer);
      if (resumeTimer) clearTimeout(resumeTimer);
      clearTimeout(hardTimer);
      if (closed) return;
      closed = true;
      if (chunks.length > 0) resolve(Buffer.concat(chunks));
      else reject(err);
    });
  });
}

function parseHttpResponse(rawBuf) {
  const sep = rawBuf.indexOf("\r\n\r\n");
  if (sep === -1) {
    return { statusLine: rawBuf.subarray(0, 64).toString("utf8"), headers: "", contentLength: null, body: Buffer.alloc(0), truncated: true };
  }
  const head = rawBuf.subarray(0, sep).toString("utf8");
  const lines = head.split("\r\n");
  const clMatch = head.match(/^Content-Length:\s*(\d+)/im);
  const contentLength = clMatch ? Number(clMatch[1]) : null;
  const body = rawBuf.subarray(sep + 4);
  return {
    statusLine: lines[0] || "",
    headers: head,
    contentLength,
    body,
    truncated: contentLength !== null && body.length !== contentLength,
  };
}

function signBundleWithFeedbuild(feedbuild, tmpDir, { name, payload, version, created, seedHex }) {
  const payloadPath = path.join(tmpDir, `${name}.payload.txt`);
  const seedPath = path.join(tmpDir, `${name}.seed.hex`);
  const outPath = path.join(tmpDir, `${name}.btfeed`);
  fs.writeFileSync(payloadPath, payload, "utf8");
  fs.writeFileSync(seedPath, seedHex, "utf8");
  const res = spawnSync(
    feedbuild,
    ["--payload", payloadPath, "--seed-file", seedPath, "--version", String(version), "--created", created, "--out", outPath],
    { cwd: ROOT, encoding: "utf8", timeout: 15000 }
  );
  assert.equal(res.status, 0, `feedbuild failed for ${name}: ${res.stdout}\n${res.stderr}`);
  const pubkey = res.stdout.match(/pubkey:\s*([0-9a-f]{64})/i)?.[1];
  assert.ok(pubkey, `feedbuild missing pubkey: ${res.stdout}`);
  return { feedPath: outPath, pubkey, text: fs.readFileSync(outPath, "utf8") };
}

test("N6a: slow reader receives >= 5 MB /api/quarantine response intact (exact Content-Length & SHA-256)", async () => {
  const { cli } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-n6-big-"));
  const port = await getFreePort();
  let proc = null;
  try {
    const vaultDir = path.join(tmpDir, "vault");
    const metaDir = path.join(vaultDir, "meta");
    const blobsDir = path.join(vaultDir, "blobs");
    fs.mkdirSync(metaDir, { recursive: true });
    fs.mkdirSync(blobsDir, { recursive: true });

    // 115 valid records x ~50 KB threat_name = ~5.8 MB real JSON payload from /api/quarantine.
    const count = 115;
    const chunk = "T".repeat(50 * 1024);
    for (let i = 0; i < count; i++) {
      const id = `bt-n6-${String(i).padStart(4, "0")}`;
      const meta = [
        `id=${id}`,
        `original_path=C:\\synthetic\\n6\\sample_${i}.txt`,
        `sha256=${"a".repeat(64)}`,
        `size=123`,
        `rule_id=SYNTH-N6-001`,
        `threat_name=SyntheticBig_${i}_${chunk}`,
        `category=malware`,
        `severity=high`,
        `status=quarantined`,
        "",
      ].join("\n");
      fs.writeFileSync(path.join(metaDir, `${id}.btqm`), meta, "utf8");
      fs.writeFileSync(path.join(blobsDir, `${id}.btq`), Buffer.from("blob"));
    }

    const started = await startUiServer(cli, port, ["--vault", vaultDir, "--max-requests", "10"]);
    proc = started.proc;
    const req = `GET /api/quarantine HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nCookie: bt_session=${started.token}\r\n\r\n`;

    const slowBuf = await readHttpRaw(port, req, { initialDelayMs: 600, throttleMs: 12, timeoutMs: 45000 });
    const slowResp = parseHttpResponse(slowBuf);
    assert.ok(slowResp.statusLine.startsWith("HTTP/1.1 200 OK"), `Unexpected status: ${slowResp.statusLine}`);
    assert.ok(slowResp.contentLength !== null && slowResp.contentLength >= 5 * 1024 * 1024, `Expected >= 5 MB, got Content-Length=${slowResp.contentLength}`);
    assert.equal(
      slowResp.body.length,
      slowResp.contentLength,
      `Slow reader response truncated: received ${slowResp.body.length} of ${slowResp.contentLength} bytes`
    );

    const parsed = JSON.parse(slowResp.body.toString("utf8"));
    assert.equal(parsed.records.length, count);

    const fastBuf = await readHttpRaw(port, req, { throttleMs: 0, timeoutMs: 25000 });
    const fastResp = parseHttpResponse(fastBuf);
    assert.equal(fastResp.body.length, fastResp.contentLength);
    assert.equal(
      sha256Hex(slowResp.body),
      sha256Hex(fastResp.body),
      "SHA-256 mismatch between slow-reader and fast-reader >= 5 MB responses"
    );
  } finally {
    await stopProc(proc);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("N6b: server returns 503 Service Unavailable with Retry-After when worker queue is full", async () => {
  const { cli } = getBins();
  const port = await getFreePort();
  const started = await startUiServer(cli, port, ["--demo", "--max-requests", "100"]);
  const proc = started.proc;
  const blockers = [];
  try {
    // 8 worker threads + 32 channel slots = 40 silent sockets fill the server.
    for (let i = 0; i < 42; i++) {
      const s = net.connect(port, "127.0.0.1");
      s.on("error", () => {});
      blockers.push(s);
    }
    await new Promise((r) => setTimeout(r, 250));

    // Additional clients must receive HTTP 503 (never silently dropped with 0 bytes).
    const probeResults = await Promise.all(
      [0, 1, 2, 3, 4].map(() =>
        readHttpRaw(
          port,
          `GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nCookie: bt_session=${started.token}\r\n\r\n`,
          { timeoutMs: 4000 }
        )
          .then((b) => parseHttpResponse(b))
          .catch((err) => ({ statusLine: `ERR:${err.message}`, headers: "", body: Buffer.alloc(0) }))
      )
    );
    const got503 = probeResults.filter(
      (r) =>
        r.statusLine.includes("503") &&
        /Retry-After:\s*1/i.test(r.headers) &&
        /try again/i.test(r.body.toString("utf8"))
    );
    assert.ok(
      got503.length >= 1,
      `Expected at least one 503 Retry-After response when queue is full, got: ${JSON.stringify(probeResults.map((r) => r.statusLine))}`
    );
  } finally {
    for (const s of blockers) {
      try { s.destroy(); } catch { /* ignore */ }
    }
    await stopProc(proc);
  }
});

test("N6c: 1,000 dropped connections leave dashboard responsive with RSS and active sockets near baseline", async () => {
  const { cli } = getBins();
  const port = await getFreePort();
  const started = await startUiServer(cli, port, ["--demo", "--max-requests", "0"]);
  const proc = started.proc;
  try {
    const req = `GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nCookie: bt_session=${started.token}\r\n\r\n`;
    const baseResp = parseHttpResponse(await readHttpRaw(port, req, { timeoutMs: 5000 }));
    assert.ok(baseResp.statusLine.startsWith("HTTP/1.1 200 OK"));
    const baseRss = getProcessRssBytes(proc.pid);

    for (let batch = 0; batch < 20; batch++) {
      const socks = [];
      for (let i = 0; i < 50; i++) {
        const s = net.connect(port, "127.0.0.1");
        s.on("error", () => {});
        socks.push(s);
      }
      await new Promise((r) => setTimeout(r, 15));
      for (const s of socks) {
        try { s.destroy(); } catch { /* ignore */ }
      }
    }

    await new Promise((r) => setTimeout(r, 700));
    assert.equal(proc.exitCode, null, `Server exited prematurely after 1,000 dropped connections (exit=${proc.exitCode})`);

    const afterResp = parseHttpResponse(await readHttpRaw(port, req, { timeoutMs: 5000 }));
    assert.ok(afterResp.statusLine.startsWith("HTTP/1.1 200 OK"), `Server unhealthy after dropped connections: ${afterResp.statusLine}`);
    assert.equal(JSON.parse(afterResp.body.toString("utf8")).health_score, 74);

    const afterRss = getProcessRssBytes(proc.pid);
    if (baseRss !== null && afterRss !== null) {
      const deltaMb = (afterRss - baseRss) / (1024 * 1024);
      assert.ok(deltaMb < 80, `Server RSS grew excessively after 1,000 dropped connections: +${deltaMb.toFixed(1)} MB`);
    }
    const activeSockets = countPortSockets(port);
    if (activeSockets !== null) {
      assert.ok(activeSockets <= 5, `Open non-TIME_WAIT sockets remained elevated on port ${port}: ${activeSockets}`);
    }
  } finally {
    await stopProc(proc);
  }
});

test("N7a: feed builder remembers prior signed feed, removes only withdrawn entries, refuses bad sig / source failure / >10% drop", async () => {
  const { feedbuild } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-n7-mem-"));
  try {
    const seedHex = "22".repeat(32);
    // Build a signed previous feed with 15 synthetic advisories using V2 format if supported.
    const priorLines = [];
    for (let i = 1; i <= 15; i++) {
      priorLines.push(
        `CVE-2025-9${String(i).padStart(3, "0")}|mem-pkg-${i}|npm|2.0.0|75|false|high|Memory test advisory ${i}|Upgrade mem-pkg-${i} to >= 2.0.0|lt`
      );
    }
    const priorPayload = [
      "[HASHES]",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855|malware|info|0|FEED-SAMPLE-EMPTY|Sample.Marker|demo feed marker",
      "[PATTERNS]",
      "FEED-PAT-001|Test.FeedPattern|malware|high|80|42 4c ?? 54 53 54|matched signed feed hex pattern",
      "[DOMAINS]",
      "scam-feed.test.invalid|scam|high|85|signed feed scam domain (RFC 2606 test)",
      "[ADVISORIES]",
      ...priorLines,
      "",
    ].join("\n");
    const prev = signBundleWithFeedbuild(feedbuild, tmpDir, {
      name: "prev-v1",
      payload: priorPayload,
      version: 2026123001,
      created: "2026-12-30T01:00:00Z",
      seedHex,
    });

    // 1. Delta has 1 new advisory and NONE of the 15 prior advisories -> all 15 must be retained!
    const deltaDir = path.join(tmpDir, "delta");
    fs.mkdirSync(deltaDir, { recursive: true });
    fs.writeFileSync(
      path.join(deltaDir, "osv.json"),
      JSON.stringify({
        id: "GHSA-new-delta",
        aliases: ["CVE-2026-70001"],
        summary: "Brand new delta advisory",
        database_specific: { severity: "HIGH", cvss_score: 7.5 },
        affected: [{ package: { ecosystem: "npm", name: "new-delta-pkg" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.3" }] }] }],
      })
    );
    const mergedOut = path.join(tmpDir, "merged.payload.txt");
    const meta1 = await feedMod.runLiveAggregation({
      out: mergedOut,
      offline: true,
      fixtures: deltaDir,
      prevFeed: prev.feedPath,
      prevPubkey: prev.pubkey,
    });
    const mergedTxt = fs.readFileSync(mergedOut, "utf8");
    for (let i = 1; i <= 15; i++) {
      assert.ok(mergedTxt.includes(`CVE-2025-9${String(i).padStart(3, "0")}|`), `Prior advisory CVE-2025-9${String(i).padStart(3, "0")} was dropped!`);
    }
    assert.ok(mergedTxt.includes("CVE-2026-70001|"), "New delta advisory missing!");
    assert.ok(meta1.counts.advisories >= 16);

    // 2. Withdraw 1 entry via OSV withdrawn field -> ONLY that entry is removed (drop = 6.7%, <= 10%).
    const wDir = path.join(tmpDir, "withdraw-one");
    fs.mkdirSync(wDir, { recursive: true });
    fs.writeFileSync(
      path.join(wDir, "osv.json"),
      JSON.stringify({
        id: "GHSA-withdraw-9001",
        aliases: ["CVE-2025-9001"],
        withdrawn: "2026-12-31T00:00:00Z",
        affected: [{ package: { ecosystem: "npm", name: "mem-pkg-1" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }] }],
      })
    );
    const wOut = path.join(tmpDir, "withdrawn.payload.txt");
    await feedMod.runLiveAggregation({
      out: wOut,
      offline: true,
      fixtures: wDir,
      prevFeed: prev.feedPath,
      prevPubkey: prev.pubkey,
    });
    const wTxt = fs.readFileSync(wOut, "utf8");
    assert.equal(wTxt.includes("CVE-2025-9001|"), false, "Withdrawn advisory CVE-2025-9001 should be removed");
    assert.ok(wTxt.includes("CVE-2025-9002|"), "Non-withdrawn advisory CVE-2025-9002 must remain");

    // 3. Tampered --prev-feed fails closed and leaves existing --out untouched.
    const guardOut = path.join(tmpDir, "keep-good.payload.txt");
    const sentinel = "KEEP-LAST-GOOD-SENTINEL\n";
    fs.writeFileSync(guardOut, sentinel, "utf8");
    const badPrev = path.join(tmpDir, "tampered.btfeed");
    fs.writeFileSync(badPrev, prev.text + "X", "utf8");
    await assert.rejects(
      () => feedMod.runLiveAggregation({ out: guardOut, offline: true, prevFeed: badPrev, prevPubkey: prev.pubkey }),
      /signature|verify|invalid/i
    );
    assert.equal(fs.readFileSync(guardOut, "utf8"), sentinel, "Existing --out must stay untouched on tampered --prev-feed");

    // 4. Main source failure refuses to publish and leaves existing --out untouched.
    await assert.rejects(
      () => feedMod.runLiveAggregation({ out: guardOut, offline: true, prevFeed: prev.feedPath, prevPubkey: prev.pubkey, failSource: "ghsa" }),
      /source|ghsa|failed/i
    );
    assert.equal(fs.readFileSync(guardOut, "utf8"), sentinel, "Existing --out must stay untouched on source failure");

    // 5. >10% advisory drop refuses to publish and leaves existing --out untouched.
    const dropDir = path.join(tmpDir, "big-drop");
    fs.mkdirSync(dropDir, { recursive: true });
    // Previous feed holds BASELINE_ADVISORIES + 15 synthetic entries; withdrawing 4 drops count below 90%.
    const baseLines = feedMod.BASELINE_ADVISORIES.map((a) =>
      `${a.cve_id}|${a.product}|${a.ecosystem}|${a.target_version}|${a.cvss_x10}|${a.cisa_kev}|${a.severity}|${a.summary}|${a.fix_hint}|${a.version_rule}`
    );
    const dropPrev = signBundleWithFeedbuild(feedbuild, tmpDir, {
      name: "drop-prev",
      payload: "[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\n" + [...baseLines, ...priorLines].join("\n") + "\n",
      version: 2026123002,
      created: "2026-12-30T02:00:00Z",
      seedHex,
    });
    fs.writeFileSync(
      path.join(dropDir, "withdrawn.json"),
      JSON.stringify([
        { kind: "cve5", cveMetadata: { cveId: "CVE-2025-9001", state: "REJECTED" } },
        { kind: "ghsa", ghsa_id: "GHSA-w2", cve_id: "CVE-2025-9002", withdrawn_at: "2026-12-31T00:00:00Z" },
        { kind: "osv", id: "OSV-w3", aliases: ["CVE-2025-9003"], withdrawn: "2026-12-31T00:00:00Z" },
        { kind: "osv", id: "OSV-w4", aliases: ["CVE-2025-9004"], withdrawn: "2026-12-31T00:00:00Z" },
      ])
    );
    await assert.rejects(
      () => feedMod.runLiveAggregation({ out: guardOut, offline: true, fixtures: dropDir, prevFeed: dropPrev.feedPath, prevPubkey: dropPrev.pubkey }),
      /drop|10%|refus/i
    );
    assert.equal(fs.readFileSync(guardOut, "utf8"), sentinel, "Existing --out must stay untouched on >10% drop");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("N7b: client anti-downgrade state, 7-day stale warning, interrupted download preserves old feed, and >10s download timeout", async () => {
  const { cli, feedbuild } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-n7-cli-"));
  const servers = [];
  try {
    const seedHex = "33".repeat(32);
    const payload = "[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\nCVE-2026-80001|n7-pkg|npm|1.0.0|70|false|high|N7 test advisory|Upgrade to >= 1.0.0|lt\n";
    const freshDate = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const staleDate = "2026-12-01T00:00:00Z";

    const vNew = signBundleWithFeedbuild(feedbuild, tmpDir, { name: "new", payload, version: 2026123110, created: freshDate, seedHex });
    const vOld = signBundleWithFeedbuild(feedbuild, tmpDir, { name: "old", payload, version: 2026123001, created: freshDate, seedHex });
    const vStale = signBundleWithFeedbuild(feedbuild, tmpDir, { name: "stale", payload, version: 2026123112, created: staleDate, seedHex });
    const stateFile = path.join(tmpDir, "client-feed.state");

    // 1. Verify newer feed succeeds & records version in state file.
    const okNew = spawnSync(cli, ["feed", "verify", vNew.feedPath, "--pubkey", vNew.pubkey, "--state-file", stateFile, "--json"], {
      cwd: ROOT, encoding: "utf8", timeout: 10000,
    });
    assert.equal(okNew.status, 0, okNew.stdout + okNew.stderr);
    const jNew = JSON.parse(okNew.stdout);
    assert.equal(jNew.verified, true);
    assert.equal(jNew.stale, false);

    // 2. Older feed is refused via remembered state (even without --min-version).
    const badOld = spawnSync(cli, ["feed", "verify", vOld.feedPath, "--pubkey", vOld.pubkey, "--state-file", stateFile, "--json"], {
      cwd: ROOT, encoding: "utf8", timeout: 10000,
    });
    assert.equal(badOld.status, 2, `Expected older feed refused: ${badOld.stdout}${badOld.stderr}`);
    assert.match(badOld.stdout + badOld.stderr, /downgrade_rejected|older/i);

    // Also refused on audit-vulns --feed.
    const badAudit = spawnSync(cli, ["audit-vulns", "--path", tmpDir, "--feed", vOld.feedPath, "--pubkey", vOld.pubkey, "--state-file", stateFile, "--json"], {
      cwd: ROOT, encoding: "utf8", timeout: 10000,
    });
    assert.equal(badAudit.status, 2, `audit-vulns must refuse older feed: ${badAudit.stdout}${badAudit.stderr}`);

    // 3. Stale feed (> 7 days old) succeeds with explicit stale warning.
    const okStale = spawnSync(cli, ["feed", "verify", vStale.feedPath, "--pubkey", vStale.pubkey, "--state-file", stateFile, "--json"], {
      cwd: ROOT, encoding: "utf8", timeout: 10000,
    });
    assert.equal(okStale.status, 0, okStale.stdout + okStale.stderr);
    const jStale = JSON.parse(okStale.stdout);
    assert.equal(jStale.stale, true, `Expected stale=true for ${staleDate}: ${okStale.stdout}`);
    assert.ok(jStale.age_days > 7, `Expected age_days > 7: ${okStale.stdout}`);
    assert.ok(jStale.warning && /old|stale/i.test(jStale.warning), `Missing stale warning: ${okStale.stdout}`);

    // 4. Interrupted download keeps existing good feed intact byte-for-byte.
    const existingFeed = path.join(tmpDir, "existing.btfeed");
    fs.writeFileSync(existingFeed, vStale.text, "utf8");
    const origHash = sha256Hex(fs.readFileSync(existingFeed));
    const dropSrv = net.createServer((sock) => {
      setTimeout(() => sock.destroy(), 80);
    });
    await new Promise((r) => dropSrv.listen(0, "127.0.0.1", r));
    servers.push(dropSrv);
    const dropPort = dropSrv.address().port;
    const syncDrop = await runAsync(
      cli,
      ["feed", "sync", "--url", `https://127.0.0.1:${dropPort}/feed.btfeed`, "--out", existingFeed, "--pubkey", vStale.pubkey, "--state-file", stateFile],
      20000
    );
    assert.equal(syncDrop.status, 2, syncDrop.stdout + syncDrop.stderr);
    assert.equal(sha256Hex(fs.readFileSync(existingFeed)), origHash, "Interrupted download must preserve existing feed");

    // 5. Slow server stalling 11.5s proves feed sync does NOT get killed by the old 10s CMD_TIMEOUT_NS.
    const slowSrv = net.createServer((sock) => {
      const t = setTimeout(() => {
        try { sock.destroy(); } catch { /* ignore */ }
      }, 11500);
      sock.on("close", () => clearTimeout(t));
      sock.on("error", () => {});
    });
    await new Promise((r) => slowSrv.listen(0, "127.0.0.1", r));
    servers.push(slowSrv);
    const slowPort = slowSrv.address().port;
    const t0 = Date.now();
    const syncSlow = await runAsync(
      cli,
      ["feed", "sync", "--url", `https://127.0.0.1:${slowPort}/slow.btfeed`, "--out", path.join(tmpDir, "slow.btfeed"), "--pubkey", vStale.pubkey, "--state-file", stateFile],
      30000
    );
    const elapsedMs = Date.now() - t0;
    assert.equal(syncSlow.status, 2, syncSlow.stdout + syncSlow.stderr);
    assert.ok(
      elapsedMs >= 11000,
      `feed sync was killed prematurely at ${elapsedMs}ms (old 10s CMD_TIMEOUT_NS bug); expected >= 11000ms`
    );
  } finally {
    for (const s of servers) {
      try { s.close(); } catch { /* ignore */ }
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("N8: >= 45 version pairs match identically in JS and Blood, < vs <= rules, exact product names, V99 rejected, Could not compare", () => {
  const { cli, feedbuild } = getBins();
  assert.ok(N8_FIXTURES.versionPairs.length >= 45, `Expected >= 45 version pairs, got ${N8_FIXTURES.versionPairs.length}`);
  assert.equal(typeof feedMod.parseFullVersion, "function", "fetch-cve-feed.mjs missing parseFullVersion");
  assert.equal(typeof feedMod.isVersionAffected, "function", "fetch-cve-feed.mjs missing isVersionAffected");

  // 1. Verify every version pair & product match in JS.
  for (const p of N8_FIXTURES.versionPairs) {
    const parsed = feedMod.parseFullVersion(p.installed);
    const actual = parsed === null ? "could_not_compare" : (feedMod.isVersionAffected(p.installed, p.target, p.rule) ? "vulnerable" : "safe");
    assert.equal(actual, p.expected, `JS mismatch on ${p.id} (${p.installed} ${p.rule} ${p.target} — ${p.note}): got ${actual}, want ${p.expected}`);
  }
  for (const pm of N8_FIXTURES.productMatches) {
    const actual = feedMod.normalizeWindowsProduct(pm.rawName);
    assert.equal(actual, pm.expectedCanonical, `JS product match mismatch for '${pm.rawName}': got '${actual}', want '${pm.expectedCanonical}'`);
  }

  // 2. Build a signed V2 feed with one advisory per pair + one advisory per tracked product and test via Blood CLI.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-n8-ver-"));
  try {
    const seedHex = "44".repeat(32);
    const advLines = [];
    const pkgEntries = {};
    for (let i = 0; i < N8_FIXTURES.versionPairs.length; i++) {
      const p = N8_FIXTURES.versionPairs[i];
      const pkg = `n8-pair-${p.id}`;
      const cve = `CVE-2026-4${String(i).padStart(4, "0")}`;
      advLines.push(`${cve}|${pkg}|npm|${p.target}|75|false|high|Pair ${p.id} ${p.note}|Upgrade ${pkg}|${p.rule}`);
      pkgEntries[`node_modules/${pkg}`] = { version: p.installed };
    }
    // Add tracked-product advisories for exact product name check.
    const pmTracked = [...new Set(N8_FIXTURES.productMatches.filter((m) => !m.expectedCanonical.includes(" ")).map((m) => m.expectedCanonical))];
    for (let i = 0; i < pmTracked.length; i++) {
      const prod = pmTracked[i];
      advLines.push(`CVE-2026-5${String(i).padStart(4, "0")}|${prod}|npm|999.0.0|75|false|high|Product match test for ${prod}|Upgrade ${prod}|lt`);
    }
    for (let i = 0; i < N8_FIXTURES.productMatches.length; i++) {
      const pm = N8_FIXTURES.productMatches[i];
      pkgEntries[`node_modules/${pm.rawName}`] = { version: "1.0.0" };
    }

    const v2Payload = ["[HASHES]", "[PATTERNS]", "[DOMAINS]", "[ADVISORIES]", ...advLines, ""].join("\n");
    const v2 = signBundleWithFeedbuild(feedbuild, tmpDir, {
      name: "n8-v2",
      payload: v2Payload,
      version: 2026123120,
      created: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      seedHex,
    });
    assert.ok(v2.text.startsWith("BLOODTEST-FEED-V2\n"), "Expected BLOODTEST-FEED-V2 header from feedbuild");

    const projDir = path.join(tmpDir, "proj");
    fs.mkdirSync(projDir, { recursive: true });
    fs.writeFileSync(path.join(projDir, "package-lock.json"), JSON.stringify({ name: "n8-proj", lockfileVersion: 3, packages: pkgEntries }, null, 2));

    const stFile = path.join(tmpDir, "n8.state");
    const res = spawnSync(cli, ["audit-vulns", "--path", projDir, "--feed", v2.feedPath, "--pubkey", v2.pubkey, "--state-file", stFile, "--json"], {
      cwd: ROOT, encoding: "utf8", timeout: 15000,
    });
    assert.equal(res.status, 1, res.stdout + res.stderr);
    const out = JSON.parse(res.stdout);
    const vulnItems = new Set((out.vulnerabilities || []).map((v) => v.item));
    const uncompItems = new Set((out.uncomparable || []).map((u) => u.item));

    for (const p of N8_FIXTURES.versionPairs) {
      const pkg = `n8-pair-${p.id}`;
      const bloodActual = uncompItems.has(pkg) ? "could_not_compare" : (vulnItems.has(pkg) ? "vulnerable" : "safe");
      assert.equal(bloodActual, p.expected, `Blood mismatch on ${p.id} (${p.installed} ${p.rule} ${p.target} — ${p.note}): got ${bloodActual}, want ${p.expected}`);
    }
    for (const pm of N8_FIXTURES.productMatches) {
      const shouldFlag = pmTracked.includes(pm.expectedCanonical);
      assert.equal(vulnItems.has(pm.rawName), shouldFlag, `Blood product match mismatch for '${pm.rawName}' (expected flag=${shouldFlag})`);
    }

    // 3. Unparseable-only project must exit 3 (incomplete) and print "Could not compare", never exit 0 clean.
    const uDir = path.join(tmpDir, "uncomp-only");
    fs.mkdirSync(uDir, { recursive: true });
    fs.writeFileSync(path.join(uDir, "package-lock.json"), JSON.stringify({
      name: "u-proj",
      lockfileVersion: 3,
      packages: { "node_modules/n8-pair-p45": { version: "unknown" } },
    }, null, 2));
    const uJsonRes = spawnSync(cli, ["audit-vulns", "--path", uDir, "--feed", v2.feedPath, "--pubkey", v2.pubkey, "--state-file", stFile, "--json"], {
      cwd: ROOT, encoding: "utf8", timeout: 15000,
    });
    assert.equal(uJsonRes.status, 3, `Uncomparable-only must exit 3, got ${uJsonRes.status}: ${uJsonRes.stdout}`);
    const uTextRes = spawnSync(cli, ["audit-vulns", "--path", uDir, "--feed", v2.feedPath, "--pubkey", v2.pubkey, "--state-file", stFile], {
      cwd: ROOT, encoding: "utf8", timeout: 15000,
    });
    assert.equal(uTextRes.status, 3);
    assert.match(uTextRes.stdout, /Could not compare/i);

    // 4. Unsupported future feed format (BLOODTEST-FEED-V99) rejected with clear error.
    const v99Path = path.join(tmpDir, "v99.btfeed");
    fs.writeFileSync(v99Path, v2.text.replace(/^BLOODTEST-FEED-V2/, "BLOODTEST-FEED-V99"), "utf8");
    const v99Res = spawnSync(cli, ["feed", "verify", v99Path, "--pubkey", v2.pubkey, "--state-file", path.join(tmpDir, "v99.state"), "--json"], {
      cwd: ROOT, encoding: "utf8", timeout: 10000,
    });
    assert.equal(v99Res.status, 2);
    assert.match(v99Res.stdout + v99Res.stderr, /unsupported_feed_format|cannot read/i);

    // 5. V2 feed with unknown comparison rule ("gt") rejected cleanly.
    const badRulePayload = "[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\nCVE-2026-88888|bad-rule|npm|1.0.0|75|false|high|Bad rule|Fix|gt\n";
    const badRulePath = path.join(tmpDir, "badrule.payload.txt");
    fs.writeFileSync(badRulePath, badRulePayload, "utf8");
    const badSeed = path.join(tmpDir, "badrule.seed.hex");
    fs.writeFileSync(badSeed, seedHex, "utf8");
    const badRuleRes = spawnSync(feedbuild, ["--payload", badRulePath, "--seed-file", badSeed, "--version", "2026123121", "--created", "2026-12-31T00:00:00Z", "--out", path.join(tmpDir, "badrule.btfeed")], {
      cwd: ROOT, encoding: "utf8", timeout: 10000,
    });
    assert.notEqual(badRuleRes.status, 0, "feedbuild must reject unknown version rule 'gt'");
    assert.match(badRuleRes.stdout + badRuleRes.stderr, /unsupported_feed_format|rule/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =====================================================================
// PR #5 Review Fixes (Items 1–6) — Before/After Proof Tests
// =====================================================================

function parseBtVulnDefaultDb(sourceText) {
  const fnStart = sourceText.indexOf("pub fn default_db(");
  assert.ok(fnStart >= 0, "Could not find default_db in bt_vuln.blood");
  const fnBody = sourceText.slice(fnStart, sourceText.indexOf("\n}\n", fnStart));
  const blocks = [...fnBody.matchAll(/add_advisory\(mut db, Advisory \{([\s\S]*?)\}\)/g)];
  return blocks.map((m) => {
    const b = m[1];
    const str = (field) => {
      const rm = b.match(new RegExp(`${field}:\\s*"([^"]+)"`));
      return rm ? rm[1] : "";
    };
    const cvssM = b.match(/cvss_x10:\s*(\d+)u32/);
    const kevM = b.match(/cisa_kev:\s*(true|false)/);
    const sevM = b.match(/severity:\s*bt_core\.Severity\.(\w+)/);
    const ruleM = b.match(/version_rule:\s*VersionRule\.(\w+)/);
    return {
      cve_id: str("cve_id"),
      product: str("product"),
      target_version: str("target_version"),
      version_rule: ruleM && ruleM[1] === "AffectedUpTo" ? "lte" : "lt",
      cvss_x10: cvssM ? Number(cvssM[1]) : 0,
      cisa_kev: kevM ? kevM[1] === "true" : false,
      severity: sevM ? sevM[1].toLowerCase() : "",
    };
  });
}

function extractOfficialExpected(fixture, kevEntry) {
  const nvd = fixture.nvd || {};
  const v31 = nvd.metrics?.cvssMetricV31?.[0]?.cvssData
    || nvd.metrics?.cvssMetricV30?.[0]?.cvssData;
  const cnaM = (fixture.cve5?.containers?.cna?.metrics || [])
    .map((m) => m.cvssV3_1 || m.cvssV3_0 || m.cvssV4_0)
    .find(Boolean);
  const adpM = (fixture.cve5?.containers?.adp || [])
    .flatMap((a) => a.metrics || [])
    .map((m) => m.cvssV3_1 || m.cvssV3_0 || m.cvssV4_0)
    .find(Boolean);
  const cvssObj = v31 || cnaM || adpM;
  assert.ok(cvssObj && typeof cvssObj.baseScore === "number", `No official CVSS score in ${fixture.cve_id}`);
  const cvss_x10 = Math.round(cvssObj.baseScore * 10);
  const severity = String(cvssObj.baseSeverity || "").toLowerCase();
  return {
    cvss_x10,
    severity,
    cisa_kev: Boolean(kevEntry?.in_kev),
  };
}

function extractOfficialProductsAndTargets(fixture) {
  const targets = new Set();
  for (const cfg of fixture.nvd?.configurations || []) {
    for (const node of cfg.nodes || []) {
      for (const cm of node.cpeMatch || []) {
        if (!cm.vulnerable) continue;
        if (cm.versionEndExcluding) targets.add(`${cm.criteria}|lt:${cm.versionEndExcluding}`);
        if (cm.versionEndIncluding) targets.add(`${cm.criteria}|lte:${cm.versionEndIncluding}`);
      }
    }
  }
  for (const aff of fixture.cve5?.containers?.cna?.affected || []) {
    const label = `${aff.vendor || ""}/${aff.product || ""}`.toLowerCase();
    for (const v of aff.versions || []) {
      if (v.lessThan) targets.add(`cve5:${label}|lt:${v.lessThan}`);
      if (v.lessThanOrEqual) targets.add(`cve5:${label}|lte:${v.lessThanOrEqual}`);
      if (v.version) targets.add(`cve5:${label}|v:${v.version}`);
    }
  }
  for (const v of fixture.ghsa?.vulnerabilities || []) {
    const name = String(v.package?.name || "").toLowerCase();
    if (v.first_patched_version) targets.add(`ghsa:${name}|lt:${v.first_patched_version}`);
  }
  return [...targets];
}

test("PR5-Fix1: every baseline CVE in JS script and Blood default_db matches saved official records", () => {
  const offDir = path.join(ROOT, "tests", "fixtures", "official-cves");
  const kevStatus = JSON.parse(fs.readFileSync(path.join(offDir, "kev-status.json"), "utf8"));
  const WRONG_CVES = [
    "CVE-2024-4577",
    "CVE-2024-3094",
    "CVE-2024-6778",
    "CVE-2024-21626",
    "CVE-2024-38063",
    "CVE-2024-6484",
    "CVE-2024-4181",
  ];
  const PRODUCT_HINT = {
    "7-zip": "7-zip",
    "chrome": "chrome",
    "firefox": "firefox",
    "winrar": "winrar",
    "vlc": "vlc",
    "adobe-acrobat": "acrobat",
    "openssl": "openssl",
    "express": "express",
    "cryptography": "cryptography",
    "h2": "h2",
    "git": "git",
    "putty": "putty",
  };

  const btVulnSrc = fs.readFileSync(path.join(ROOT, "packages", "engine-vuln", "bt_vuln.blood"), "utf8");
  const bloodEntries = parseBtVulnDefaultDb(btVulnSrc);
  const jsEntries = feedMod.BASELINE_ADVISORIES;

  for (const [label, list] of [["JS BASELINE_ADVISORIES", jsEntries], ["Blood default_db", bloodEntries]]) {
    for (const bad of WRONG_CVES) {
      assert.equal(
        list.some((e) => e.cve_id === bad),
        false,
        `${label} still contains wrong CVE ${bad}`
      );
    }
    assert.ok(list.length >= 11, `${label} unexpectedly small (${list.length})`);
    for (const entry of list) {
      const fixPath = path.join(offDir, `${entry.cve_id}.json`);
      assert.ok(fs.existsSync(fixPath), `${label} references ${entry.cve_id} with no saved official fixture`);
      const fixture = JSON.parse(fs.readFileSync(fixPath, "utf8"));
      const official = extractOfficialExpected(fixture, kevStatus.entries[entry.cve_id]);
      assert.equal(entry.cisa_kev, official.cisa_kev, `${label} ${entry.cve_id} KEV mismatch: got ${entry.cisa_kev}, official ${official.cisa_kev}`);
      assert.equal(entry.cvss_x10, official.cvss_x10, `${label} ${entry.cve_id} CVSS mismatch: got ${entry.cvss_x10}, official ${official.cvss_x10}`);
      assert.equal(entry.severity, official.severity, `${label} ${entry.cve_id} severity mismatch: got ${entry.severity}, official ${official.severity}`);
      const targets = extractOfficialProductsAndTargets(fixture);
      const hint = PRODUCT_HINT[entry.product];
      assert.ok(hint, `${label} ${entry.cve_id} unknown product '${entry.product}'`);
      const hasProductAndFix = targets.some((t) =>
        t.toLowerCase().includes(hint) &&
        (t.includes(`|${entry.version_rule}:${entry.target_version}`) ||
          (entry.cve_id === "CVE-2024-32002" && entry.target_version === "2.45.1" && t.includes("= 2.45.0")))
      );
      assert.ok(
        hasProductAndFix,
        `${label} ${entry.cve_id} (${entry.product} ${entry.version_rule} ${entry.target_version}) not supported by official targets: ${targets.join(", ")}`
      );
    }
  }
});

test("PR5-Fix2: real Windows display names & all Firefox languages match in JS and Blood (non-tracked stay unmatched)", () => {
  const { cli, feedbuild } = getBins();
  const requiredMatches = [
    ["Mozilla Firefox (x64 de)", "firefox"],
    ["Mozilla Firefox (x64 es-ES)", "firefox"],
    ["Mozilla Firefox (x64 zh-CN)", "firefox"],
    ["Mozilla Firefox (x86 fr)", "firefox"],
    ["Mozilla Firefox (arm64 ja)", "firefox"],
    ["Notepad++ (64-bit x64)", "notepad++"],
    ["7-Zip 23.01 (x64 edition)", "7-zip"],
    ["Microsoft Visual Studio Code (User)", "vscode"],
    ["Adobe Acrobat DC (64-bit)", "adobe-acrobat"],
    ["OpenSSL 3.0.6 Light (64-bit)", "openssl"],
    ["Git LFS", "git lfs"],
    ["Zoom Outlook Plugin", "zoom outlook plugin"],
    ["FileZilla Server", "filezilla server"],
  ];
  for (const [raw, want] of requiredMatches) {
    assert.equal(feedMod.normalizeWindowsProduct(raw), want, `JS mismatch for '${raw}'`);
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-fix2-"));
  try {
    const tracked = [...new Set(requiredMatches.filter(([, w]) => !w.includes(" ")).map(([, w]) => w))];
    const advLines = tracked.map((prod, i) => `CVE-2026-6${String(i).padStart(4, "0")}|${prod}|npm|999.0.0|75|false|high|Match ${prod}|Fix|lt`);
    const v2 = signBundleWithFeedbuild(feedbuild, tmpDir, {
      name: "fix2",
      payload: ["[HASHES]", "[PATTERNS]", "[DOMAINS]", "[ADVISORIES]", ...advLines, ""].join("\n"),
      version: 2026123120,
      created: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      seedHex: "55".repeat(32),
    });
    const pkgEntries = {};
    for (const [raw] of requiredMatches) pkgEntries[`node_modules/${raw}`] = { version: "1.0.0" };
    const projDir = path.join(tmpDir, "proj");
    fs.mkdirSync(projDir, { recursive: true });
    fs.writeFileSync(path.join(projDir, "package-lock.json"), JSON.stringify({ name: "p", lockfileVersion: 3, packages: pkgEntries }, null, 2));
    const res = spawnSync(cli, ["audit-vulns", "--path", projDir, "--feed", v2.feedPath, "--pubkey", v2.pubkey, "--state-file", path.join(tmpDir, "s.state"), "--json"], {
      cwd: ROOT, encoding: "utf8", timeout: 15000,
    });
    assert.equal(res.status, 1, res.stdout + res.stderr);
    const flagged = new Set((JSON.parse(res.stdout).vulnerabilities || []).map((v) => v.item));
    for (const [raw, want] of requiredMatches) {
      assert.equal(flagged.has(raw), !want.includes(" "), `Blood mismatch for '${raw}' (want=${want})`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR5-Fix3: Git for Windows 2.45.1.windows.1 is treated as fixed for < 2.45.1 in JS and Blood", () => {
  const { cli, feedbuild } = getBins();
  assert.equal(feedMod.isVersionAffected("2.45.1.windows.1", "2.45.1", "lt"), false, "JS: 2.45.1.windows.1 < 2.45.1 must be safe");
  assert.equal(feedMod.isVersionAffected("2.45.1.windows.1", "2.45.1", "lte"), true, "JS: 2.45.1.windows.1 <= 2.45.1 must be vulnerable");
  assert.equal(feedMod.isVersionAffected("2.45.0.windows.1", "2.45.1", "lt"), true, "JS: 2.45.0.windows.1 < 2.45.1 must be vulnerable");
  assert.equal(feedMod.isVersionAffected("2.45.1.windows.1", "2.45.1.windows.2", "lt"), true, "JS: .windows.1 < .windows.2 must be vulnerable");
  assert.equal(feedMod.parseFullVersion("2.45.1.windows.foo"), null, "JS: malformed .windows.foo must be unparseable");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-fix3-"));
  try {
    const v2 = signBundleWithFeedbuild(feedbuild, tmpDir, {
      name: "fix3",
      payload: "[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\nCVE-2024-32002|git|npm|2.45.1|90|false|critical|Git fix check|Fix|lt\n",
      version: 2026123120,
      created: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      seedHex: "66".repeat(32),
    });
    const projDir = path.join(tmpDir, "proj");
    fs.mkdirSync(projDir, { recursive: true });
    fs.writeFileSync(path.join(projDir, "package-lock.json"), JSON.stringify({
      name: "g",
      lockfileVersion: 3,
      packages: { "node_modules/git": { version: "2.45.1.windows.1" } },
    }, null, 2));
    const res = spawnSync(cli, ["audit-vulns", "--path", projDir, "--feed", v2.feedPath, "--pubkey", v2.pubkey, "--state-file", path.join(tmpDir, "s.state"), "--json"], {
      cwd: ROOT, encoding: "utf8", timeout: 15000,
    });
    assert.equal(res.status, 0, `Blood must report git 2.45.1.windows.1 safe against < 2.45.1 (got exit ${res.status}): ${res.stdout}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR5-Fix4: GHSA follows Link rel=next pagination and NVD2 parser handles tracked Windows apps", async () => {
  assert.equal(typeof feedMod.parseNextLink, "function", "fetch-cve-feed.mjs missing parseNextLink");
  assert.equal(typeof feedMod.parseNvd2Record, "function", "fetch-cve-feed.mjs missing parseNvd2Record");

  const next = feedMod.parseNextLink(
    '<https://api.github.com/advisories?per_page=100&type=reviewed&after=CURSOR1>; rel="next", <https://api.github.com/advisories?per_page=100>; rel="first"'
  );
  assert.equal(next, "https://api.github.com/advisories?per_page=100&type=reviewed&after=CURSOR1");

  const requestedUrls = [];
  const makeResp = (data, linkHeader = "") => ({
    ok: true,
    status: 200,
    headers: new Headers(linkHeader ? { link: linkHeader } : {}),
    json: async () => data,
  });
  const mockFetch = async (url) => {
    requestedUrls.push(String(url));
    if (String(url).includes("known_exploited_vulnerabilities")) {
      return makeResp({ vulnerabilities: [] });
    }
    if (String(url).includes("deltaLog.json")) {
      return makeResp([]);
    }
    if (String(url) === "https://api.github.com/advisories?per_page=100&type=reviewed") {
      return makeResp([{
        ghsa_id: "GHSA-0001-0001-0001",
        cve_id: "CVE-2026-90001",
        severity: "high",
        summary: "Page 1 advisory",
        vulnerabilities: [{ package: { ecosystem: "npm", name: "pkg-page-1" }, first_patched_version: "1.0.1" }],
      }], '<https://api.github.com/advisories?per_page=100&type=reviewed&after=P2>; rel="next"');
    }
    if (String(url).includes("after=P2")) {
      return makeResp([{
        ghsa_id: "GHSA-0002-0002-0002",
        cve_id: "CVE-2026-90002",
        severity: "high",
        summary: "Page 2 advisory",
        vulnerabilities: [{ package: { ecosystem: "npm", name: "pkg-page-2" }, first_patched_version: "2.0.1" }],
      }]);
    }
    if (String(url).includes("vulnerability.circl.lu/api/vulnerability/search/")) {
      return makeResp({ results: {}, total_count: 0, page_size: 100, page: 1 });
    }
    if (String(url).includes("tweetfeed")) {
      return makeResp([]);
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-fix4-"));
  try {
    const outPath = path.join(tmpDir, "out.payload.txt");
    const meta = await feedMod.runLiveAggregation({
      out: outPath,
      meta: path.join(tmpDir, "meta.json"),
      offline: false,
      backfill: true,
      maxAppPages: 1,
      fetchImpl: mockFetch,
    });
    assert.ok(requestedUrls.some((u) => u.includes("after=P2")), "GHSA pagination did not follow rel=next to page 2");
    const payload = fs.readFileSync(outPath, "utf8");
    assert.match(payload, /CVE-2026-90001/);
    assert.match(payload, /CVE-2026-90002/);
    assert.ok(meta.per_app_counts && typeof meta.per_app_counts === "object", "meta missing per_app_counts");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR5-Fix5: intel-feed.yml requires 404 for backfill & pins BLOODTEST_FEED_PUBKEY_HEX; persistent CVE download failure refuses publish", async () => {
  const wf = fs.readFileSync(path.join(ROOT, ".github", "workflows", "intel-feed.yml"), "utf8");
  assert.match(wf, /BLOODTEST_FEED_PUBKEY_HEX/, "intel-feed.yml must pin trusted key via BLOODTEST_FEED_PUBKEY_HEX");
  assert.doesNotMatch(wf, /--prev-pubkey\s+target\/prev\/community\.btfeed\.pub/, "intel-feed.yml must NOT trust --prev-pubkey from the downloaded release");
  assert.match(wf, /404/, "intel-feed.yml must run backfill ONLY when release lookup returns 404");

  const makeResp = (data, status = 200) => ({
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers(),
    json: async () => data,
  });

  // 1. Transient failure succeeds on retry.
  let flakyAttempts = 0;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-fix5-"));
  try {
    const okOut = path.join(tmpDir, "ok.payload.txt");
    const meta = await feedMod.runLiveAggregation({
      out: okOut,
      offline: false,
      backfill: false,
      fetchImpl: async (url) => {
        const s = String(url);
        if (s.includes("known_exploited_vulnerabilities")) return makeResp({ vulnerabilities: [] });
        if (s.includes("deltaLog.json")) {
          return makeResp([{ new: [{ githubLink: "https://example.invalid/cve-flaky.json" }], updated: [] }]);
        }
        if (s === "https://example.invalid/cve-flaky.json") {
          flakyAttempts += 1;
          if (flakyAttempts === 1) return makeResp({}, 503);
          return makeResp({ cveMetadata: { cveId: "CVE-2026-77777", state: "PUBLISHED" }, containers: { cna: { descriptions: [{ lang: "en", value: "flaky ok" }], affected: [] } } });
        }
        if (s.includes("api.github.com/advisories")) return makeResp([]);
        if (s.includes("tweetfeed")) return makeResp([]);
        throw new Error(`Unexpected URL: ${s}`);
      },
    });
    assert.equal(flakyAttempts, 2, "Expected retry after transient 503");
    assert.equal(meta.failed_record_downloads, 0);

    // 2. Persistent failure refuses to publish and leaves existing --out untouched.
    const guardOut = path.join(tmpDir, "guard.payload.txt");
    fs.writeFileSync(guardOut, "KEEP-ME", "utf8");
    await assert.rejects(
      () => feedMod.runLiveAggregation({
        out: guardOut,
        offline: false,
        backfill: false,
        fetchImpl: async (url) => {
          const s = String(url);
          if (s.includes("known_exploited_vulnerabilities")) return makeResp({ vulnerabilities: [] });
          if (s.includes("deltaLog.json")) {
            return makeResp([{ new: [{ githubLink: "https://example.invalid/cve-perm-fail.json" }], updated: [] }]);
          }
          if (s === "https://example.invalid/cve-perm-fail.json") {
            return makeResp({}, 500);
          }
          if (s.includes("api.github.com/advisories")) return makeResp([]);
          if (s.includes("tweetfeed")) return makeResp([]);
          throw new Error(`Unexpected URL: ${s}`);
        },
      }),
      /failed|refusing/i
    );
    assert.equal(fs.readFileSync(guardOut, "utf8"), "KEEP-ME");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR5-Fix6: per-pubkey state, read-only verify warning, empty state rejected, future date warning, dashboard feed alert", async () => {
  const { cli, feedbuild } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-fix6-"));
  let uiProc = null;
  let browser = null;
  try {
    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const staleIso = new Date(Date.now() - 10 * 86400 * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const samplePayload = "[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\nCVE-2025-0411|7-zip|windows_app|24.09|70|true|high|7-Zip MotW bypass|Upgrade 7-Zip|lt\n";

    const pubA500 = signBundleWithFeedbuild(feedbuild, tmpDir, { name: "a500", payload: samplePayload, version: 500, created: nowIso, seedHex: "aa".repeat(32) });
    const pubA400 = signBundleWithFeedbuild(feedbuild, tmpDir, { name: "a400", payload: samplePayload, version: 400, created: nowIso, seedHex: "aa".repeat(32) });
    const pubB10 = signBundleWithFeedbuild(feedbuild, tmpDir, { name: "b10", payload: samplePayload, version: 10, created: nowIso, seedHex: "bb".repeat(32) });
    const pubOld = signBundleWithFeedbuild(feedbuild, tmpDir, { name: "old", payload: samplePayload, version: 5, created: staleIso, seedHex: "cc".repeat(32) });
    const pubFut = signBundleWithFeedbuild(feedbuild, tmpDir, { name: "fut", payload: samplePayload, version: 6, created: "2099-01-01T00:00:00Z", seedHex: "dd".repeat(32) });

    // 1. Per-pubkey state in shared folder: Pub A v500 must NOT block Pub B v10, while Pub A v400 is still blocked.
    const sharedState = path.join(tmpDir, "shared.state");
    assert.equal(spawnSync(cli, ["feed", "verify", pubA500.feedPath, "--pubkey", pubA500.pubkey, "--state-file", sharedState, "--json"], { cwd: ROOT, encoding: "utf8" }).status, 0);
    const b10Res = spawnSync(cli, ["feed", "verify", pubB10.feedPath, "--pubkey", pubB10.pubkey, "--state-file", sharedState, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(b10Res.status, 0, `Publisher B v10 must NOT be blocked by Publisher A v500: ${b10Res.stdout}${b10Res.stderr}`);
    const a400Res = spawnSync(cli, ["feed", "verify", pubA400.feedPath, "--pubkey", pubA400.pubkey, "--state-file", sharedState, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(a400Res.status, 2, `Publisher A v400 must still be refused after v500: ${a400Res.stdout}${a400Res.stderr}`);

    // 2. Read-only / unwritable state path still verifies with exit 0 + warning.
    const unwritableState = path.join(tmpDir, "no-such-parent-dir-xyz", "bloodtest-feed.state");
    const roRes = spawnSync(cli, ["feed", "verify", pubB10.feedPath, "--pubkey", pubB10.pubkey, "--state-file", unwritableState, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(roRes.status, 0, `feed verify must still return 0 when state cannot be saved: ${roRes.stdout}${roRes.stderr}`);
    const roJson = JSON.parse(roRes.stdout);
    assert.equal(roJson.verified, true);
    assert.equal(roJson.state_saved, false);
    assert.match(roJson.state_warning || "", /not saved|read-only|write/i);

    // 3. Empty state file rejected as damaged with repair instructions.
    const emptyState = path.join(tmpDir, "empty.state");
    fs.writeFileSync(emptyState, "", "utf8");
    const emptyRes = spawnSync(cli, ["feed", "verify", pubB10.feedPath, "--pubkey", pubB10.pubkey, "--state-file", emptyState, "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(emptyRes.status, 2, `Empty state file must fail closed: ${emptyRes.stdout}${emptyRes.stderr}`);
    assert.match(emptyRes.stdout + emptyRes.stderr, /empty|damaged/i);
    assert.match(emptyRes.stdout + emptyRes.stderr, /delete|restore|repair/i);

    // 4. Future-dated feed (2099) succeeds with warning.
    const futRes = spawnSync(cli, ["feed", "verify", pubFut.feedPath, "--pubkey", pubFut.pubkey, "--state-file", path.join(tmpDir, "fut.state"), "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(futRes.status, 0, futRes.stdout + futRes.stderr);
    const futJson = JSON.parse(futRes.stdout);
    assert.equal(futJson.future_dated, true, `Expected future_dated=true: ${futRes.stdout}`);
    assert.match(futJson.warning || "", /future/i);

    // 5. Dashboard shows stale-feed warning banner when started with an old feed.
    const port = await new Promise((resolve, reject) => {
      const s = net.createServer();
      s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close((e) => (e ? reject(e) : resolve(p))); });
    });
    const base = `http://127.0.0.1:${port}`;
    uiProc = spawn(cli, ["ui", "--demo", "--port", String(port), "--feed", pubOld.feedPath, "--pubkey", pubOld.pubkey, "--state-file", path.join(tmpDir, "ui-old.state")], {
      cwd: ROOT, stdio: ["ignore", "pipe", "pipe"],
    });
    const token = await new Promise((resolve, reject) => {
      let buf = "";
      const timer = setTimeout(() => reject(new Error(`UI failed to start: ${buf}`)), 10000);
      uiProc.stdout.on("data", (d) => {
        buf += String(d);
        const m = buf.match(/token=([0-9a-f]+)/i);
        if (m) { clearTimeout(timer); resolve(m[1]); }
      });
      uiProc.once("exit", (code) => { clearTimeout(timer); reject(new Error(`UI exited early (${code}): ${buf}`)); });
    });

    browser = await launchCdpBrowser({ label: "pr5-fix6-feed-warn" });
    await browser.setViewport(1280, 800);
    await browser.goto(`${base}/?token=${token}`);
    await browser.waitFor(`(() => { const el = document.getElementById('feed-warn'); return el && !el.classList.contains('hide') && /days old|stale/i.test(el.textContent || ''); })()`, 10000);
    const healthData = await browser.eval(`fetch('/api/health').then(r => r.json())`);
    assert.equal(healthData.feed?.stale, true, `Expected /api/health feed.stale=true, got ${JSON.stringify(healthData.feed)}`);
    assert.match(healthData.feed?.warning || "", /days old|stale/i);
  } finally {
    if (browser) await browser.close();
    if (uiProc && uiProc.exitCode === null) { try { uiProc.kill("SIGTERM"); } catch { /* ignore */ } }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
