import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";

import * as feedMod from "../scripts/fetch-cve-feed.mjs";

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
    harness: findBinary("BLOODTEST_HARNESS_BIN", [
      path.join(ROOT, "target", "bloodtest-test-harness.exe"),
      path.join(ROOT, "target", "bloodtest-test-harness"),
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
        `CVE-2025-9${String(i).padStart(3, "0")}|mem-pkg-${i}|npm|2.0.0|75|false|high|Memory test advisory ${i}|Upgrade mem-pkg-${i} to >= 2.0.0|lt|*|any`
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
      `${a.cve_id}|${a.product}|${a.ecosystem}|${a.target_version}|${a.cvss_x10}|${a.cisa_kev}|${a.severity}|${a.summary}|${a.fix_hint}|${a.version_rule}|${a.start_version || "*"}|${a.start_rule || "any"}`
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
    const payload = "[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\nCVE-2026-80001|n7-pkg|npm|1.0.0|70|false|high|N7 test advisory|Upgrade to >= 1.0.0|lt|*|any\n";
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
      advLines.push(`${cve}|${pkg}|npm|${p.target}|75|false|high|Pair ${p.id} ${p.note}|Upgrade ${pkg}|${p.rule}|*|any`);
      pkgEntries[`node_modules/${pkg}`] = { version: p.installed };
    }
    // Add tracked-product advisories for exact product name check.
    const pmTracked = [...new Set(N8_FIXTURES.productMatches.filter((m) => !m.expectedCanonical.includes(" ")).map((m) => m.expectedCanonical))];
    for (let i = 0; i < pmTracked.length; i++) {
      const prod = pmTracked[i];
      advLines.push(`CVE-2026-5${String(i).padStart(4, "0")}|${prod}|npm|999.0.0|75|false|high|Product match test for ${prod}|Upgrade ${prod}|lt|*|any`);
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
    const badRulePayload = "[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\nCVE-2026-88888|bad-rule|npm|1.0.0|75|false|high|Bad rule|Fix|gt|*|any\n";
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
        const p = String(cm.criteria || "").split(":");
        if (!cm.versionEndExcluding && !cm.versionEndIncluding && p[5] && p[5] !== "*" && p[5] !== "-") {
          targets.add(`${cm.criteria}|lte:${p[5]}`);
        }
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
    "firefox-esr": "firefox",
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
    const advLines = tracked.map((prod, i) => `CVE-2026-6${String(i).padStart(4, "0")}|${prod}|npm|999.0.0|75|false|high|Match ${prod}|Fix|lt|*|any`);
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
      payload: "[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\nCVE-2024-32002|git|npm|2.45.1|90|false|critical|Git fix check|Fix|lt|*|any\n",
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
    const freshMetaPath = path.join(tmpDir, "prev-meta.json");
    fs.writeFileSync(freshMetaPath, JSON.stringify({ last_full_app_refresh: new Date().toISOString() }), "utf8");
    const okOut = path.join(tmpDir, "ok.payload.txt");
    const meta = await feedMod.runLiveAggregation({
      out: okOut,
      prevMeta: freshMetaPath,
      offline: false,
      backfill: false,
      fetchImpl: async (url) => {
        const s = String(url);
        if (s.includes("known_exploited_vulnerabilities")) return makeResp({ vulnerabilities: [] });
        if (s.includes("deltaLog.json")) {
          return makeResp([{ fetchTime: new Date().toISOString(), new: [{ githubLink: "https://example.invalid/cve-flaky.json" }], updated: [] }]);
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
        prevMeta: freshMetaPath,
        offline: false,
        backfill: false,
        fetchImpl: async (url) => {
          const s = String(url);
          if (s.includes("known_exploited_vulnerabilities")) return makeResp({ vulnerabilities: [] });
          if (s.includes("deltaLog.json")) {
            return makeResp([{ fetchTime: new Date().toISOString(), new: [{ githubLink: "https://example.invalid/cve-perm-fail.json" }], updated: [] }]);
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

test("PR5-Fix6: per-pubkey state, read-only verify warning, empty state rejected, future date warning (dashboard check moved to tests/gate0c-ui.test.mjs)", async () => {
  const { cli, feedbuild } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-fix6-"));
  try {
    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const samplePayload = "[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\nCVE-2025-0411|7-zip|windows_app|24.09|70|true|high|7-Zip MotW bypass|Upgrade 7-Zip|lt|*|any\n";

    const pubA500 = signBundleWithFeedbuild(feedbuild, tmpDir, { name: "a500", payload: samplePayload, version: 500, created: nowIso, seedHex: "aa".repeat(32) });
    const pubA400 = signBundleWithFeedbuild(feedbuild, tmpDir, { name: "a400", payload: samplePayload, version: 400, created: nowIso, seedHex: "aa".repeat(32) });
    const pubB10 = signBundleWithFeedbuild(feedbuild, tmpDir, { name: "b10", payload: samplePayload, version: 10, created: nowIso, seedHex: "bb".repeat(32) });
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
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =====================================================================
// PR #5 Round 2 Review Fixes (Items 1–6) — Before/After Proof Tests
// =====================================================================

function loadOfficialNvdRanges(fixturePath, matcher) {
  const raw = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
  const nvd = raw.nvd || raw;
  const ranges = [];
  for (const cfg of nvd.configurations || []) {
    for (const node of cfg.nodes || []) {
      for (const cm of node.cpeMatch || []) {
        if (!cm.vulnerable || typeof cm.criteria !== "string") continue;
        const p = cm.criteria.split(":");
        if (p.length < 6 || p[2] !== "a") continue;
        if (!matcher(p, cm)) continue;
        if (cm.versionEndExcluding) {
          ranges.push({
            start: cm.versionStartIncluding || cm.versionStartExcluding || "*",
            startRule: cm.versionStartIncluding ? "gte" : (cm.versionStartExcluding ? "gt" : "any"),
            end: cm.versionEndExcluding,
            endRule: "lt",
          });
        } else if (cm.versionEndIncluding) {
          ranges.push({
            start: cm.versionStartIncluding || cm.versionStartExcluding || "*",
            startRule: cm.versionStartIncluding ? "gte" : (cm.versionStartExcluding ? "gt" : "any"),
            end: cm.versionEndIncluding,
            endRule: "lte",
          });
        } else if (p[5] && p[5] !== "*" && p[5] !== "-") {
          ranges.push({ start: p[5], startRule: "gte", end: p[5], endRule: "lte" });
        }
      }
    }
  }
  return { nvd, ranges };
}

test("PR5-R2-1: reviewed removals drop CVE-2024-4181 & lower fresh fix replaces 24.9.0 with 24.07 from live feed", async () => {
  const liveFeedPath = path.join(ROOT, "tests", "fixtures", "live-feed-2026123119.btfeed");
  const livePubPath = path.join(ROOT, "tests", "fixtures", "live-feed-2026123119.btfeed.pub");
  assert.ok(fs.existsSync(liveFeedPath) && fs.existsSync(livePubPath), "Saved live feed fixture missing");

  // 1. REVIEWED_REMOVALS must exist with reasons and include all 7 wrong CVEs.
  assert.ok(Array.isArray(feedMod.REVIEWED_REMOVALS), "REVIEWED_REMOVALS must be exported");
  const sevenWrong = ["CVE-2024-4577", "CVE-2024-3094", "CVE-2024-6778", "CVE-2024-21626", "CVE-2024-38063", "CVE-2024-6484", "CVE-2024-4181"];
  for (const id of sevenWrong) {
    const entry = feedMod.REVIEWED_REMOVALS.find((r) => r.cve_id === id);
    assert.ok(entry && entry.reason && entry.reason.trim().length > 10, `REVIEWED_REMOVALS missing reasoned entry for ${id}`);
  }

  // 2. Rebuild offline from today's REAL live community.btfeed.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-r2-1-"));
  try {
    const outPath = path.join(tmpDir, "rebuilt.payload.txt");
    const metaPath = path.join(tmpDir, "rebuilt.meta.json");
    await feedMod.runLiveAggregation({
      offline: true,
      prevFeed: liveFeedPath,
      prevPubkey: livePubPath,
      out: outPath,
      meta: metaPath,
    });
    const payload = fs.readFileSync(outPath, "utf8");
    const advLines = payload.split(/\r?\n/).filter((l) => l.startsWith("CVE-") || l.startsWith("GHSA-"));

    // CVE-2024-4181 must NOT survive from the previous live feed.
    assert.equal(advLines.some((l) => l.startsWith("CVE-2024-4181|adobe-acrobat|")), false, "CVE-2024-4181/adobe-acrobat survived from live previous feed!");

    // CVE-2024-11477 must be replaced with 24.07 (lower than stale live 24.9.0).
    const z7Lines = advLines.filter((l) => l.startsWith("CVE-2024-11477|7-zip|"));
    assert.ok(z7Lines.length >= 1, "CVE-2024-11477 missing");
    assert.ok(z7Lines.every((l) => l.split("|")[3] === "24.07"), `Expected CVE-2024-11477 fixed=24.07, got: ${z7Lines.join("; ")}`);

    // Valid non-removed GHSA/CVE from live feed is preserved.
    const liveAdvLines = fs.readFileSync(liveFeedPath, "utf8").split(/\r?\n/).filter((l) => l.startsWith("GHSA-") && l.includes("|"));
    if (liveAdvLines.length > 0) {
      const sampleId = liveAdvLines[0].split("|")[0];
      assert.ok(advLines.some((l) => l.startsWith(`${sampleId}|`)), `Valid previous live entry ${sampleId} was unexpectedly dropped`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR5-R2-2: full history loads on existing feed (daily/V1->V2), delta cursor processes >25 records without skipping, failed run leaves output untouched", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-r2-2-"));
  try {
    const liveFeedPath = path.join(ROOT, "tests", "fixtures", "live-feed-2026123119.btfeed");
    const livePubPath = path.join(ROOT, "tests", "fixtures", "live-feed-2026123119.btfeed.pub");
    const wf = fs.readFileSync(path.join(ROOT, ".github", "workflows", "intel-feed.yml"), "utf8");
    assert.match(wf, /--prev-meta/, "intel-feed.yml must pass --prev-meta to track daily refresh & delta cursor");
    assert.match(wf, /refresh_apps/, "intel-feed.yml must expose refresh_apps dispatch input");

    // 40 changed CVEs across 3 deltaLog entries (more than the old 25 cap).
    const cveUrlsSeen = [];
    const deltaLog = [
      {
        fetchTime: "2026-12-31T18:00:00.000Z",
        new: Array.from({ length: 15 }, (_, i) => ({ githubLink: `https://raw.test/cve/e1-${i}.json` })),
        updated: [],
      },
      {
        fetchTime: "2026-12-31T19:00:00.000Z",
        new: Array.from({ length: 15 }, (_, i) => ({ githubLink: `https://raw.test/cve/e2-${i}.json` })),
        updated: [],
      },
      {
        fetchTime: "2026-12-31T20:00:00.000Z",
        new: Array.from({ length: 10 }, (_, i) => ({ githubLink: `https://raw.test/cve/e3-${i}.json` })),
        updated: [],
      },
    ];
    let circlCalled = false;
    const mockFetch = async (url) => {
      const u = String(url);
      if (u.includes("known_exploited_vulnerabilities.json")) {
        return new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
      }
      if (u.includes("deltaLog.json")) {
        return new Response(JSON.stringify(deltaLog), { status: 200 });
      }
      if (u.startsWith("https://raw.test/cve/")) {
        cveUrlsSeen.push(u);
        const idx = cveUrlsSeen.length;
        return new Response(JSON.stringify({
          cveMetadata: { cveId: `CVE-2026-${String(50000 + idx)}`, state: "PUBLISHED" },
          containers: { cna: { descriptions: [{ lang: "en", value: "Test" }], affected: [{ vendor: "7-zip", product: "7-Zip", versions: [{ status: "affected", version: "23.00", lessThan: "24.09" }] }] } },
        }), { status: 200 });
      }
      if (u.includes("/advisories")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (u.includes("vulnerability.circl.lu")) {
        circlCalled = true;
        return new Response(JSON.stringify({ results: { fkie_nvd: [] }, total_count: 0, page_size: 100, page: 1 }), { status: 200 });
      }
      if (u.includes("tweetfeed")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };

    const outPath = path.join(tmpDir, "out.payload.txt");
    const metaPath = path.join(tmpDir, "out.meta.json");
    const prevMetaPath = path.join(tmpDir, "prev.meta.json");
    fs.writeFileSync(prevMetaPath, JSON.stringify({ cvelistv5_cursor: "2026-12-31T17:00:00.000Z" }), "utf8");

    // Existing V1 feed + missing last_full_app_refresh MUST trigger full CIRCL app history on top of previous feed.
    const meta = await feedMod.runLiveAggregation({
      offline: false,
      prevFeed: liveFeedPath,
      prevPubkey: livePubPath,
      prevMeta: prevMetaPath,
      out: outPath,
      meta: metaPath,
      fetchImpl: mockFetch,
    });
    assert.equal(circlCalled, true, "Existing feed without last_full_app_refresh (or V1) must trigger full CIRCL history");
    assert.equal(cveUrlsSeen.length, 40, `Expected all 40 delta records processed (no silent 25 cap), got ${cveUrlsSeen.length}`);
    assert.equal(meta.cvelistv5_cursor, "2026-12-31T20:00:00.000Z", "Delta cursor must advance to newest processed fetchTime");
    assert.ok(meta.last_full_app_refresh, "Output meta must record last_full_app_refresh");

    // Verify bounded cursor continuation resumes cleanly without skipping.
    cveUrlsSeen.length = 0;
    const partialMeta = await feedMod.runLiveAggregation({
      offline: false,
      prevFeed: liveFeedPath,
      prevPubkey: livePubPath,
      prevMeta: prevMetaPath,
      maxDeltaRecords: 20,
      out: path.join(tmpDir, "p1.payload.txt"),
      meta: path.join(tmpDir, "p1.meta.json"),
      fetchImpl: mockFetch,
    });
    assert.equal(cveUrlsSeen.length, 15, "Bounded budget must stop cleanly at entry boundary (15 <= 20)");
    assert.equal(partialMeta.cvelistv5_cursor, "2026-12-31T18:00:00.000Z");

    // Verify failed run leaves existing --out and --meta unchanged.
    const sentinelPayload = "SENTINEL_PAYLOAD_UNCHANGED\n";
    const sentinelMeta = "{\"sentinel\":true}\n";
    fs.writeFileSync(outPath, sentinelPayload, "utf8");
    fs.writeFileSync(metaPath, sentinelMeta, "utf8");
    await assert.rejects(
      () => feedMod.runLiveAggregation({
        offline: false,
        failSource: "cisa_kev",
        out: outPath,
        meta: metaPath,
        fetchImpl: mockFetch,
      }),
      /Refusing to publish/i
    );
    assert.equal(fs.readFileSync(outPath, "utf8"), sentinelPayload);
    assert.equal(fs.readFileSync(metaPath, "utf8"), sentinelMeta);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR5-R2-3: ranged multi-branch matching across all 8 apps matches saved official records in JS and Blood (V2 13-col + 12-col/V1 compat)", () => {
  const { cli, feedbuild, harness } = getBins();
  assert.equal(typeof feedMod.isVersionInRange, "function", "fetch-cve-feed.mjs must export isVersionInRange");

  const specs = [
    {
      canon: "python",
      file: path.join(ROOT, "tests", "fixtures", "official-cves", "multi-branch", "CVE-2022-37454.json"),
      cpeMatch: (p) => p[3] === "python" && p[4] === "python",
      probes: ["3.5.9", "3.6.0", "3.7.15", "3.7.16", "3.8.0", "3.8.15", "3.8.16", "3.9.15", "3.9.16", "3.10.8", "3.10.9", "3.11.0"],
    },
    {
      canon: "nodejs",
      file: path.join(ROOT, "tests", "fixtures", "official-cves", "multi-branch", "CVE-2023-30588.json"),
      cpeMatch: (p) => p[3] === "nodejs" && p[4] === "node.js",
      probes: ["14.21.3", "16.20.0", "16.20.1", "18.16.0", "18.16.1", "20.3.0", "20.3.1", "22.0.0"],
    },
    {
      canon: "openssl",
      file: path.join(ROOT, "tests", "fixtures", "official-cves", "CVE-2022-3602.json"),
      cpeMatch: (p) => p[3] === "openssl" && p[4] === "openssl",
      probes: ["1.1.1", "1.1.1w", "2.9.9", "3.0.0", "3.0.6", "3.0.7", "3.1.0"],
    },
    {
      canon: "git",
      file: path.join(ROOT, "tests", "fixtures", "official-cves", "CVE-2024-32002.json"),
      cpeMatch: (p) => p[3] === "git" && p[4] === "git",
      probes: ["2.39.3", "2.39.4", "2.40.1", "2.40.2", "2.41.0", "2.41.1", "2.42.1", "2.42.2", "2.43.3", "2.43.4", "2.44.0", "2.44.1", "2.45.0", "2.45.1", "2.45.1.windows.1"],
    },
    {
      canon: "libreoffice",
      file: path.join(ROOT, "tests", "fixtures", "official-cves", "multi-branch", "CVE-2026-4430.json"),
      cpeMatch: (p) => p[3] === "libreoffice" && p[4] === "libreoffice",
      probes: ["24.8.7.0", "25.8.6.0", "25.8.7.0", "26.1.0.0", "26.2.2.0", "26.2.3.0"],
    },
    {
      canon: "wireshark",
      file: path.join(ROOT, "tests", "fixtures", "official-cves", "multi-branch", "CVE-2025-13499.json"),
      cpeMatch: (p) => p[3] === "wireshark" && p[4] === "wireshark",
      probes: ["4.0.10", "4.2.14", "4.2.15", "4.4.10", "4.4.11", "4.6.0", "4.6.1"],
    },
    {
      canon: "firefox-esr",
      file: path.join(ROOT, "tests", "fixtures", "official-cves", "CVE-2024-9680.json"),
      cpeMatch: (p) => p[3] === "mozilla" && p[4] === "firefox" && p[9] === "esr",
      probes: ["115.16.0", "115.16.1", "128.0.0", "128.2.0", "128.3.1", "131.0.0"],
    },
    {
      canon: "adobe-acrobat",
      file: path.join(ROOT, "tests", "fixtures", "official-cves", "multi-branch", "CVE-2020-9713.json"),
      cpeMatch: (p) => p[3] === "adobe" && p[4] === "acrobat_dc",
      probes: ["15.006.30523", "15.006.30524", "17.011.30171", "17.011.30172", "20.001.30002", "20.009.20073", "20.009.20074"],
    },
  ];

  const allAdvisories = [];
  const expectations = [];
  for (const sp of specs) {
    const { nvd, ranges } = loadOfficialNvdRanges(sp.file, sp.cpeMatch);
    assert.ok(ranges.length >= 1, `Expected official ranges for ${sp.canon}`);
    const parsed = feedMod.parseNvd2Record(nvd, sp.canon);
    assert.ok(parsed.length >= 1, `parseNvd2Record returned 0 rows for ${sp.canon}`);
    allAdvisories.push(...parsed);

    for (const ver of sp.probes) {
      // Expected verdict computed directly from saved official NVD JSON ranges!
      const expected = ranges.some((r) => feedMod.isVersionInRange(ver, r.start, r.startRule, r.end, r.endRule) === true);
      const jsActual = parsed.some((a) => feedMod.isVersionInRange(ver, a.start_version, a.start_rule, a.target_version, a.version_rule) === true);
      assert.equal(jsActual, expected, `JS mismatch for ${sp.canon} ${ver} (${nvd.id}): got ${jsActual}, official=${expected}`);
      expectations.push({ canon: sp.canon, cve: nvd.id, ver, eco: sp.canon === "openssl" ? "system" : "windows_app", expected });
    }
  }

  // Explicit assertions from user prompt.
  const expOf = (canon, ver) => expectations.find((e) => e.canon === canon && e.ver === ver)?.expected;
  assert.equal(expOf("git", "2.44.1"), false, "Git 2.44.1 must be SAFE for CVE-2024-32002");
  assert.equal(expOf("git", "2.44.0"), true, "Git 2.44.0 must be VULNERABLE for CVE-2024-32002");
  assert.equal(expOf("openssl", "1.1.1"), false, "OpenSSL 1.1.1 must be SAFE for CVE-2022-3602");
  assert.equal(expOf("openssl", "3.0.6"), true, "OpenSSL 3.0.6 must be VULNERABLE for CVE-2022-3602");

  // Render V2 13-column payload (col 13 = sources), sign it, and verify EVERY SINGLE probe in Blood!
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-r2-3-"));
  try {
    const payload = feedMod.renderBtfeedPayload({ advisories: allAdvisories });
    const advLine = payload.split(/\r?\n/).find((l) => l.startsWith("CVE-"));
    assert.equal(advLine.split("|").length, 13, `V2 advisory row must have 13 columns, got ${advLine.split("|").length}: ${advLine}`);

    const seedHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const seedPath = path.join(tmpDir, "seed.hex");
    fs.writeFileSync(seedPath, seedHex, "utf8");
    const payPath = path.join(tmpDir, "v2.payload.txt");
    fs.writeFileSync(payPath, payload, "utf8");
    const v2Feed = path.join(tmpDir, "v2.btfeed");
    const bRes = spawnSync(feedbuild, ["--payload", payPath, "--seed-file", seedPath, "--version", "2026123121", "--created", "2026-12-31T20:00:00Z", "--out", v2Feed], { cwd: ROOT, encoding: "utf8" });
    assert.equal(bRes.status, 0, bRes.stdout + bRes.stderr);
    const pubkey = (bRes.stdout.match(/pubkey:\s*([0-9a-f]{64})/i) || [])[1];
    assert.ok(pubkey, bRes.stdout);

    // Build items file and run Blood test harness audit-items (built-in default_db + V2 feed).
    const itemsPath = path.join(tmpDir, "items.txt");
    const lines = expectations.map((e, i) => `${e.canon}-${i}|${e.ver}|${e.eco}`);
    // Wait: use exact canonical name with unique check per item via one run per probe group (avoid cross-collision).
    const byApp = new Map();
    for (const e of expectations) {
      if (!byApp.has(e.canon)) byApp.set(e.canon, []);
      byApp.get(e.canon).push(e);
    }
    const maxLen = Math.max(...[...byApp.values()].map((arr) => arr.length));
    for (let idx = 0; idx < maxLen; idx++) {
      const batch = [...byApp.values()].map((arr) => arr[idx]).filter(Boolean);
      const bFile = path.join(tmpDir, `batch-${idx}.txt`);
      fs.writeFileSync(bFile, batch.map((e) => `${e.canon}|${e.ver}|${e.eco}`).join("\n") + "\n", "utf8");
      const hRes = spawnSync(harness, ["audit-items", "--items", bFile, "--feed", v2Feed, "--pubkey", pubkey, "--json"], { cwd: ROOT, encoding: "utf8" });
      assert.equal(hRes.status, 0, `harness audit-items failed: ${hRes.stdout}${hRes.stderr}`);
      const hJson = JSON.parse(hRes.stdout);
      const foundSet = new Set((hJson.vulnerabilities || hJson.findings || []).map((f) => `${f.item}|${f.cve}`));
      for (const e of batch) {
        assert.equal(foundSet.has(`${e.canon}|${e.cve}`), e.expected, `Blood V2 mismatch for ${e.canon} ${e.ver} (${e.cve}): got ${foundSet.has(`${e.canon}|${e.cve}`)}, want ${e.expected}`);
      }
    }

    // Verify Blood built-in default_db (no feed) ALSO gets Git 2.44.1 / OpenSSL 1.1.1 / Firefox ESR right!
    const builtinCases = [
      ["git", "2.44.1", "windows_app", "CVE-2024-32002", false],
      ["git", "2.44.0", "windows_app", "CVE-2024-32002", true],
      ["openssl", "1.1.1", "system", "CVE-2022-3602", false],
      ["openssl", "3.0.6", "system", "CVE-2022-3602", true],
      ["firefox-esr", "128.3.1", "windows_app", "CVE-2024-9680", false],
      ["firefox-esr", "128.2.0", "windows_app", "CVE-2024-9680", true],
    ];
    for (const [name, ver, eco, cve, want] of builtinCases) {
      fs.writeFileSync(itemsPath, `${name}|${ver}|${eco}\n`, "utf8");
      const bAudit = spawnSync(harness, ["audit-items", "--items", itemsPath, "--json"], { cwd: ROOT, encoding: "utf8" });
      assert.equal(bAudit.status, 0, bAudit.stdout + bAudit.stderr);
      const bJson = JSON.parse(bAudit.stdout);
      const got = (bJson.vulnerabilities || bJson.findings || []).some((f) => f.cve === cve);
      assert.equal(got, want, `Blood built-in default_db mismatch for ${name} ${ver} (${cve}): got ${got}, want ${want}`);
    }

    // Verify V1 (9-column) legacy feed remains readable by Blood.
    const liveFeedPath = path.join(ROOT, "tests", "fixtures", "live-feed-2026123119.btfeed");
    const livePub = fs.readFileSync(path.join(ROOT, "tests", "fixtures", "live-feed-2026123119.btfeed.pub"), "utf8").trim();
    const v1Res = spawnSync(cli, ["feed", "verify", liveFeedPath, "--pubkey", livePub, "--state-file", path.join(tmpDir, "v1.state"), "--json"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(v1Res.status, 0, `V1 feed must remain readable: ${v1Res.stdout}${v1Res.stderr}`);
    assert.equal(JSON.parse(v1Res.stdout).format_version, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR5-R2-4: CIRCL history reads ALL pages (no 10-page cap), reports totals/drops per app, and fails closed on missing records", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-r2-4-"));
  try {
    const pagesSeen = [];
    const totalCount = 1150;
    const makeMock = (dropPage = -1) => async (url) => {
      const u = String(url);
      if (u.includes("known_exploited_vulnerabilities.json")) return new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
      if (u.includes("deltaLog.json")) return new Response(JSON.stringify([]), { status: 200 });
      if (u.includes("/advisories")) return new Response(JSON.stringify([]), { status: 200 });
      if (u.includes("tweetfeed")) return new Response(JSON.stringify([]), { status: 200 });
      if (u.includes("vulnerability.circl.lu/api/vulnerability/search/google/chrome")) {
        const page = Number(new URL(u).searchParams.get("page") || "1");
        pagesSeen.push(page);
        if (page === dropPage) {
          return new Response(JSON.stringify({ results: { fkie_nvd: [] }, total_count: totalCount, page_size: 100, page }), { status: 200 });
        }
        const n = page === 12 ? 50 : 100;
        const recs = Array.from({ length: n }, (_, i) => [
          `CVE-2025-${10000 + page * 100 + i}`,
          {
            id: `CVE-2025-${10000 + page * 100 + i}`,
            vulnStatus: "Analyzed",
            descriptions: [{ lang: "en", value: "Chrome test" }],
            configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", versionEndExcluding: "130.0.0.1" }] }] }],
          },
        ]);
        return new Response(JSON.stringify({ results: { fkie_nvd: recs }, total_count: totalCount, page_size: 100, page }), { status: 200 });
      }
      if (u.includes("vulnerability.circl.lu")) {
        return new Response(JSON.stringify({ results: {}, total_count: 0, page_size: 100, page: 1 }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };

    const meta = await feedMod.runLiveAggregation({
      offline: false,
      refreshApps: true,
      out: path.join(tmpDir, "all.payload.txt"),
      meta: path.join(tmpDir, "all.meta.json"),
      fetchImpl: makeMock(-1),
    });
    assert.equal(Math.max(...pagesSeen), 12, `Must read all 12 pages, stopped at ${Math.max(...pagesSeen)}`);
    const st = meta.app_history_stats?.chrome;
    assert.ok(st, "meta.app_history_stats.chrome missing");
    assert.equal(st.source_total, 1150);
    assert.equal(st.records_read, 1150);
    assert.ok(st.entries_kept >= 1150, `Expected >=1150 kept, got ${st.entries_kept}`);
    assert.equal(typeof st.drop_explanation, "string");

    // Missing records (records_read < source_total) must fail closed!
    pagesSeen.length = 0;
    await assert.rejects(
      () => feedMod.runLiveAggregation({
        offline: false,
        refreshApps: true,
        out: path.join(tmpDir, "gap.payload.txt"),
        fetchImpl: makeMock(5),
      }),
      /missing|incomplete|Refusing to publish/i
    );

    // Explicit cap smaller than totalPages must fail closed instead of silently truncating!
    await assert.rejects(
      () => feedMod.runLiveAggregation({
        offline: false,
        refreshApps: true,
        maxAppPages: 10,
        out: path.join(tmpDir, "cap.payload.txt"),
        fetchImpl: makeMock(-1),
      }),
      /truncated|exceeds|Refusing to publish/i
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR5-R2-5: intel-feed.yml saves gh api -i reply to a file (no head -n 1 pipe / SIGPIPE 141)", () => {
  const wf = fs.readFileSync(path.join(ROOT, ".github", "workflows", "intel-feed.yml"), "utf8");
  assert.equal(/gh api -i[^|\n]*\|\s*head\b/.test(wf), false, "intel-feed.yml must NOT pipe gh api -i into head (causes SIGPIPE 141)");
  assert.match(wf, /gh api -i[^>]*>"\$API_RESP"/, "intel-feed.yml must redirect gh api -i reply to $API_RESP file first");
  assert.match(wf, /awk\s+'NR==1\s*\{print \$2;\s*exit\}'\s+"\$API_RESP"/, "intel-feed.yml must parse HTTP status from $API_RESP file");

  // Run the file-first pattern 25 times under bash pipefail with a 200KB reply (never SIGPIPE 141).
  const bashExe = process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "bash";
  if (fs.existsSync(bashExe) || process.platform !== "win32") {
    const script = `
set -euo pipefail
for i in $(seq 1 25); do
  API_RESP=$(mktemp)
  { printf 'HTTP/2.0 200 OK\\r\\n'; printf 'X-Pad: %0.sA' $(seq 1 5000); printf '\\r\\n\\r\\n{}'; } > "$API_RESP"
  ST=$(awk 'NR==1 {print $2; exit}' "$API_RESP")
  rm -f "$API_RESP"
  test "$ST" = "200"
done
echo OK_25
`;
    const r = spawnSync(bashExe, ["-c", script], { encoding: "utf8" });
    assert.equal(r.status, 0, `File-first status check failed (rc=${r.status}): ${r.stderr}`);
    assert.match(r.stdout, /OK_25/);
  }
});

test("PR5-R2-6: help text and README include missing quarantine restore / ui / feed sync flags and 30s/45s feed sync timeout", () => {
  const { cli } = getBins();
  const hRes = spawnSync(cli, ["help"], { cwd: ROOT, encoding: "utf8" });
  assert.equal(hRes.status, 0);
  const help = hRes.stdout;
  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  const security = fs.readFileSync(path.join(ROOT, "SECURITY.md"), "utf8");
  const arch = fs.readFileSync(path.join(ROOT, "docs", "ARCHITECTURE.md"), "utf8");

  for (const [label, pat] of [
    ["ui --vault", /bloodtest(?:\.exe)? ui[^\n]*--vault/],
    ["quarantine restore --all", /quarantine restore[^\n]*--all/],
    ["quarantine restore --to-dir", /quarantine restore[^\n]*--to-dir/],
    ["quarantine restore --overwrite", /quarantine restore[^\n]*--overwrite/],
    ["quarantine restore --json", /quarantine restore[^\n]*--json/],
    ["feed sync --json", /feed sync[^\n]*--json/],
  ]) {
    assert.match(help, pat, `bloodtest help missing ${label}`);
    assert.match(readme, pat, `README.md missing ${label}`);
  }
  assert.match(readme, /30-second|30 s/, "README.md must document 30s curl timeout for feed sync");
  assert.match(readme, /45-second|45 s/, "README.md must document 45s outer timeout for feed sync");
  assert.match(security, /30-second|30 s/, "SECURITY.md must document 30s feed sync timeout");
  assert.match(security, /FEED_DOWNLOAD_TIMEOUT_NS/, "SECURITY.md must name FEED_DOWNLOAD_TIMEOUT_NS");
  assert.equal(security.includes("FEED_SYNC_TIMEOUT_NS"), false, "SECURITY.md must not reference wrong name FEED_SYNC_TIMEOUT_NS");
  assert.match(readme, /FEED_DOWNLOAD_TIMEOUT_NS/, "README.md must name FEED_DOWNLOAD_TIMEOUT_NS");
  assert.equal(readme.includes("FEED_SYNC_TIMEOUT_NS"), false, "README.md must not reference wrong name FEED_SYNC_TIMEOUT_NS");
  assert.match(arch, /30\s*s/, "docs/ARCHITECTURE.md must document 30 s feed sync timeout");
});

// =====================================================================
// PR #5 Round 3 Review Fixes (Items 1–5) — Failing Tests First
// =====================================================================

function loadOfficialBundle(cveId) {
  return JSON.parse(
    fs.readFileSync(path.join(ROOT, "tests", "fixtures", "official-cves", `${cveId}.json`), "utf8")
  );
}

function anyRowMatches(rows, cveId, product, version) {
  return rows.some(
    (r) =>
      r.cve_id === cveId &&
      r.product === product &&
      feedMod.isVersionInRange(version, r.start_version, r.start_rule, r.target_version, r.version_rule)
  );
}

test("PR5-R3-1: per-source merge keeps NVD ranges on routine CVE.org update, keeps old ranges on unusable fresh record, and still replaces lower corrected version", () => {
  const f7965 = loadOfficialBundle("CVE-2024-7965");
  const f4671 = loadOfficialBundle("CVE-2024-4671");
  const f32004 = loadOfficialBundle("CVE-2024-32004");
  const f11477 = loadOfficialBundle("CVE-2024-11477");

  // Initial full build: NVD + CVE.org
  const initialFresh = [
    ...feedMod.parseNvd2Record(f7965.nvd),
    ...feedMod.parseCve5Record(f7965.cve5),
    ...feedMod.parseNvd2Record(f4671.nvd),
    ...feedMod.parseCve5Record(f4671.cve5),
    ...feedMod.parseNvd2Record(f32004.nvd),
    ...feedMod.parseCve5Record(f32004.cve5),
  ];
  const fullMerged = feedMod.mergeAdvisoriesWithMemory([], initialFresh);
  assert.ok(fullMerged.advisories.length > 0, "Expected non-empty initial merged feed");
  assert.equal(anyRowMatches(fullMerged.advisories, "CVE-2024-7965", "chrome", "127.0.6533.120"), true);
  assert.equal(anyRowMatches(fullMerged.advisories, "CVE-2024-4671", "chrome", "124.0.6367.78"), true);
  assert.equal(anyRowMatches(fullMerged.advisories, "CVE-2024-32004", "git", "2.43.0"), true);
  // Every emitted row must record source attribution.
  assert.ok(
    fullMerged.advisories.every((r) => typeof r.sources === "string" && r.sources.length > 0),
    `Expected non-empty source attribution on every merged advisory row; got ${JSON.stringify(fullMerged.advisories[0])}`
  );

  // Routine update containing ONLY CVE.org records (no NVD)
  const routineUpdate = [
    ...feedMod.parseCve5Record(f7965.cve5),
    ...feedMod.parseCve5Record(f4671.cve5),
    ...feedMod.parseCve5Record(f32004.cve5),
  ];
  const afterRoutine = feedMod.mergeAdvisoriesWithMemory(fullMerged.advisories, routineUpdate);
  assert.equal(
    anyRowMatches(afterRoutine.advisories, "CVE-2024-7965", "chrome", "127.0.6533.120"),
    true,
    "Routine CVE.org update must NOT remove NVD range for Chrome 127.0.6533.120 / CVE-2024-7965"
  );
  assert.equal(
    anyRowMatches(afterRoutine.advisories, "CVE-2024-4671", "chrome", "124.0.6367.78"),
    true,
    "Routine CVE.org update must NOT remove NVD range for Chrome 124.0.6367.78 / CVE-2024-4671"
  );
  assert.equal(
    anyRowMatches(afterRoutine.advisories, "CVE-2024-32004", "git", "2.43.0"),
    true,
    "Routine CVE.org update must NOT remove NVD range for Git 2.43.0 / CVE-2024-32004"
  );
  // NVD source tag must still be preserved on NVD rows.
  assert.ok(
    afterRoutine.advisories.some((r) => r.cve_id === "CVE-2024-7965" && r.product === "chrome" && String(r.sources || "").includes("nvd")),
    "Expected NVD source tag preserved after routine CVE.org-only update"
  );

  // Unusable fresh record (0 usable ranges) must keep prior ranges and report count in metadata.
  const unusableRec = {
    cveMetadata: { cveId: "CVE-2024-7965", state: "PUBLISHED" },
    containers: { cna: { affected: [{ vendor: "Google", product: "Chrome", versions: [{ version: "unspecified", status: "affected" }] }], descriptions: [{ lang: "en", value: "Test" }] } },
  };
  assert.equal(feedMod.parseCve5Record(unusableRec).length, 0);
  const afterUnusable = feedMod.mergeAdvisoriesWithMemory(afterRoutine.advisories, [], new Set(), undefined, {
    unusableFreshRecords: ["CVE-2024-7965"],
  });
  assert.equal(anyRowMatches(afterUnusable.advisories, "CVE-2024-7965", "chrome", "127.0.6533.120"), true);
  assert.equal(afterUnusable.unusable_fresh_records, 1, "Expected unusable_fresh_records=1");

  // Corrected lower version (7-Zip 24.07) must STILL replace older wrong 24.9.0 (both legacy and same-source).
  const wrongLegacy = [{
    cve_id: "CVE-2024-11477", product: "7-zip", ecosystem: "windows_app",
    start_version: "*", start_rule: "any", target_version: "24.9.0", fixed_before: "24.9.0",
    version_rule: "lt", cvss_x10: 78, cisa_kev: false, severity: "high",
    summary: "Old wrong 7-Zip fixed version", fix_hint: "Upgrade", sources: "legacy",
  }];
  const fresh11477 = feedMod.parseCve5Record(f11477.cve5);
  const fixedLegacy = feedMod.mergeAdvisoriesWithMemory(wrongLegacy, fresh11477);
  assert.equal(anyRowMatches(fixedLegacy.advisories, "CVE-2024-11477", "7-zip", "24.07"), false, "24.07 must NOT be flagged after lower corrected fix replaces legacy 24.9.0");
  assert.equal(anyRowMatches(fixedLegacy.advisories, "CVE-2024-11477", "7-zip", "24.06"), true, "24.06 must be flagged for CVE-2024-11477");

  const wrongSameSource = [{ ...wrongLegacy[0], sources: "cve5" }];
  const fixedSameSource = feedMod.mergeAdvisoriesWithMemory(wrongSameSource, fresh11477);
  assert.equal(anyRowMatches(fixedSameSource.advisories, "CVE-2024-11477", "7-zip", "24.07"), false, "24.07 must NOT be flagged after same-source lower fix replaces 24.9.0");
});

test("PR5-R3-2: Chrome version==lessThan parses as before-X and zero-match empty ranges are never stored and counted", () => {
  const f153096 = loadOfficialBundle("CVE-2026-153096");
  const rows = feedMod.parseCve5Record(f153096.cve5);
  assert.ok(rows.length >= 1, `Expected Chrome CVE-2026-153096 to produce >=1 usable range, got ${JSON.stringify(rows)}`);
  const r = rows.find((x) => x.product === "chrome");
  assert.ok(r, "Expected chrome row for CVE-2026-153096");
  assert.equal(r.start_rule, "any", `Expected Chrome version==lessThan to parse as start_rule=any, got ${JSON.stringify(r)}`);
  assert.equal(r.start_version, "*", `Expected start_version='*', got ${JSON.stringify(r)}`);
  assert.equal(r.target_version, "159.0.8154.107");
  assert.equal(r.version_rule, "lt");
  assert.equal(anyRowMatches(rows, "CVE-2026-153096", "chrome", "159.0.8154.106"), true);
  assert.equal(anyRowMatches(rows, "CVE-2026-153096", "chrome", "159.0.8154.107"), false);

  // Impossible/empty ranges from non-Chrome CVE.org & NVD records must be dropped and counted.
  assert.equal(typeof feedMod.isEmptyRange, "function", "Expected exported isEmptyRange helper");
  assert.equal(feedMod.isEmptyRange("2.44.3", "gte", "2.44.3", "lt"), true);
  assert.equal(feedMod.isEmptyRange("2.0.0", "gt", "2.0.0", "lte"), true);
  assert.equal(feedMod.isEmptyRange("3.0.0", "gte", "2.0.0", "lt"), true);
  assert.equal(feedMod.isEmptyRange("2.44.3", "gte", "2.44.3", "lte"), false);
  assert.equal(feedMod.isEmptyRange("*", "any", "159.0.8154.107", "lt"), false);

  const f52006 = loadOfficialBundle("CVE-2024-52006");
  const nvd52006 = feedMod.parseNvd2Record(f52006.nvd);
  // NVD CVE-2024-52006 has si=2.44.3, ee=2.44.3 (empty range!) — must never appear.
  assert.equal(
    nvd52006.some((x) => feedMod.isEmptyRange(x.start_version, x.start_rule, x.target_version, x.version_rule)),
    false,
    `Empty range leaked from parseNvd2Record(CVE-2024-52006): ${JSON.stringify(nvd52006)}`
  );

  const mergedEmpty = feedMod.mergeAdvisoriesWithMemory([], [
    {
      cve_id: "CVE-2025-99901", product: "git", ecosystem: "windows_app",
      start_version: "2.44.3", start_rule: "gte", target_version: "2.44.3", fixed_before: "2.44.3",
      version_rule: "lt", cvss_x10: 70, cisa_kev: false, severity: "high",
      summary: "Impossible empty range", fix_hint: "Upgrade", source: "nvd",
    },
  ]);
  assert.equal(mergedEmpty.advisories.length, 0, "Empty range must never be stored");
  assert.equal(mergedEmpty.empty_ranges_dropped, 1, "Expected empty_ranges_dropped=1");
});

test("PR5-R3-3: parseCve5Record parses text version ranges (<, <=, >= .. <) from saved CVE-2024-32002, CVE-2024-32004, and CVE-2024-52006", () => {
  const f32002 = loadOfficialBundle("CVE-2024-32002");
  const f32004 = loadOfficialBundle("CVE-2024-32004");
  const f52006 = loadOfficialBundle("CVE-2024-52006");

  const r32002 = feedMod.parseCve5Record(f32002.cve5);
  const r32004 = feedMod.parseCve5Record(f32004.cve5);
  const r52006 = feedMod.parseCve5Record(f52006.cve5);

  // CVE-2024-32002: < 2.39.4, >= 2.43.0 < 2.43.4, = 2.45.0
  assert.ok(r32002.length >= 6, `Expected >=6 ranges for CVE-2024-32002 CVE5, got ${r32002.length}`);
  assert.equal(anyRowMatches(r32002, "CVE-2024-32002", "git", "2.39.3"), true);
  assert.equal(anyRowMatches(r32002, "CVE-2024-32002", "git", "2.39.4"), false);
  assert.equal(anyRowMatches(r32002, "CVE-2024-32002", "git", "2.43.3"), true);
  assert.equal(anyRowMatches(r32002, "CVE-2024-32002", "git", "2.43.4"), false);
  assert.equal(anyRowMatches(r32002, "CVE-2024-32002", "git", "2.45.0"), true);
  assert.equal(anyRowMatches(r32002, "CVE-2024-32002", "git", "2.45.1"), false);

  // CVE-2024-32004: >= 2.43.0 < 2.43.4, < 2.39.4, = 2.44.0
  assert.ok(r32004.length >= 6, `Expected >=6 ranges for CVE-2024-32004 CVE5, got ${r32004.length}`);
  assert.equal(anyRowMatches(r32004, "CVE-2024-32004", "git", "2.43.0"), true);
  assert.equal(anyRowMatches(r32004, "CVE-2024-32004", "git", "2.43.4"), false);

  // CVE-2024-52006: <= 2.40.3, >= 2.41.0 <= 2.41.2, >= 2.47.0 < 2.47.2, = 2.48.0
  assert.ok(r52006.length >= 8, `Expected >=8 ranges for CVE-2024-52006 CVE5, got ${r52006.length}`);
  assert.equal(anyRowMatches(r52006, "CVE-2024-52006", "git", "2.40.3"), true);
  assert.equal(anyRowMatches(r52006, "CVE-2024-52006", "git", "2.40.4"), false);
  assert.equal(anyRowMatches(r52006, "CVE-2024-52006", "git", "2.41.2"), true);
  assert.equal(anyRowMatches(r52006, "CVE-2024-52006", "git", "2.41.3"), false);
  assert.equal(anyRowMatches(r52006, "CVE-2024-52006", "git", "2.47.1"), true);
  assert.equal(anyRowMatches(r52006, "CVE-2024-52006", "git", "2.47.2"), false);
  assert.equal(anyRowMatches(r52006, "CVE-2024-52006", "git", "2.48.0"), true);
  assert.equal(anyRowMatches(r52006, "CVE-2024-52006", "git", "2.48.1"), false);
});

test("PR5-R3-4: Firefox ESR CVE-2024-9680 prefers NVD bounded ranges in merged feed, splits CVE.org-only branches, and reports unclear branches without guessing", () => {
  const { feedbuild, harness } = getBins();
  const f9680 = loadOfficialBundle("CVE-2024-9680");

  // 1) Final merged feed (NVD + CVE.org) — check both JS AND Blood audit engine via harness.
  const mergedBoth = feedMod.mergeAdvisoriesWithMemory([], [
    ...feedMod.parseNvd2Record(f9680.nvd),
    ...feedMod.parseCve5Record(f9680.cve5),
  ]);
  const esrRows = mergedBoth.advisories.filter((r) => r.cve_id === "CVE-2024-9680" && r.product === "firefox-esr");
  assert.equal(anyRowMatches(esrRows, "CVE-2024-9680", "firefox-esr", "115.16.0"), true, `115.16.0 must be flagged: ${JSON.stringify(esrRows)}`);
  assert.equal(anyRowMatches(esrRows, "CVE-2024-9680", "firefox-esr", "115.16.1"), false, `Patched 115.16.1 MUST NOT be flagged: ${JSON.stringify(esrRows)}`);
  assert.equal(anyRowMatches(esrRows, "CVE-2024-9680", "firefox-esr", "128.3.0"), true, `128.3.0 must be flagged: ${JSON.stringify(esrRows)}`);
  assert.equal(anyRowMatches(esrRows, "CVE-2024-9680", "firefox-esr", "128.3.1"), false, `Patched 128.3.1 MUST NOT be flagged: ${JSON.stringify(esrRows)}`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-r3-4-"));
  try {
    const payload = feedMod.renderBtfeedPayload({ advisories: mergedBoth.advisories });
    const bundle = signBundleWithFeedbuild(feedbuild, tmpDir, {
      name: "r3-9680",
      payload,
      version: 2027010101,
      created: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      seedHex: "44".repeat(32),
    });
    const itemsPath = path.join(tmpDir, "items.txt");
    for (const [ver, expectHit] of [["115.16.0", true], ["115.16.1", false], ["128.3.0", true], ["128.3.1", false]]) {
      fs.writeFileSync(itemsPath, `Mozilla Firefox ESR (x64 en-US)|${ver}|windows_app\n`, "utf8");
      const r = spawnSync(harness, ["audit-items", "--items", itemsPath, "--feed", bundle.feedPath, "--pubkey", bundle.pubkey, "--json"], {
        cwd: ROOT, encoding: "utf8",
      });
      assert.equal(r.status, 0, r.stdout + r.stderr);
      const hit = (JSON.parse(r.stdout).vulnerabilities || []).some((v) => v.cve === "CVE-2024-9680");
      assert.equal(hit, expectHit, `audit-items Firefox ESR ${ver} expected hit=${expectHit}, got ${hit}: ${r.stdout}`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 2) CVE.org-only (< 115.16.1 and < 128.3.1): distinct major branches -> separated without flagging 115.16.1.
  const cve5Only = feedMod.mergeAdvisoriesWithMemory([], feedMod.parseCve5Record(f9680.cve5));
  const esrCve5 = cve5Only.advisories.filter((r) => r.cve_id === "CVE-2024-9680" && r.product === "firefox-esr");
  assert.equal(anyRowMatches(esrCve5, "CVE-2024-9680", "firefox-esr", "115.16.0"), true);
  assert.equal(anyRowMatches(esrCve5, "CVE-2024-9680", "firefox-esr", "115.16.1"), false, `CVE.org-only 115.16.1 MUST NOT be flagged: ${JSON.stringify(esrCve5)}`);
  assert.equal(anyRowMatches(esrCve5, "CVE-2024-9680", "firefox-esr", "128.3.0"), true);
  assert.equal(anyRowMatches(esrCve5, "CVE-2024-9680", "firefox-esr", "128.3.1"), false);

  // 3) Unclear multi-branch CVE.org input (same major.minor): do NOT guess, report in metadata.
  const unclear = feedMod.mergeAdvisoriesWithMemory([], [
    { cve_id: "CVE-2025-88801", product: "firefox-esr", ecosystem: "windows_app", start_version: "*", start_rule: "any", target_version: "128.3.1", fixed_before: "128.3.1", version_rule: "lt", cvss_x10: 80, cisa_kev: false, severity: "high", summary: "unclear A", fix_hint: "Upgrade", source: "cve5" },
    { cve_id: "CVE-2025-88801", product: "firefox-esr", ecosystem: "windows_app", start_version: "*", start_rule: "any", target_version: "128.3.5", fixed_before: "128.3.5", version_rule: "lt", cvss_x10: 80, cisa_kev: false, severity: "high", summary: "unclear B", fix_hint: "Upgrade", source: "cve5" },
  ]);
  assert.equal(unclear.unclear_multi_branch_cves, 1, `Expected unclear_multi_branch_cves=1, got ${JSON.stringify(unclear)}`);

  // 4) Equivalent unbounded targets ("52.0" vs "52") collapse without unclear warning, AND
  //    Pass 2 is idempotent for mixed-major cve5 + bounded NVD rows (e.g. CVE-2018-6120).
  const equiv = feedMod.mergeAdvisoriesWithMemory([], [
    { cve_id: "CVE-2017-5399", product: "firefox", ecosystem: "windows_app", start_version: "*", start_rule: "any", target_version: "52", fixed_before: "52", version_rule: "lt", cvss_x10: 75, cisa_kev: false, severity: "high", summary: "short", fix_hint: "Upgrade", source: "cve5" },
    { cve_id: "CVE-2017-5399", product: "firefox", ecosystem: "windows_app", start_version: "*", start_rule: "any", target_version: "52.0", fixed_before: "52.0", version_rule: "lt", cvss_x10: 75, cisa_kev: false, severity: "high", summary: "long", fix_hint: "Upgrade", source: "nvd" },
  ]);
  assert.equal(equiv.unclear_multi_branch_cves, 0, `Equivalent 52/52.0 targets must collapse cleanly: ${JSON.stringify(equiv)}`);
  assert.equal(equiv.advisories.length, 1);
  assert.equal(equiv.advisories[0].target_version, "52.0");

  const pass1 = feedMod.mergeAdvisoriesWithMemory([], [
    { cve_id: "CVE-2018-6120", product: "chrome", ecosystem: "windows_app", start_version: "*", start_rule: "any", target_version: "66.0.3359.170", fixed_before: "66.0.3359.170", version_rule: "lt", cvss_x10: 70, cisa_kev: false, severity: "high", summary: "cve5 branch", fix_hint: "Upgrade", source: "cve5" },
    { cve_id: "CVE-2018-6120", product: "chrome", ecosystem: "windows_app", start_version: "67.0", start_rule: "gte", target_version: "67.0.3396.62", fixed_before: "67.0.3396.62", version_rule: "lt", cvss_x10: 88, cisa_kev: false, severity: "high", summary: "nvd branch", fix_hint: "Upgrade", source: "nvd" },
  ]);
  const pass2 = feedMod.mergeAdvisoriesWithMemory(pass1.advisories, []);
  assert.equal(pass1.advisories.length, 2, `Expected both distinct major branches kept on pass 1: ${JSON.stringify(pass1.advisories)}`);
  assert.equal(pass2.advisories.length, 2, `Pass 2 must be idempotent and keep both major branches: ${JSON.stringify(pass2.advisories)}`);
});

test("PR5-R3-5: exact-version pruning never merges disjoint versions, gzip .btfeed.gz enforces unpacked size limit & signature before use, and old feeds remain readable", () => {
  const { cli, feedbuild, harness } = getBins();
  assert.equal(typeof feedMod.pruneCoveredExactRows, "function", "Expected exported pruneCoveredExactRows helper");

  const pruned = feedMod.pruneCoveredExactRows([
    // Range covering 1.0.2 and 1.0.4
    { cve_id: "CVE-2025-77701", product: "git", ecosystem: "windows_app", start_version: "1.0.0", start_rule: "gte", target_version: "1.0.5", fixed_before: "1.0.5", version_rule: "lt", cvss_x10: 70, cisa_kev: false, severity: "high", summary: "range", fix_hint: "Upgrade", sources: "nvd" },
    // Covered exact row -> must be removed
    { cve_id: "CVE-2025-77701", product: "git", ecosystem: "windows_app", start_version: "1.0.2", start_rule: "gte", target_version: "1.0.2", fixed_before: "1.0.2", version_rule: "lte", cvss_x10: 70, cisa_kev: true, severity: "high", summary: "exact covered", fix_hint: "Upgrade", sources: "nvd" },
    // Disjoint exact rows -> must NEVER be merged into a range covering 2.0.2
    { cve_id: "CVE-2025-77702", product: "git", ecosystem: "windows_app", start_version: "2.0.1", start_rule: "gte", target_version: "2.0.1", fixed_before: "2.0.1", version_rule: "lte", cvss_x10: 70, cisa_kev: false, severity: "high", summary: "exact A", fix_hint: "Upgrade", sources: "nvd" },
    { cve_id: "CVE-2025-77702", product: "git", ecosystem: "windows_app", start_version: "2.0.3", start_rule: "gte", target_version: "2.0.3", fixed_before: "2.0.3", version_rule: "lte", cvss_x10: 70, cisa_kev: false, severity: "high", summary: "exact B", fix_hint: "Upgrade", sources: "nvd" },
  ]);
  assert.equal(pruned.prunedCount, 1, "Expected exactly 1 covered exact row pruned");
  assert.equal(pruned.advisories.filter((a) => a.cve_id === "CVE-2025-77701").length, 1);
  assert.equal(pruned.advisories.find((a) => a.cve_id === "CVE-2025-77701").cisa_kev, true, "KEV flag must propagate to covering range");
  assert.equal(anyRowMatches(pruned.advisories, "CVE-2025-77702", "git", "2.0.1"), true);
  assert.equal(anyRowMatches(pruned.advisories, "CVE-2025-77702", "git", "2.0.2"), false, "Disjoint exact rows must NOT be merged across 2.0.2");
  assert.equal(anyRowMatches(pruned.advisories, "CVE-2025-77702", "git", "2.0.3"), true);

  // End-to-end .btfeed.gz verification, tamper rejection, bomb rejection, and old V1/V2 readability
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-r3-5-"));
  try {
    const payload = "[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\nCVE-2025-0411|7-zip|windows_app|24.09|70|true|high|7-Zip MotW|Upgrade|lt|*|any|cve5\n";
    const built = signBundleWithFeedbuild(feedbuild, tmpDir, {
      name: "r3-gz",
      payload,
      version: 2027010102,
      created: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      seedHex: "55".repeat(32),
    });
    const gzPath = `${built.feedPath}.gz`;
    fs.writeFileSync(gzPath, zlib.gzipSync(fs.readFileSync(built.feedPath)));

    const vGz = spawnSync(cli, ["feed", "verify", gzPath, "--pubkey", built.pubkey, "--state-file", path.join(tmpDir, "gz.state"), "--json"], {
      cwd: ROOT, encoding: "utf8",
    });
    assert.equal(vGz.status, 0, `feed verify .btfeed.gz failed: ${vGz.stdout}${vGz.stderr}`);
    assert.equal(JSON.parse(vGz.stdout).verified, true);

    const itemsPath = path.join(tmpDir, "gz-items.txt");
    fs.writeFileSync(itemsPath, "7-Zip 23.01 (x64 edition)|23.01|windows_app\n", "utf8");
    const aGz = spawnSync(harness, ["audit-items", "--items", itemsPath, "--feed", gzPath, "--pubkey", built.pubkey, "--json"], {
      cwd: ROOT, encoding: "utf8",
    });
    assert.equal(aGz.status, 0, aGz.stdout + aGz.stderr);
    assert.match(aGz.stdout || "", /CVE-2025-0411/, `audit-items --feed .btfeed.gz failed: ${aGz.stdout}${aGz.stderr}`);

    // Tampered gzip payload must fail signature verification.
    const badText = fs.readFileSync(built.feedPath, "utf8").replace("7-Zip MotW", "TAMPERED!!");
    const badGzPath = path.join(tmpDir, "bad.btfeed.gz");
    fs.writeFileSync(badGzPath, zlib.gzipSync(Buffer.from(badText, "utf8")));
    const vBad = spawnSync(cli, ["feed", "verify", badGzPath, "--pubkey", built.pubkey, "--state-file", path.join(tmpDir, "bad.state"), "--json"], {
      cwd: ROOT, encoding: "utf8",
    });
    assert.equal(vBad.status, 2, `Tampered .btfeed.gz must fail verification: ${vBad.stdout}${vBad.stderr}`);

    // Oversized gzip bomb (> 64 MiB unpacked) must fail closed.
    const bombBuf = Buffer.alloc(65 * 1024 * 1024, 0x41);
    const bombPath = path.join(tmpDir, "bomb.btfeed.gz");
    fs.writeFileSync(bombPath, zlib.gzipSync(bombBuf, { level: 9 }));
    const vBomb = spawnSync(cli, ["feed", "verify", bombPath, "--pubkey", built.pubkey, "--state-file", path.join(tmpDir, "bomb.state"), "--json"], {
      cwd: ROOT, encoding: "utf8",
    });
    assert.equal(vBomb.status, 2, `Oversized .btfeed.gz bomb must fail closed: ${vBomb.stdout}${vBomb.stderr}`);
    assert.match(vBomb.stdout + vBomb.stderr, /too_large|too large|exceed|limit/i);

    // Old uncompressed live V1 feed fixture must still verify cleanly.
    const liveFeed = path.join(ROOT, "tests", "fixtures", "live-feed-2026123119.btfeed");
    const livePub = fs.readFileSync(path.join(ROOT, "tests", "fixtures", "live-feed-2026123119.btfeed.pub"), "utf8").trim();
    const vOld = spawnSync(cli, ["feed", "verify", liveFeed, "--pubkey", livePub, "--state-file", path.join(tmpDir, "old.state"), "--json"], {
      cwd: ROOT, encoding: "utf8",
    });
    assert.equal(vOld.status, 0, `Old uncompressed V1 feed must remain readable: ${vOld.stdout}${vOld.stderr}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =====================================================================
// PR #5 Round 4 Review Fixes (Items 1–3) — Before/After Proof Tests
// =====================================================================

test("PR5-R4-1: reconcileMultiBranchRanges never narrows or drops NVD ranges, splits only firefox-esr without NVD, keeps disagreeing rows, and reverts empty splits", () => {
  // 1) 7-Zip CVE-2026-58052: CVE.org <= 26.01, NVD < 26.03 -> NVD must stay untouched, 26.02 warns, 26.03 safe.
  const f58052 = loadOfficialBundle("CVE-2026-58052");
  const m58052 = feedMod.mergeAdvisoriesWithMemory([], [
    ...feedMod.parseNvd2Record(f58052.nvd),
    ...feedMod.parseCve5Record(f58052.cve5),
  ]);
  const nvd58052 = m58052.advisories.find((r) => r.cve_id === "CVE-2026-58052" && r.product === "7-zip" && r.target_version === "26.03");
  assert.ok(nvd58052, `NVD < 26.03 row for CVE-2026-58052 was dropped: ${JSON.stringify(m58052.advisories)}`);
  assert.equal(nvd58052.start_rule, "any", `NVD < 26.03 row was narrowed: ${JSON.stringify(nvd58052)}`);
  assert.equal(anyRowMatches(m58052.advisories, "CVE-2026-58052", "7-zip", "26.02"), true, "7-Zip 26.02 MUST warn for CVE-2026-58052");
  assert.equal(anyRowMatches(m58052.advisories, "CVE-2026-58052", "7-zip", "26.03"), false, "7-Zip 26.03 must NOT warn for CVE-2026-58052");
  assert.equal(m58052.unclear_multi_branch_cves, 1, `Disagreeing unbounded 7-Zip rows must be counted: ${JSON.stringify(m58052)}`);

  // 2) Adobe Acrobat CVE-2025-64899: CVE.org <= 20.005.30803, NVD < 25.001.20997 + Classic ranges -> NVD stays start_rule=any.
  const f64899 = loadOfficialBundle("CVE-2025-64899");
  const m64899 = feedMod.mergeAdvisoriesWithMemory([], [
    ...feedMod.parseNvd2Record(f64899.nvd),
    ...feedMod.parseNvd2Record(f64899.nvd, "adobe-acrobat"),
    ...feedMod.parseCve5Record(f64899.cve5),
  ]);
  const nvd64899 = m64899.advisories.find((r) => r.cve_id === "CVE-2025-64899" && r.product === "adobe-acrobat" && r.target_version === "25.001.20997");
  assert.ok(nvd64899, `NVD < 25.001.20997 row missing: ${JSON.stringify(m64899.advisories)}`);
  assert.equal(nvd64899.start_rule, "any", `NVD < 25.001.20997 MUST NOT be narrowed to 25.0: ${JSON.stringify(nvd64899)}`);
  assert.equal(anyRowMatches(m64899.advisories, "CVE-2025-64899", "adobe-acrobat", "24.002.20991"), true, "Acrobat Reader DC 24.002.20991 MUST warn for CVE-2025-64899");
  assert.equal(anyRowMatches(m64899.advisories, "CVE-2025-64899", "adobe-acrobat", "23.008.20470"), true, "Acrobat 23.008.20470 MUST warn for CVE-2025-64899");

  // 3) Regular firefox (non-ESR) with two unbounded rows keeps both untouched and counts unclear.
  const ffMerge = feedMod.mergeAdvisoriesWithMemory([], [
    { cve_id: "CVE-2017-50001", product: "firefox", ecosystem: "windows_app", start_version: "*", start_rule: "any", target_version: "52.0.3", fixed_before: "52.0.3", version_rule: "lt", cvss_x10: 75, cisa_kev: false, severity: "high", summary: "ff52", fix_hint: "Upgrade", source: "cve5" },
    { cve_id: "CVE-2017-50001", product: "firefox", ecosystem: "windows_app", start_version: "*", start_rule: "any", target_version: "53.0", fixed_before: "53.0", version_rule: "lt", cvss_x10: 75, cisa_kev: false, severity: "high", summary: "ff53", fix_hint: "Upgrade", source: "nvd" },
  ]);
  assert.equal(ffMerge.advisories.length, 2, `Both firefox rows must be kept: ${JSON.stringify(ffMerge.advisories)}`);
  assert.ok(ffMerge.advisories.every((r) => r.start_rule === "any"), `Neither firefox row may be narrowed: ${JSON.stringify(ffMerge.advisories)}`);
  assert.equal(anyRowMatches(ffMerge.advisories, "CVE-2017-50001", "firefox", "52.0.2"), true);
  assert.equal(ffMerge.unclear_multi_branch_cves, 1);

  // 4) Firefox ESR CVE-2024-9680 still warns on 115.16.0/128.3.0 and NOT on 115.16.1/128.3.1 (both merged and CVE.org-only).
  const f9680 = loadOfficialBundle("CVE-2024-9680");
  for (const [label, rows] of [
    ["merged", [...feedMod.parseNvd2Record(f9680.nvd), ...feedMod.parseCve5Record(f9680.cve5)]],
    ["cve5-only", feedMod.parseCve5Record(f9680.cve5)],
  ]) {
    const m = feedMod.mergeAdvisoriesWithMemory([], rows);
    assert.equal(anyRowMatches(m.advisories, "CVE-2024-9680", "firefox-esr", "115.16.0"), true, `${label}: 115.16.0 must warn`);
    assert.equal(anyRowMatches(m.advisories, "CVE-2024-9680", "firefox-esr", "115.16.1"), false, `${label}: 115.16.1 must NOT warn`);
    assert.equal(anyRowMatches(m.advisories, "CVE-2024-9680", "firefox-esr", "128.3.0"), true, `${label}: 128.3.0 must warn`);
    assert.equal(anyRowMatches(m.advisories, "CVE-2024-9680", "firefox-esr", "128.3.1"), false, `${label}: 128.3.1 must NOT warn`);
  }

  // 5) Firefox ESR when NVD has an unbounded row must NOT narrow or remove the NVD row.
  const esrNvd = feedMod.mergeAdvisoriesWithMemory([], [
    { cve_id: "CVE-2025-99002", product: "firefox-esr", ecosystem: "windows_app", start_version: "*", start_rule: "any", target_version: "115.16.1", fixed_before: "115.16.1", version_rule: "lt", cvss_x10: 80, cisa_kev: false, severity: "high", summary: "esr cve5", fix_hint: "Upgrade", source: "cve5" },
    { cve_id: "CVE-2025-99002", product: "firefox-esr", ecosystem: "windows_app", start_version: "*", start_rule: "any", target_version: "128.3.1", fixed_before: "128.3.1", version_rule: "lt", cvss_x10: 80, cisa_kev: false, severity: "high", summary: "esr nvd", fix_hint: "Upgrade", source: "nvd" },
  ]);
  const esrNvdRow = esrNvd.advisories.find((r) => r.target_version === "128.3.1");
  assert.ok(esrNvdRow, "ESR NVD row must stay present");
  assert.equal(esrNvdRow.start_rule, "any", `ESR NVD row must NOT be narrowed when NVD is present: ${JSON.stringify(esrNvdRow)}`);

  // 6) Safeguard (1d): if a firefox-esr CVE.org-only split would synthesize an empty range
  //    (e.g. < 26.01 and < 26.03 -> >= 26.3.0 && < 26.03 is empty!), keep original row and count reconcile_empty_reverted.
  const emptySplit = feedMod.mergeAdvisoriesWithMemory([], [
    { cve_id: "CVE-2026-99003", product: "firefox-esr", ecosystem: "windows_app", start_version: "*", start_rule: "any", target_version: "26.01", fixed_before: "26.01", version_rule: "lt", cvss_x10: 70, cisa_kev: false, severity: "high", summary: "a", fix_hint: "Upgrade", source: "cve5" },
    { cve_id: "CVE-2026-99003", product: "firefox-esr", ecosystem: "windows_app", start_version: "*", start_rule: "any", target_version: "26.03", fixed_before: "26.03", version_rule: "lt", cvss_x10: 70, cisa_kev: false, severity: "high", summary: "b", fix_hint: "Upgrade", source: "cve5" },
  ]);
  assert.equal(emptySplit.reconcile_empty_reverted, 1, `Expected reconcile_empty_reverted=1, got ${JSON.stringify(emptySplit)}`);
  assert.equal(emptySplit.advisories.length, 2, `Original row must be kept instead of dropped: ${JSON.stringify(emptySplit.advisories)}`);
  assert.equal(anyRowMatches(emptySplit.advisories, "CVE-2026-99003", "firefox-esr", "26.02"), true);
});

test("PR5-R4-2: well-formed unknown column-13 source tags are accepted as 'unknown' while damaged column 13 fails closed", () => {
  const { cli, feedbuild } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-pr5-r4-2-"));
  try {
    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const makeAndVerify = (name, col13) => {
      const payload = `[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\nCVE-2025-0411|7-zip|windows_app|24.09|70|true|high|7-Zip MotW|Upgrade|lt|*|any|${col13}\n`;
      const built = signBundleWithFeedbuild(feedbuild, tmpDir, {
        name,
        payload,
        version: 2027010120,
        created: nowIso,
        seedHex: "66".repeat(32),
      });
      const r = spawnSync(cli, ["feed", "verify", built.feedPath, "--pubkey", built.pubkey, "--state-file", path.join(tmpDir, `${name}.state`), "--json"], {
        cwd: ROOT, encoding: "utf8",
      });
      return { built, r };
    };

    // Well-formed unknown source tags must be accepted by BOTH Blood CLI and JS parser.
    for (const [name, col13, expectedJs] of [
      ["unk-single", "future_source_2027", "unknown"],
      ["unk-mixed", "nvd,vendor_advisory_v2", "nvd,unknown"],
    ]) {
      const { built, r } = makeAndVerify(name, col13);
      assert.equal(r.status, 0, `Well-formed unknown source tag '${col13}' must verify (exit 0): ${r.stdout}${r.stderr}`);
      const parsed = feedMod.verifyAndParseBtfeed(fs.readFileSync(built.feedPath), built.pubkey);
      assert.equal(parsed.advisories[0].sources, expectedJs);
    }

    // Damaged column 13 must fail closed in BOTH Blood CLI (even with valid Ed25519 signature) and JS parser.
    // Sign the exact canonical message (`bt_intel.canonical_signed_message`), which has NO `pubkey:` line.
    const nodeSignV2 = (col13) => {
      const seed = Buffer.from("66".repeat(32), "hex");
      const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
      const privKey = crypto.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
      const spki = crypto.createPublicKey(privKey).export({ format: "der", type: "spki" });
      const pubHex = spki.subarray(spki.length - 32).toString("hex");
      const payload = `[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\nCVE-2025-0411|7-zip|windows_app|24.09|70|true|high|7-Zip MotW|Upgrade|lt|*|any|${col13}\n`;
      const signingMsg = `BLOODTEST-FEED-V2\nversion:2027010120\ncreated:${nowIso}\n---\n${payload}`;
      const sigHex = crypto.sign(null, Buffer.from(signingMsg, "utf8"), privKey).toString("hex");
      const bundle = `BLOODTEST-FEED-V2\nversion:2027010120\ncreated:${nowIso}\npubkey:${pubHex}\nsig:${sigHex}\n---\n${payload}`;
      return { bundle, pubHex };
    };
    // Control: the same helper with a valid source tag MUST pass both CLI and JS parser.
    {
      const ctrl = nodeSignV2("nvd");
      const ctrlFp = path.join(tmpDir, "ctrl-valid.btfeed");
      fs.writeFileSync(ctrlFp, ctrl.bundle, "utf8");
      const ctrlRun = spawnSync(cli, ["feed", "verify", ctrlFp, "--pubkey", ctrl.pubHex, "--state-file", path.join(tmpDir, "ctrl-valid.state"), "--json"], {
        cwd: ROOT, encoding: "utf8",
      });
      assert.equal(ctrlRun.status, 0, `Control valid tag 'nvd' must verify (exit 0): ${ctrlRun.stdout}${ctrlRun.stderr}`);
      const ctrlJson = JSON.parse(ctrlRun.stdout);
      assert.equal(ctrlJson.verified, true, `Expected control JSON verified=true, got: ${ctrlRun.stdout}`);
      const ctrlParsed = feedMod.verifyAndParseBtfeed(Buffer.from(ctrl.bundle, "utf8"), ctrl.pubHex);
      assert.equal(ctrlParsed.advisories[0].sources, "nvd");
    }
    for (const [name, col13] of [
      ["dmg-empty", ""],
      ["dmg-trailing-comma", "nvd,"],
      ["dmg-double-comma", "nvd,,cve5"],
      ["dmg-space-bang", "bad tag!"],
    ]) {
      const { bundle, pubHex } = nodeSignV2(col13);
      const fp = path.join(tmpDir, `${name}.btfeed`);
      fs.writeFileSync(fp, bundle, "utf8");
      const r = spawnSync(cli, ["feed", "verify", fp, "--pubkey", pubHex, "--state-file", path.join(tmpDir, `${name}.state`), "--json"], {
        cwd: ROOT, encoding: "utf8",
      });
      assert.equal(r.status, 2, `Damaged source column '${col13}' must fail closed (exit 2): ${r.stdout}${r.stderr}`);
      assert.match(`${r.stdout}${r.stderr}`, /unsupported_feed_format/i, `Damaged source column '${col13}' must fail with unsupported_feed_format (not invalid_signature): ${r.stdout}${r.stderr}`);
      assert.throws(() => feedMod.verifyAndParseBtfeed(Buffer.from(bundle, "utf8"), pubHex), /Damaged previous V2 feed source column/);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR5-R4-3: zero NVD ranges lost after merge, exact-row pruning, and routine CVE.org-only update (saved official records)", () => {
  assert.equal(typeof feedMod.pickVersionInsideRange, "function", "Expected exported pickVersionInsideRange helper");
  const ids = ["CVE-2026-58052", "CVE-2025-64899", "CVE-2024-9680", "CVE-2024-32004", "CVE-2024-7965"];
  const rawNvd = [];
  const rawCve5 = [];
  for (const id of ids) {
    const b = loadOfficialBundle(id);
    if (b.nvd) {
      rawNvd.push(...feedMod.parseNvd2Record(b.nvd));
      if (id === "CVE-2025-64899") rawNvd.push(...feedMod.parseNvd2Record(b.nvd, "adobe-acrobat"));
    }
    if (b.cve5) rawCve5.push(...feedMod.parseCve5Record(b.cve5));
  }
  assert.ok(rawNvd.length >= 10, `Expected >=10 NVD ranges from saved records, got ${rawNvd.length}`);

  const mergedFull = feedMod.mergeAdvisoriesWithMemory([], [...rawNvd, ...rawCve5]);
  const mergedRoutine = feedMod.mergeAdvisoriesWithMemory(mergedFull.advisories, rawCve5);

  const lostFull = [];
  const lostRoutine = [];
  for (const nr of rawNvd) {
    const probe = feedMod.pickVersionInsideRange(nr);
    assert.ok(probe, `pickVersionInsideRange returned null for ${JSON.stringify(nr)}`);
    assert.equal(
      feedMod.isVersionInRange(probe, nr.start_version, nr.start_rule, nr.target_version, nr.version_rule),
      true,
      `Picked probe ${probe} is not inside its own NVD range ${JSON.stringify(nr)}`
    );
    const inFull = mergedFull.advisories.some(
      (r) =>
        r.cve_id === nr.cve_id &&
        r.product === nr.product &&
        r.ecosystem === nr.ecosystem &&
        feedMod.isVersionInRange(probe, r.start_version, r.start_rule, r.target_version, r.version_rule)
    );
    const inRoutine = mergedRoutine.advisories.some(
      (r) =>
        r.cve_id === nr.cve_id &&
        r.product === nr.product &&
        r.ecosystem === nr.ecosystem &&
        feedMod.isVersionInRange(probe, r.start_version, r.start_rule, r.target_version, r.version_rule)
    );
    if (!inFull) lostFull.push({ cve: nr.cve_id, product: nr.product, probe, range: `${nr.start_rule} ${nr.start_version} .. ${nr.version_rule} ${nr.target_version}` });
    if (!inRoutine) lostRoutine.push({ cve: nr.cve_id, product: nr.product, probe, range: `${nr.start_rule} ${nr.start_version} .. ${nr.version_rule} ${nr.target_version}` });
  }
  assert.deepEqual(lostFull, [], `NVD ranges lost after full merge/prune: ${JSON.stringify(lostFull)}`);
  assert.deepEqual(lostRoutine, [], `NVD ranges lost after routine CVE.org-only update: ${JSON.stringify(lostRoutine)}`);
});
