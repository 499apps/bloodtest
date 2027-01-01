import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import { launchCdpBrowser } from "./cdp-helper.mjs";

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
    feedbuild: findBinary("BLOODTEST_FEEDBUILD_BIN", [
      path.join(ROOT, "target", "bloodtest-feedbuild.exe"),
      path.join(ROOT, "target", "bloodtest-feedbuild"),
    ]),
  };
}

function signBundleWithFeedbuild(feedbuild, dir, { name, payload, version, created, seedHex }) {
  const seedFile = path.join(dir, `${name}.seed`);
  const payloadFile = path.join(dir, `${name}.payload`);
  const feedPath = path.join(dir, `${name}.btfeed`);
  fs.writeFileSync(seedFile, seedHex, "utf8");
  fs.writeFileSync(payloadFile, payload, "utf8");
  const args = [
    "--payload", payloadFile,
    "--seed-file", seedFile,
    "--version", String(version),
    "--created", created,
    "--out", feedPath,
  ];
  const r = spawnSync(feedbuild, args, { cwd: ROOT, encoding: "utf8" });
  if (r.status !== 0) {
    throw new Error(`feedbuild failed (${r.status}): ${r.stdout}${r.stderr}`);
  }
  const pubMatch = r.stdout.match(/pubkey:\s*([0-9a-f]{64})/i);
  if (!pubMatch) {
    throw new Error(`feedbuild did not emit pubkey: ${r.stdout}${r.stderr}`);
  }
  return { feedPath, pubkey: pubMatch[1].toLowerCase() };
}

test("PR5-Fix6 (UI): dashboard shows stale-feed warning banner when started with an old feed", async () => {
  const { cli, feedbuild } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-gate0c-ui-"));
  let uiProc = null;
  let browser = null;
  try {
    const staleIso = new Date(Date.now() - 10 * 86400 * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const samplePayload =
      "[HASHES]\n[PATTERNS]\n[DOMAINS]\n[ADVISORIES]\n" +
      "CVE-2025-0411|7-zip|windows_app|24.09|70|true|high|7-Zip MotW bypass|Upgrade 7-Zip|lt|*|any|cve5\n";
    const pubOld = signBundleWithFeedbuild(feedbuild, tmpDir, {
      name: "old",
      payload: samplePayload,
      version: 5,
      created: staleIso,
      seedHex: "cc".repeat(32),
    });

    const port = await new Promise((resolve, reject) => {
      const s = net.createServer();
      s.listen(0, "127.0.0.1", () => {
        const p = s.address().port;
        s.close((e) => (e ? reject(e) : resolve(p)));
      });
    });
    const base = `http://127.0.0.1:${port}`;
    uiProc = spawn(
      cli,
      [
        "ui",
        "--demo",
        "--port", String(port),
        "--feed", pubOld.feedPath,
        "--pubkey", pubOld.pubkey,
        "--state-file", path.join(tmpDir, "ui-old.state"),
      ],
      { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"] }
    );
    const token = await new Promise((resolve, reject) => {
      let buf = "";
      const timer = setTimeout(() => reject(new Error(`UI failed to start: ${buf}`)), 10000);
      uiProc.stdout.on("data", (d) => {
        buf += String(d);
        const m = buf.match(/token=([0-9a-f]+)/i);
        if (m) {
          clearTimeout(timer);
          resolve(m[1]);
        }
      });
      uiProc.stderr.on("data", (d) => {
        buf += String(d);
      });
      uiProc.once("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`UI exited early (${code}): ${buf}`));
      });
    });

    browser = await launchCdpBrowser({ label: "gate0c-ui-feed-warn" });
    await browser.setViewport(1280, 800);
    await browser.goto(`${base}/?token=${token}`);
    await browser.waitFor(
      `(() => { const el = document.getElementById('feed-warn'); return el && !el.classList.contains('hide') && /days old|stale/i.test(el.textContent || ''); })()`,
      10000
    );
    const healthData = await browser.eval(`fetch('/api/health').then(r => r.json())`);
    assert.equal(
      healthData.feed?.stale,
      true,
      `Expected /api/health feed.stale=true, got ${JSON.stringify(healthData.feed)}`
    );
    assert.match(healthData.feed?.warning || "", /days old|stale/i);
  } finally {
    if (browser) await browser.close();
    if (uiProc && uiProc.exitCode === null) {
      try { uiProc.kill("SIGTERM"); } catch { /* ignore */ }
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
