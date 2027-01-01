import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { spawn } from "node:child_process";

import { launchCdpBrowser } from "./cdp-helper.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

function findBin(envName, candidates) {
  if (process.env[envName] && fs.existsSync(process.env[envName])) {
    return path.resolve(process.env[envName]);
  }
  for (const c of candidates) {
    if (fs.existsSync(c)) return path.resolve(c);
  }
  throw new Error(`Binary not found for ${envName}. Checked: ${candidates.join(", ")}`);
}

async function waitFor(fn, { timeoutMs = 8000, intervalMs = 50, label = "condition" } = {}) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = await fn();
    if (val) return val;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out waiting for ${label} after ${timeoutMs}ms`);
}

test("N10 (UI): dashboard renders progressive sections before slow autoruns finishes and Refresh Audit updates checked_at", async () => {
  const harness = findBin("BLOODTEST_HARNESS_BIN", [
    path.join(ROOT, "target", "bloodtest-test-harness.exe"),
    path.join(ROOT, "target", "bloodtest-test-harness"),
  ]);
  const port = await new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close((e) => (e ? reject(e) : resolve(p)));
    });
  });

  const proc = spawn(harness, ["ui", "--port", String(port)], {
    cwd: ROOT,
    env: {
      ...process.env,
      BLOODTEST_COLLECTOR_FAULT: "settings=defaults_home,ports=clean_empty,autoruns=clean_empty,apps=clean_empty",
      BLOODTEST_HARNESS_DELAY_AREA: "autoruns:1500",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });

  let browser = null;
  try {
    const token = await new Promise((resolve, reject) => {
      let buf = "";
      const timer = setTimeout(() => reject(new Error(`Harness UI failed to start: ${buf}`)), 10000);
      proc.stdout.on("data", (d) => {
        buf += String(d);
        const m = buf.match(/token=([0-9a-f]+)/i);
        if (m) {
          clearTimeout(timer);
          resolve(m[1]);
        }
      });
      proc.stderr.on("data", (d) => (buf += String(d)));
      proc.once("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`Harness UI exited early (${code}): ${buf}`));
      });
    });

    browser = await launchCdpBrowser({ label: "gate0d-ui-progressive" });
    await browser.setViewport(1280, 800);
    await browser.goto(`http://127.0.0.1:${port}/?token=${token}`);

    // Fast KPI card (Hardening / Ports) must appear while slow autoruns is still pending.
    const progressiveSnap = await waitFor(async () => {
      const s = await browser.eval(`({
        hard: document.getElementById('k-hard')?.textContent || '',
        ports: document.getElementById('k-ports')?.textContent || '',
        auto: document.getElementById('k-auto')?.textContent || '',
        lc: document.getElementById('last-checked')?.textContent || '',
        gen: document.getElementById('last-checked')?.dataset?.cacheGen || '',
      })`);
      return s.hard.includes("/100") && s.ports.includes("risk") ? s : null;
    }, { timeoutMs: 8000, label: "fast KPI cards" });
    assert.match(progressiveSnap.hard, /100\/100/);
    assert.match(progressiveSnap.lc, /Last checked:/i);
    assert.equal(progressiveSnap.gen, "1");
    assert.equal(
      progressiveSnap.auto === "--" || progressiveSnap.auto.includes("alert"),
      true,
      `Unexpected autoruns KPI state: ${progressiveSnap.auto}`
    );

    // Wait for initial refresh (including delayed autoruns) to settle.
    const settled1 = await waitFor(async () => {
      const s = await browser.eval(`({
        auto: document.getElementById('k-auto')?.textContent || '',
        btnDisabled: Boolean(document.getElementById('refresh')?.disabled),
        gen: document.getElementById('last-checked')?.dataset?.cacheGen || '',
        ts: document.getElementById('last-checked')?.dataset?.checkedAt || '',
      })`);
      return !s.btnDisabled && s.auto.includes("alert") && s.ts ? s : null;
    }, { timeoutMs: 8000, label: "initial refresh settle" });
    assert.equal(settled1.gen, "1");

    // Click Refresh Audit -> must clear stale state immediately and bump cache_generation to 2.
    const cleared = await browser.eval(`(() => {
      document.getElementById('refresh').click();
      return {
        hstatus: document.getElementById('hstatus')?.textContent || '',
        hard: document.getElementById('k-hard')?.textContent || '',
        lc: document.getElementById('last-checked')?.textContent || '',
      };
    })()`);
    assert.equal(cleared.hard, "--", "Refresh Audit must clear stale KPI value immediately");
    assert.match(cleared.lc, /checking/i, "Refresh Audit must clear old timestamp immediately");

    const settled2 = await waitFor(async () => {
      const s = await browser.eval(`({
        btnDisabled: Boolean(document.getElementById('refresh')?.disabled),
        gen: document.getElementById('last-checked')?.dataset?.cacheGen || '',
        ts: document.getElementById('last-checked')?.dataset?.checkedAt || '',
      })`);
      return !s.btnDisabled && s.gen === "2" && s.ts ? s : null;
    }, { timeoutMs: 8000, label: "second refresh settle (gen=2)" });
    assert.equal(settled2.gen, "2");
    assert.match(settled2.ts, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
  } finally {
    if (browser) await browser.close();
    if (proc.exitCode === null && proc.signalCode === null) {
      const exited = new Promise((r) => proc.once("exit", r));
      try { proc.kill("SIGTERM"); } catch {}
      const ok = await Promise.race([exited.then(() => true), new Promise((r) => setTimeout(() => r(false), 1000))]);
      if (!ok) { try { proc.kill("SIGKILL"); } catch {} await exited; }
    }
  }
});
