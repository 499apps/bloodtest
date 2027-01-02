import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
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

    // Click Refresh Audit -> keeps earlier results until POST /api/refresh succeeds, then clears and bumps cache_generation to 2.
    const clicked = await browser.eval(`(() => {
      document.getElementById('refresh').click();
      return {
        btnDisabled: Boolean(document.getElementById('refresh')?.disabled),
        btnText: document.getElementById('refresh')?.textContent || '',
      };
    })()`);
    assert.equal(clicked.btnDisabled, true, "Refresh Audit button must disable while refreshing");
    assert.match(clicked.btnText, /Refreshing/i);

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

// Helper: fetch real shipped dashboard HTML from bloodtest-test-harness (or bloodtest)
async function getRealDashboardHtml() {
  const cli = findBin("BLOODTEST_BIN", [
    path.join(ROOT, "target", "bloodtest.new.exe"),
    path.join(ROOT, "target", "bloodtest.exe"),
    path.join(ROOT, "target", "bloodtest"),
  ]);
  const port = await new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close((e) => (e ? reject(e) : resolve(p)));
    });
  });
  const proc = spawn(cli, ["ui", "--port", String(port)], { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"] });
  try {
    const token = await new Promise((resolve, reject) => {
      let buf = "";
      const timer = setTimeout(() => reject(new Error(`UI failed to start: ${buf}`)), 10000);
      proc.stdout.on("data", (d) => {
        buf += String(d);
        const m = buf.match(/token=([0-9a-f]+)/i);
        if (m) { clearTimeout(timer); resolve(m[1]); }
      });
      proc.stderr.on("data", (d) => (buf += String(d)));
      proc.once("exit", (code) => { clearTimeout(timer); reject(new Error(`UI exited ${code}: ${buf}`)); });
    });
    const html = await new Promise((resolve, reject) => {
      const req = http.get({
        host: "127.0.0.1",
        port,
        path: "/",
        headers: { Cookie: `bt_session=${token}` },
      }, (res) => {
        let data = "";
        res.setEncoding("utf8");
        res.on("data", (c) => (data += c));
        res.on("end", () => resolve(data));
      });
      req.on("error", reject);
    });
    return { html, token };
  } finally {
    if (proc.exitCode === null && proc.signalCode === null) {
      const exited = new Promise((r) => proc.once("exit", r));
      try { proc.kill("SIGTERM"); } catch {}
      const ok = await Promise.race([exited.then(() => true), new Promise((r) => setTimeout(() => r(false), 1000))]);
      if (!ok) { try { proc.kill("SIGKILL"); } catch {} await exited; }
    }
  }
}

function cleanApiResponses(gen = 1, ts = "2027-01-01T12:00:00Z") {
  return {
    "/api/health": {
      profile: "home",
      complete: true,
      areas_checked: 4,
      areas_total: 4,
      health_score: 100,
      hardening_score: 100,
      hardening_grade: "A",
      hardening_failed: 0,
      port_risks: 0,
      listening_ports: 1,
      autorun_risks: 0,
      autorun_entries: 1,
      vulnerabilities: 0,
      installed_apps: 1,
      checked_at: ts,
      cache_generation: gen,
      areas: {
        settings: { status: "checked" },
        ports: { status: "checked" },
        autoruns: { status: "checked" },
        apps: { status: "checked" },
      },
    },
    "/api/hardening": {
      collector_status: "checked",
      collector_reason: "",
      score: 100,
      grade: "A",
      passed: 1,
      failed: 0,
      checks: [{ id: "WIN-UAC", ref: "CIS 2.3.17", title: "UAC Enabled", status: "pass", severity: "high", home_safe: true, scored: true, explanation: "ok", fix: "none" }],
      checked_at: ts,
      cache_generation: gen,
    },
    "/api/ports": {
      collector_status: "checked",
      collector_reason: "",
      listening_ports: 1,
      exposure_findings: [],
      ports: [{ proto: "TCP", bind: "127.0.0.1", port: 4991, pid: 1000, scope: "loopback" }],
      checked_at: ts,
      cache_generation: gen,
    },
    "/api/autoruns": {
      collector_status: "checked",
      collector_reason: "",
      entries_scanned: 1,
      findings: [],
      entries: [{ kind: "registry_run", name: "SafeApp", location: "HKCU\\Run", command: "safe.exe" }],
      checked_at: ts,
      cache_generation: gen,
    },
    "/api/vulns": {
      collector_status: "checked",
      collector_reason: "",
      items_scanned: 1,
      vulnerabilities: [],
      items: [{ name: "7-Zip", version: "24.09", ecosystem: "windows_app", source: "reg", vulnerable: false }],
      checked_at: ts,
      cache_generation: gen,
    },
    "/api/adw": { collector_status: "checked", collector_reason: "", findings: [], checked_at: ts, cache_generation: gen },
    "/api/rootkit": { collector_status: "checked", collector_reason: "", drivers_checked: 0, findings: [], drivers: [], checked_at: ts, cache_generation: gen },
    "/api/quarantine": { vault: "test", readable: true, partial: false, error: "", records: [], needs_attention: [] },
  };
}

async function withMockUiServer(handler, fn, cachedHtml = null) {
  const html = cachedHtml ?? (await getRealDashboardHtml()).html;
  const server = http.createServer((req, res) => {
    const u = new URL(req.url || "/", "http://127.0.0.1");
    if (u.pathname === "/" || u.pathname === "/index.html") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", Connection: "close" });
      res.end(html);
      return;
    }
    res.setHeader("Connection", "close");
    handler(req, res, u);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  try {
    await fn(port);
  } finally {
    if (typeof server.closeAllConnections === "function") server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

test("PR8-R1-2 (UI): HTTP 503 with Retry-After retries and succeeds cleanly", async () => {
  const hits = {};
  await withMockUiServer((req, res, u) => {
    const data = cleanApiResponses(1);
    hits[u.pathname] = (hits[u.pathname] || 0) + 1;
    if (u.pathname === "/api/ports" && hits[u.pathname] === 1) {
      res.writeHead(503, { "Content-Type": "application/json", "Retry-After": "0" });
      res.end(JSON.stringify({ error: "server_busy" }));
      return;
    }
    if (data[u.pathname]) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(data[u.pathname]));
      return;
    }
    res.writeHead(404);
    res.end("{}");
  }, async (port) => {
    const browser = await launchCdpBrowser({ label: "pr8-r1-2-retry-once" });
    try {
      await browser.setViewport(1280, 800);
      await browser.goto(`http://127.0.0.1:${port}/`);
      const snap = await waitFor(async () => {
        const s = await browser.eval(`({
          ports: document.getElementById('k-ports')?.textContent || '',
          portsSub: document.getElementById('k-ports-sub')?.textContent || '',
          btnDisabled: Boolean(document.getElementById('refresh')?.disabled),
        })`);
        return !s.btnDisabled && s.ports.includes("risk") ? s : null;
      }, { timeoutMs: 10000, label: "ports after 503 retry" });
      assert.equal(hits["/api/ports"], 2, `Expected 1 retry on /api/ports, got ${hits["/api/ports"]} requests`);
      assert.equal(snap.ports, "0 risks");
      assert.match(snap.portsSub, /1 listening socket/);
    } finally {
      await browser.close();
    }
  });
});

test("PR8-R1-2 (UI): persistent HTTP 503 on each of the 8 endpoints shows Not checked + Try again (never 0 / All clear)", async () => {
  const endpoints = [
    { path: "/api/health", bodyId: "hstatus", kpiCardId: null, kpiId: null, navId: null },
    { path: "/api/hardening", bodyId: "hard-body", kpiCardId: "kc-hard", kpiId: "k-hard", navId: "nc-hard" },
    { path: "/api/ports", bodyId: "ports-body", kpiCardId: "kc-ports", kpiId: "k-ports", navId: "nc-ports" },
    { path: "/api/autoruns", bodyId: "auto-body", kpiCardId: "kc-auto", kpiId: "k-auto", navId: "nc-auto" },
    { path: "/api/vulns", bodyId: "vulns-body", kpiCardId: "kc-vulns", kpiId: "k-vuln", navId: "nc-vulns" },
    { path: "/api/adw", bodyId: "adw-body", kpiCardId: null, kpiId: null, navId: "nc-adw" },
    { path: "/api/rootkit", bodyId: "rk-body", kpiCardId: null, kpiId: null, navId: "nc-adw" },
    { path: "/api/quarantine", bodyId: "vault-body", kpiCardId: null, kpiId: null, navId: "nc-vault" },
  ];
  const { html } = await getRealDashboardHtml();
  const browser = await launchCdpBrowser({ label: "pr8-r1-2-all-8-503" });
  try {
    await browser.setViewport(1280, 800);
    for (const ep of endpoints) {
      let attempts = 0;
      await withMockUiServer((req, res, u) => {
        if (u.pathname === ep.path) {
          attempts++;
          res.writeHead(503, { "Content-Type": "application/json", "Retry-After": "0" });
          res.end(JSON.stringify({ error: "server_busy" }));
          return;
        }
        const data = cleanApiResponses(1);
        if (data[u.pathname]) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(data[u.pathname]));
          return;
        }
        res.writeHead(404);
        res.end("{}");
      }, async (port) => {
        await browser.goto(`http://127.0.0.1:${port}/`);
        const snap = await waitFor(async () => {
          const s = await browser.eval(`({
            btnDisabled: Boolean(document.getElementById('refresh')?.disabled),
            bodyText: document.getElementById('${ep.bodyId}')?.innerText || '',
            bodyHtml: document.getElementById('${ep.bodyId}')?.innerHTML || '',
            hsummary: document.getElementById('hsummary')?.innerHTML || '',
            hbadges: document.getElementById('hbadges')?.innerText || '',
            dashBody: document.getElementById('dash-findings-body')?.innerText || '',
            kpi: ${ep.kpiId ? `document.getElementById('${ep.kpiId}')?.innerText || ''` : "''"},
            kpiCardHtml: ${ep.kpiCardId ? `document.getElementById('${ep.kpiCardId}')?.innerHTML || ''` : "''"},
            nav: ${ep.navId ? `document.getElementById('${ep.navId}')?.innerText || ''` : "''"},
            navHidden: ${ep.navId ? `document.getElementById('${ep.navId}')?.classList.contains('hide')` : "false"},
          })`);
          return !s.btnDisabled && s.bodyText && s.bodyText !== "Loading..." && s.bodyText !== "Scanning your PC..." ? s : null;
        }, { timeoutMs: 10000, label: `503 settle for ${ep.path}` });
        assert.equal(attempts, 4, `${ep.path}: expected 1 initial + 3 retries = 4 attempts, got ${attempts}`);
        assert.match(snap.bodyText, /Not checked/i, `${ep.path}: section must say Not checked, got ${snap.bodyText}`);
        const retrySource = ep.path === "/api/health" ? snap.hsummary : snap.bodyHtml;
        assert.match(retrySource, /Try again/i, `${ep.path}: must show Try again button`);
        assert.doesNotMatch(snap.hbadges, /All clear/i, `${ep.path}: hero badge must never say All clear when failed`);
        assert.doesNotMatch(snap.dashBody, /All clear/i, `${ep.path}: dashboard findings must never say All clear when failed`);
        if (ep.kpiId) {
          assert.match(snap.kpi, /Not checked/i, `${ep.path}: KPI ${ep.kpiId} must say Not checked, got ${snap.kpi}`);
          assert.doesNotMatch(snap.kpi, /\b0\s+(risk|alert|CVE)/i, `${ep.path}: KPI must never show 0`);
          assert.match(snap.kpiCardHtml, /Try again/i, `${ep.path}: KPI card ${ep.kpiCardId} must show Try again button`);
        }
        if (ep.navId) {
          assert.equal(snap.navHidden, false, `${ep.path}: nav badge ${ep.navId} must be visible on error`);
          assert.notEqual(snap.nav.trim(), "0", `${ep.path}: nav badge ${ep.navId} must not show 0`);
        }
      }, html);
    }

    // Also verify malformed JSON on 200 OK shows Not checked + Try again (never 0 / All clear).
    await withMockUiServer((req, res, u) => {
      if (u.pathname === "/api/ports") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end("not-json{{{");
        return;
      }
      const data = cleanApiResponses(1);
      if (data[u.pathname]) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(data[u.pathname]));
        return;
      }
      res.writeHead(404);
      res.end("{}");
    }, async (port) => {
      await browser.goto(`http://127.0.0.1:${port}/`);
      const snap = await waitFor(async () => {
        const s = await browser.eval(`({
          btnDisabled: Boolean(document.getElementById('refresh')?.disabled),
          bodyText: document.getElementById('ports-body')?.innerText || '',
          bodyHtml: document.getElementById('ports-body')?.innerHTML || '',
          kpi: document.getElementById('k-ports')?.innerText || '',
          kpiCardHtml: document.getElementById('kc-ports')?.innerHTML || '',
          dashBody: document.getElementById('dash-findings-body')?.innerText || '',
        })`);
        return !s.btnDisabled && s.bodyText && s.bodyText !== "Loading..." ? s : null;
      }, { timeoutMs: 10000, label: "malformed JSON settle for /api/ports" });
      assert.match(snap.bodyText, /Not checked/i);
      assert.match(snap.bodyHtml, /Try again/i);
      assert.match(snap.kpi, /Not checked/i);
      assert.match(snap.kpiCardHtml, /Try again/i);
      assert.doesNotMatch(snap.dashBody, /All clear/i);
    }, html);
  } finally {
    await browser.close();
  }
});

test("PR8-R1-2 (UI): failed POST /api/refresh preserves earlier results and warns user", async () => {
  let refreshHits = 0;
  await withMockUiServer((req, res, u) => {
    if (u.pathname === "/api/refresh") {
      refreshHits++;
      res.writeHead(503, { "Content-Type": "application/json", "Retry-After": "0" });
      res.end(JSON.stringify({ error: "server_busy" }));
      return;
    }
    const data = cleanApiResponses(1, "2027-01-01T12:00:00Z");
    if (data[u.pathname]) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(data[u.pathname]));
      return;
    }
    res.writeHead(404);
    res.end("{}");
  }, async (port) => {
    const browser = await launchCdpBrowser({ label: "pr8-r1-2-refresh-fail" });
    try {
      await browser.setViewport(1280, 800);
      await browser.goto(`http://127.0.0.1:${port}/`);
      await waitFor(async () => {
        const s = await browser.eval(`({
          btnDisabled: Boolean(document.getElementById('refresh')?.disabled),
          score: document.getElementById('hscore')?.textContent || '',
          ts: document.getElementById('last-checked')?.dataset?.checkedAt || '',
        })`);
        return !s.btnDisabled && s.score === "100" && s.ts ? s : null;
      }, { timeoutMs: 8000, label: "initial clean load" });

      await browser.eval(`document.getElementById('refresh').click()`);
      const afterFail = await waitFor(async () => {
        const s = await browser.eval(`({
          btnDisabled: Boolean(document.getElementById('refresh')?.disabled),
          score: document.getElementById('hscore')?.textContent || '',
          hard: document.getElementById('k-hard')?.textContent || '',
          ts: document.getElementById('last-checked')?.dataset?.checkedAt || '',
          err: document.getElementById('refresh-err')?.innerText || '',
          errHidden: document.getElementById('refresh-err')?.classList.contains('hide'),
        })`);
        return !s.btnDisabled && refreshHits >= 4 ? s : null;
      }, { timeoutMs: 10000, label: "refresh failure settle" });
      assert.equal(refreshHits, 4, `Expected 4 attempts on POST /api/refresh, got ${refreshHits}`);
      assert.equal(afterFail.score, "100", "Earlier health score must be preserved on failed refresh");
      assert.equal(afterFail.hard, "100/100", "Earlier KPI must be preserved on failed refresh");
      assert.equal(afterFail.ts, "2027-01-01T12:00:00Z", "Earlier timestamp must be preserved on failed refresh");
      assert.equal(afterFail.errHidden, false, "Refresh error banner must be visible");
      assert.match(afterFail.err, /Refresh failed/i);
      assert.match(afterFail.err, /earlier check/i);
    } finally {
      await browser.close();
    }
  });
});
