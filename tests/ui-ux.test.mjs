import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";

import {
  countOpenTcpConnections,
  launchCdpBrowser,
  parseDevToolsActivePort,
} from "./cdp-helper.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

function findBinary() {
  if (process.env.BLOODTEST_BIN && fs.existsSync(process.env.BLOODTEST_BIN)) {
    return process.env.BLOODTEST_BIN;
  }
  const candidates = [
    path.join(ROOT, "target", "bloodtest.new.exe"),
    path.join(ROOT, "target", "bloodtest.exe"),
    path.join(ROOT, "target", "bloodtest"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error(`BloodTest binary not found. Checked: ${candidates.join(", ")}`);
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

async function stopServerAndWait(proc) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
  const exited = new Promise((resolve) => proc.once("exit", resolve));
  try {
    proc.kill("SIGTERM");
  } catch {
    // ignore
  }
  let timer;
  const ok = await Promise.race([
    exited.then(() => true),
    new Promise((resolve) => {
      timer = setTimeout(() => resolve(false), 500);
    }),
  ]);
  clearTimeout(timer);
  if (!ok && proc.exitCode === null && proc.signalCode === null) {
    try {
      proc.kill("SIGKILL");
    } catch {
      // ignore
    }
    let killTimer;
    await Promise.race([
      exited,
      new Promise((resolve) => {
        killTimer = setTimeout(resolve, 3000);
      }),
    ]);
    clearTimeout(killTimer);
  }
}

// Reusable in-page WCAG 2.1 AA contrast audit expression
const WCAG_AUDIT_EXPR = `(() => {
  function parseColor(str) {
    const m = str && str.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/);
    if (!m) return null;
    return { r: Number(m[1]), g: Number(m[2]), b: Number(m[3]), a: m[4] === undefined ? 1 : Number(m[4]) };
  }
  function blend(fg, bg) {
    const a = fg.a + bg.a * (1 - fg.a);
    if (a === 0) return { r: 9, g: 13, b: 20, a: 1 };
    return {
      r: (fg.r * fg.a + bg.r * bg.a * (1 - fg.a)) / a,
      g: (fg.g * fg.a + bg.g * bg.a * (1 - fg.a)) / a,
      b: (fg.b * fg.a + bg.b * bg.a * (1 - fg.a)) / a,
      a: 1,
    };
  }
  function luminance(c) {
    const ch = [c.r, c.g, c.b].map((v) => {
      const s = v / 255;
      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
  }
  function contrastRatio(c1, c2) {
    const l1 = luminance(c1);
    const l2 = luminance(c2);
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  }
  function effectiveBg(el) {
    const stack = [];
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const bg = parseColor(getComputedStyle(cur).backgroundColor);
      if (bg && bg.a > 0) stack.push(bg);
      if (bg && bg.a === 1) break;
      cur = cur.parentElement;
    }
    let acc = { r: 9, g: 13, b: 20, a: 1 };
    for (let i = stack.length - 1; i >= 0; i--) acc = blend(stack[i], acc);
    return acc;
  }
  function isVisible(el) {
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || Number(cs.opacity) === 0) return false;
    if (el.closest('.sr-only, [hidden], .hide, dialog:not([open])')) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  }
  const failures = [];
  const candidates = document.querySelectorAll('h1,h2,h3,p,span,a,button,th,td,li,label,figcaption,.nav-label,.kpi-num,.kpi-lbl,.kpi-go,.badge,.pill');
  for (const el of candidates) {
    if (!isVisible(el)) continue;
    // Skip elements whose text comes only from children (avoid double-counting containers)
    const directText = [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent.trim()).join(' ');
    if (!directText) continue;
    const cs = getComputedStyle(el);
    const fgRaw = parseColor(cs.color);
    if (!fgRaw) continue;
    const bg = effectiveBg(el);
    const fg = fgRaw.a < 1 ? blend(fgRaw, bg) : fgRaw;
    const ratio = contrastRatio(fg, bg);
    const fontSize = parseFloat(cs.fontSize);
    const bold = parseInt(cs.fontWeight, 10) >= 700;
    const isLarge = fontSize >= 24 || (bold && fontSize >= 18.66);
    const min = isLarge ? 3.0 : 4.5;
    if (ratio < min) {
      failures.push({
        tag: el.tagName.toLowerCase(),
        cls: el.className?.toString?.() || '',
        text: directText.slice(0, 48),
        fg: cs.color,
        bg: 'rgb(' + Math.round(bg.r) + ',' + Math.round(bg.g) + ',' + Math.round(bg.b) + ')',
        ratio: Number(ratio.toFixed(2)),
        min,
      });
    }
  }
  return failures;
})()`;

const OVERLAP_CHECK_EXPR = `(() => {
  function overlaps(a, b) {
    return !(a.right <= b.left + 1 || b.right <= a.left + 1 || a.bottom <= b.top + 1 || b.bottom <= a.top + 1);
  }
  const issues = [];
  const checkPair = (selA, selB, label) => {
    const a = document.querySelector(selA)?.getBoundingClientRect();
    const b = document.querySelector(selB)?.getBoundingClientRect();
    if (a && b && a.width > 0 && b.width > 0 && overlaps(a, b)) {
      issues.push(label + ' overlap');
    }
  };
  checkPair('.foot-meta', '.foot-status', 'footer meta vs status pill');
  checkPair('#profile', '#refresh', 'header profile select vs refresh button');
  const kpis = [...document.querySelectorAll('.kpi-card')].map((el) => el.getBoundingClientRect()).filter((r) => r.width > 0);
  for (let i = 0; i < kpis.length; i++) {
    for (let j = i + 1; j < kpis.length; j++) {
      if (overlaps(kpis[i], kpis[j])) issues.push('KPI card ' + i + ' overlaps ' + j);
    }
  }
  const dlgBtns = [...document.querySelectorAll('#detail-dialog[open] .dlg-foot button')].map((el) => el.getBoundingClientRect()).filter((r) => r.width > 0);
  for (let i = 0; i < dlgBtns.length; i++) {
    for (let j = i + 1; j < dlgBtns.length; j++) {
      if (overlaps(dlgBtns[i], dlgBtns[j])) issues.push('dialog footer buttons overlap');
    }
  }
  return {
    issues,
    overflowX: document.documentElement.scrollWidth > window.innerWidth + 1,
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  };
})()`;

function startUiServer(bin, port, maxReqs = 100) {
  return new Promise((resolve, reject) => {
    const proc = spawn(bin, ["ui", "--demo", "--port", String(port), "--max-requests", String(maxReqs)], {
      cwd: ROOT,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    const timer = setTimeout(() => {
      proc.kill();
      reject(new Error(`Timed out waiting for startup token URL. Output: ${out}`));
    }, 8000);
    proc.stdout.on("data", (d) => {
      out += d.toString("utf8");
      const m = out.match(/http:\/\/127\.0\.0\.1:\d+\/\?token=([0-9a-f]{64})/i);
      if (m) {
        clearTimeout(timer);
        resolve({ proc, token: m[1] });
      }
    });
    proc.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

test("UI/UX & WCAG AA audit on live bloodtest ui --demo dashboard", async () => {
  const bin = findBinary();
  const port = await getFreePort();
  const base = `http://127.0.0.1:${port}`;
  const { proc: server, token } = await startUiServer(bin, port, 100);
  let browser;
  try {
    browser = await launchCdpBrowser({ label: "ui-ux-demo" });
    await browser.setViewport(1280, 800);
    await browser.goto(`${base}/?token=${token}`);
    await browser.waitFor(`document.getElementById('hscore')?.textContent?.trim() === '74' && document.querySelectorAll('#tbl-dash tbody tr').length === 4`);
    // Confirm one-time token was stripped from the address bar after 302 bootstrap.
    const currentUrl = await browser.eval(`location.href`);
    assert.equal(currentUrl, `${base}/`, `Expected token stripped from URL bar, got ${currentUrl}`);

    // 1. Version & CVE-2025-0411 accuracy + above-the-fold + placeholder fit
    const dashState = await browser.eval(`(() => {
      const rows = [...document.querySelectorAll('#tbl-dash tbody tr')];
      const lastBottom = rows[rows.length - 1].getBoundingClientRect().bottom;
      const inp = document.querySelector('#wrap-tbl-dash .tbl-search');
      const cs = getComputedStyle(inp);
      const ctx = document.createElement('canvas').getContext('2d');
      ctx.font = cs.fontWeight + ' ' + cs.fontSize + ' ' + cs.fontFamily;
      const phWidth = ctx.measureText(inp.placeholder).width;
      const availWidth = inp.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
      return {
        brandVer: document.querySelector('.brand-ver')?.textContent?.trim(),
        kPorts: document.getElementById('k-ports')?.textContent?.trim(),
        kAuto: document.getElementById('k-auto')?.textContent?.trim(),
        kVuln: document.getElementById('k-vuln')?.textContent?.trim(),
        appsSub: document.getElementById('k-vuln-sub')?.textContent?.trim(),
        autoSub: document.getElementById('k-auto-sub')?.textContent?.trim(),
        hasNewCve: document.body.innerText.includes('CVE-2025-0411'),
        hasOldCve: document.body.innerText.includes('CVE-2024-11477'),
        hasNewLlmnr: document.body.innerText.includes('Turn off LLMNR multicast name resolution'),
        hasOldLlmnr: document.body.innerText.includes('LLMNR Multicast Name Resolution Disabled'),
        lastBottom: Math.round(lastBottom),
        innerHeight: window.innerHeight,
        phWidth: Math.round(phWidth),
        availWidth: Math.round(availWidth),
      };
    })()`);
    assert.equal(dashState.brandVer, "v1.0.0-rc1");
    assert.equal(dashState.kPorts, "1 risk");
    assert.equal(dashState.kAuto, "1 alert");
    assert.equal(dashState.kVuln, "1 CVE");
    assert.equal(dashState.appsSub, "9 installed apps checked");
    assert.equal(dashState.autoSub, "6 startup entries");
    assert.equal(dashState.hasNewCve, true);
    assert.equal(dashState.hasOldCve, false);
    assert.equal(dashState.hasNewLlmnr, true);
    assert.equal(dashState.hasOldLlmnr, false);
    assert.ok(dashState.lastBottom <= dashState.innerHeight, `Dashboard findings table cut off: lastRow.bottom=${dashState.lastBottom} > ${dashState.innerHeight}`);
    assert.ok(dashState.phWidth <= dashState.availWidth, `Search placeholder truncated: ${dashState.phWidth}px > ${dashState.availWidth}px`);

    // 2. WCAG 2.1 AA contrast audit on Dashboard
    const contrastDash = await browser.eval(WCAG_AUDIT_EXPR);
    assert.deepEqual(contrastDash, [], `WCAG contrast failures on Dashboard: ${JSON.stringify(contrastDash, null, 2)}`);

    // 3. Zero overlap & zero horizontal overflow across 3 viewports (+ 1024x640 above-the-fold)
    for (const [w, h] of [[1280, 800], [1024, 640], [390, 844]]) {
      await browser.setViewport(w, h);
      await new Promise((r) => setTimeout(r, 80));
      const layout = await browser.eval(OVERLAP_CHECK_EXPR);
      assert.equal(layout.overflowX, false, `Horizontal overflow at ${w}x${h}: scrollWidth=${layout.scrollWidth} > innerWidth=${layout.innerWidth}`);
      assert.deepEqual(layout.issues, [], `Overlap issues at ${w}x${h}: ${layout.issues.join(", ")}`);
      if (w === 1024 && h === 640) {
        const fold = await browser.eval(`(() => {
          const rows = [...document.querySelectorAll('#tbl-dash tbody tr')];
          return { lastBottom: Math.round(rows[rows.length - 1].getBoundingClientRect().bottom), innerHeight: window.innerHeight };
        })()`);
        assert.ok(fold.lastBottom <= fold.innerHeight, `1024x640 findings table cut off: lastRow.bottom=${fold.lastBottom} > ${fold.innerHeight}`);
      }
    }
    await browser.setViewport(1280, 800);

    // 4. Native <dialog> attributes & click-to-inspect + WCAG contrast inside dialog + View in Tab jump
    const dlgAttrs = await browser.eval(`(() => {
      const d = document.getElementById('detail-dialog');
      return {
        tag: d?.tagName,
        closedBy: d?.getAttribute('closedby'),
        hasRole: d?.hasAttribute('role'),
        hasAriaModal: d?.hasAttribute('aria-modal'),
        labelledBy: d?.getAttribute('aria-labelledby'),
      };
    })()`);
    assert.equal(dlgAttrs.tag, "DIALOG");
    assert.equal(dlgAttrs.closedBy, "any");
    assert.equal(dlgAttrs.hasRole, false);
    assert.equal(dlgAttrs.hasAriaModal, false);
    assert.equal(dlgAttrs.labelledBy, "detail-title");

    await browser.eval(`document.querySelectorAll('#tbl-dash tbody tr')[1].click()`);
    await browser.waitFor(`document.getElementById('detail-dialog').open === true`);
    const dlgText = await browser.eval(`document.getElementById('detail-dialog').innerText`);
    assert.ok(dlgText.includes("CVE-2025-0411"));
    assert.ok(dlgText.includes("24.09"));
    assert.ok(dlgText.includes("7.0"));
    assert.ok(dlgText.includes("CISA KEV"));
    const contrastDlg = await browser.eval(WCAG_AUDIT_EXPR);
    assert.deepEqual(contrastDlg, [], `WCAG contrast failures inside dialog: ${JSON.stringify(contrastDlg, null, 2)}`);
    const dlgLayout = await browser.eval(OVERLAP_CHECK_EXPR);
    assert.deepEqual(dlgLayout.issues, [], `Dialog overlap issues: ${dlgLayout.issues.join(", ")}`);

    // Click "View in Outdated Apps" jump button
    await browser.eval(`document.getElementById('detail-jump').click()`);
    await browser.waitFor(`!document.getElementById('tab-vulns').classList.contains('hide')`);
    assert.equal(await browser.eval(`document.querySelector('#wrap-tbl-vulns .tbl-count').textContent`), "Showing 1 of 9");

    // Reset + filter chips on Outdated Apps
    await browser.eval(`document.querySelector('#wrap-tbl-vulns .chip-reset').click()`);
    assert.equal(await browser.eval(`document.querySelector('#wrap-tbl-vulns .tbl-count').textContent`), "Showing 9 of 9");
    await browser.eval(`document.querySelector('#wrap-tbl-vulns .chip[data-filter="kev"]').click()`);
    assert.equal(await browser.eval(`document.querySelector('#wrap-tbl-vulns .tbl-count').textContent`), "Showing 1 of 9");
    await browser.eval(`document.querySelector('#wrap-tbl-vulns .chip[data-filter="clean"]').click()`);
    assert.equal(await browser.eval(`document.querySelector('#wrap-tbl-vulns .tbl-count').textContent`), "Showing 8 of 9");

    // 5. All 4 KPI cards jump + pre-filter properly
    const kpiExpect = [
      ["#kc-hard", "tab-hard", "#wrap-tbl-hard .tbl-count", "Showing 1 of 8"],
      ["#kc-ports", "tab-ports", "#wrap-tbl-ports .tbl-count", "Showing 1 of 14"],
      ["#kc-auto", "tab-auto", "#wrap-tbl-auto .tbl-count", "Showing 1 of 6"],
      ["#kc-vulns", "tab-vulns", "#wrap-tbl-vulns .tbl-count", "Showing 1 of 9"],
    ];
    for (const [kcSel, tabId, cntSel, expected] of kpiExpect) {
      await browser.eval(`document.querySelector('nav button[data-tab="dash"]').click()`);
      await browser.eval(`document.querySelector('${kcSel}').click()`);
      await browser.waitFor(`!document.getElementById('${tabId}').classList.contains('hide')`);
      assert.equal(await browser.eval(`document.querySelector('${cntSel}').textContent`), expected, `KPI ${kcSel} filter mismatch`);
    }

    // 6. Keyboard Enter opens dialog and Escape closes & resets returnValue
    await browser.eval(`document.querySelector('nav button[data-tab="dash"]').click()`);
    await browser.eval(`document.querySelector('#tbl-dash tbody tr').focus()`);
    await browser.pressKey("Enter");
    await browser.waitFor(`document.getElementById('detail-dialog').open === true`);
    await browser.pressKey("Escape");
    await browser.waitFor(`document.getElementById('detail-dialog').open === false`);
    assert.equal(await browser.eval(`document.getElementById('detail-dialog').returnValue`), "");

    // 7. Open Ports search, chips, reset, and accessible numeric sort + aria-sort invariant
    await browser.eval(`document.querySelector('nav button[data-tab="ports"]').click()`);
    await browser.eval(`document.querySelector('#wrap-tbl-ports .chip-reset')?.click()`);
    assert.equal(await browser.eval(`document.querySelector('#wrap-tbl-ports .tbl-count').textContent`), "Showing 14 of 14");
    await browser.eval(`document.querySelector('#wrap-tbl-ports .chip[data-filter="loopback"]').click()`);
    assert.equal(await browser.eval(`document.querySelector('#wrap-tbl-ports .tbl-count').textContent`), "Showing 8 of 14");
    await browser.eval(`document.querySelector('#wrap-tbl-ports .chip-reset').click()`);
    await browser.eval(`(() => { const i = document.querySelector('#wrap-tbl-ports .tbl-search'); i.value = '445'; i.dispatchEvent(new Event('input')); })()`);
    assert.equal(await browser.eval(`document.querySelector('#wrap-tbl-ports .tbl-count').textContent`), "Showing 1 of 14");
    await browser.eval(`document.querySelector('#wrap-tbl-ports .chip-reset').click()`);

    // Sort by Port ascending then descending
    await browser.eval(`document.querySelector('#tbl-ports thead th[data-col="1"] button').click()`);
    let sortState = await browser.eval(`(() => {
      const ths = [...document.querySelectorAll('#tbl-ports thead th')];
      const sorted = ths.filter((t) => t.hasAttribute('aria-sort')).map((t) => ({ col: t.dataset.col, dir: t.getAttribute('aria-sort') }));
      const firstPort = document.querySelector('#tbl-ports tbody tr').cells[1].textContent.trim();
      return { sorted, firstPort, live: document.getElementById('table-status').textContent };
    })()`);
    assert.deepEqual(sortState.sorted, [{ col: "1", dir: "ascending" }]);
    assert.equal(sortState.firstPort, "445");
    await browser.eval(`document.querySelector('#tbl-ports thead th[data-col="1"] button').click()`);
    sortState = await browser.eval(`(() => ({
      dir: document.querySelector('#tbl-ports thead th[data-col="1"]').getAttribute('aria-sort'),
      firstPort: document.querySelector('#tbl-ports tbody tr').cells[1].textContent.trim(),
    }))()`);
    assert.equal(sortState.dir, "descending");
    assert.equal(sortState.firstPort, "51820");

    // 8. Hardening Passed chip, Rootkit search, Quarantine dialog
    await browser.eval(`document.querySelector('nav button[data-tab="hard"]').click()`);
    await browser.eval(`document.querySelector('#wrap-tbl-hard .chip[data-filter="pass"]').click()`);
    assert.equal(await browser.eval(`document.querySelector('#wrap-tbl-hard .tbl-count').textContent`), "Showing 7 of 8");

    await browser.eval(`document.querySelector('nav button[data-tab="adw"]').click()`);
    assert.equal(await browser.eval(`document.querySelector('#wrap-tbl-rk .tbl-count').textContent`), "Showing 6 of 6");
    await browser.eval(`(() => { const i = document.querySelector('#wrap-tbl-rk .tbl-search'); i.value = 'ntfs'; i.dispatchEvent(new Event('input')); })()`);
    assert.equal(await browser.eval(`document.querySelector('#wrap-tbl-rk .tbl-count').textContent`), "Showing 1 of 6");

    await browser.eval(`document.querySelector('nav button[data-tab="vault"]').click()`);
    assert.equal(await browser.eval(`document.querySelector('#wrap-tbl-vault .tbl-count').textContent`), "Showing 1 of 1");
    await browser.eval(`document.querySelector('#tbl-vault tbody tr').click()`);
    await browser.waitFor(`document.getElementById('detail-dialog').open === true`);
    const vaultDlg = await browser.eval(`document.getElementById('detail-dialog').innerText`);
    assert.ok(vaultDlg.includes("bloodtest quarantine restore"));
    assert.ok(vaultDlg.includes("bloodtest quarantine purge"));
    await browser.pressKey("Escape");
    await browser.waitFor(`document.getElementById('detail-dialog').open === false`);

    // 9. Scanner / URL / Scam interactive tables
    await browser.eval(`document.querySelector('nav button[data-tab="scan"]').click()`);
    await browser.eval(`document.getElementById('in-url').value = 'https://phishing.test.invalid/login'; document.getElementById('btn-url').click();`);
    await browser.waitFor(`document.querySelectorAll('#tbl-url tbody tr').length >= 1`);
    await browser.eval(`document.getElementById('in-scam').value = 'URGENT Windows Defender alert call Microsoft Support gift card'; document.getElementById('btn-scam').click();`);
    await browser.waitFor(`document.querySelectorAll('#tbl-scam tbody tr').length >= 1`);
    await browser.eval(`document.getElementById('in-scan').value = 'README.md'; document.getElementById('btn-scan').click();`);
    await browser.waitFor(`document.querySelectorAll('#tbl-scan tbody tr').length === 1`);

    assert.deepEqual(browser.consoleErrors, [], `Console errors: ${browser.consoleErrors.join("; ")}\n${browser.formatDiagnostics()}`);
    assert.deepEqual(browser.exceptions, [], `Uncaught exceptions: ${browser.exceptions.join("; ")}\n${browser.formatDiagnostics()}`);
    assert.deepEqual(
      browser.failedRequests,
      [],
      `Failed network requests:\n${JSON.stringify(browser.failedRequests, null, 2)}\n${browser.formatDiagnostics()}`
    );
  } finally {
    const _tClean = Date.now();
    process.stderr.write(`[ui-ux-diag] t1 finally start pid=${process.pid}\n`);
    if (browser) await browser.close();
    process.stderr.write(`[ui-ux-diag] t1 browser.close done in ${Date.now() - _tClean}ms\n`);
    const _tSrv = Date.now();
    await stopServerAndWait(server);
    process.stderr.write(`[ui-ux-diag] t1 stopServerAndWait done in ${Date.now() - _tSrv}ms\n`);
  }
});

test("UI/UX & WCAG AA audit on public website (site/public + docs/assets)", async () => {
  const publicDir = path.join(ROOT, "site", "public");
  const assetsDir = path.join(ROOT, "docs", "assets");
  const srv = http.createServer((req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    let filePath;
    if (urlPath.startsWith("/screenshots/")) {
      filePath = path.join(assetsDir, path.basename(urlPath));
    } else if (urlPath === "/") {
      filePath = path.join(publicDir, "index.html");
    } else if (urlPath === "/privacy" || urlPath === "/privacy/") {
      filePath = path.join(publicDir, "privacy", "index.html");
    } else {
      filePath = path.join(publicDir, urlPath.replace(/^\/+/, ""));
    }
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404);
      res.end("Not found");
      return;
    }
    const ext = path.extname(filePath);
    const mime = ext === ".html" ? "text/html; charset=utf-8" : ext === ".svg" ? "image/svg+xml" : ext === ".png" ? "image/png" : "application/octet-stream";
    res.writeHead(200, { "Content-Type": mime });
    fs.createReadStream(filePath).pipe(res);
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  const base = `http://127.0.0.1:${port}`;
  let browser;
  try {
    browser = await launchCdpBrowser({ label: "ui-ux-site" });
    await browser.setViewport(1280, 800);
    await browser.goto(`${base}/`);
    await browser.eval(`document.getElementById('screenshots').scrollIntoView({ behavior: 'instant' })`);
    await browser.waitFor(`[...document.querySelectorAll('.shot-card img')].every((i) => i.complete && i.naturalWidth > 0)`);

    const imgCheck = await browser.eval(`[...document.querySelectorAll('.shot-card img')].map((i) => ({ src: i.getAttribute('src'), w: i.naturalWidth, h: i.naturalHeight }))`);
    assert.equal(imgCheck.length, 4);
    for (const im of imgCheck) {
      assert.equal(im.w, 1024, `${im.src} naturalWidth`);
      assert.equal(im.h, 640, `${im.src} naturalHeight`);
    }

    const contrastSite = await browser.eval(WCAG_AUDIT_EXPR);
    assert.deepEqual(contrastSite, [], `WCAG contrast failures on public site: ${JSON.stringify(contrastSite, null, 2)}`);

    for (const [w, h] of [[1280, 800], [390, 844]]) {
      await browser.setViewport(w, h);
      await new Promise((r) => setTimeout(r, 60));
      const overflow = await browser.eval(`document.documentElement.scrollWidth > window.innerWidth + 1`);
      assert.equal(overflow, false, `Public site horizontal overflow at ${w}x${h}`);
    }

    // Lightbox open/close
    await browser.setViewport(1280, 800);
    await browser.eval(`document.querySelector('.shot-card button').click()`);
    await browser.waitFor(`document.getElementById('lightbox').open === true`);
    await browser.pressKey("Escape");
    await browser.waitFor(`document.getElementById('lightbox').open === false`);

    // Privacy page
    await browser.goto(`${base}/privacy/`);
    const privContrast = await browser.eval(WCAG_AUDIT_EXPR);
    assert.deepEqual(privContrast, [], `WCAG contrast failures on /privacy/: ${JSON.stringify(privContrast, null, 2)}`);
    for (const [w, h] of [[1280, 800], [390, 844]]) {
      await browser.setViewport(w, h);
      await new Promise((r) => setTimeout(r, 60));
      const overflow = await browser.eval(`document.documentElement.scrollWidth > window.innerWidth + 1`);
      assert.equal(overflow, false, `/privacy/ horizontal overflow at ${w}x${h}`);
    }

    assert.deepEqual(browser.consoleErrors, [], `Public site console errors: ${browser.consoleErrors.join("; ")}\n${browser.formatDiagnostics()}`);
    assert.deepEqual(browser.exceptions, [], `Public site exceptions: ${browser.exceptions.join("; ")}\n${browser.formatDiagnostics()}`);
    assert.deepEqual(
      browser.failedRequests,
      [],
      `Public site failed requests:\n${JSON.stringify(browser.failedRequests, null, 2)}\n${browser.formatDiagnostics()}`
    );
  } finally {
    const _tClean = Date.now();
    process.stderr.write(`[ui-ux-diag] t2 finally start\n`);
    if (browser) await browser.close();
    process.stderr.write(`[ui-ux-diag] t2 browser.close done in ${Date.now() - _tClean}ms\n`);
    const _tSrv = Date.now();
    await new Promise((r) => srv.close(r));
    process.stderr.write(`[ui-ux-diag] t2 srv.close done in ${Date.now() - _tSrv}ms\n`);
  }
});

test("CDP helper parses DevToolsActivePort, reports TCP connections, and captures early browser exit diagnostics", async () => {
  assert.deepEqual(
    parseDevToolsActivePort("54321\n/devtools/browser/abc-123\n"),
    { port: 54321, wsPath: "/devtools/browser/abc-123" }
  );
  assert.deepEqual(
    parseDevToolsActivePort("9222\r\n/devtools/browser/win-crlf\r\n"),
    { port: 9222, wsPath: "/devtools/browser/win-crlf" }
  );
  assert.equal(parseDevToolsActivePort(""), null);
  assert.equal(parseDevToolsActivePort("notaport\n/devtools/browser/x\n"), null);
  assert.equal(parseDevToolsActivePort("99999\n/devtools/browser/x\n"), null);
  assert.equal(parseDevToolsActivePort("54321\n"), null);
  assert.equal(parseDevToolsActivePort("54321\nbad-path\n"), null);

  const tcp = countOpenTcpConnections();
  assert.equal(typeof tcp.total, "number");
  assert.ok(tcp.total >= 0);
  assert.ok(typeof tcp.summary === "string" && tcp.summary.length > 0);

  const t0 = Date.now();
  await assert.rejects(
    () =>
      launchCdpBrowser({
        label: "fake-early-exit",
        startupTimeoutMs: 10000,
        chromePath: process.execPath,
        rawArgs: ["-e", "console.error('FAKE_CHROME_ERR'); process.exit(42);"],
      }),
    (err) => {
      const msg = String(err?.message || err);
      assert.match(msg, /FAKE_CHROME_ERR/);
      assert.match(msg, /exitCode=42/);
      assert.match(msg, /elapsedMs=\d+/);
      assert.match(msg, /tcp=/);
      return true;
    }
  );
  assert.ok(Date.now() - t0 < 5000, "Early browser exit should fail fast without waiting for startup timeout");
});

test.after(() => {
  const handles = typeof process._getActiveHandles === "function" ? process._getActiveHandles().map((h) => h?.constructor?.name || typeof h) : [];
  const resInfo = typeof process._getActiveResourcesInfo === "function" ? process._getActiveResourcesInfo() : [];
  process.stderr.write(`[ui-ux-diag] test.after ts=${new Date().toISOString()} handles=${JSON.stringify(handles)} resources=${JSON.stringify(resInfo)}\n`);
  if (process.platform === "darwin") {
    try {
      const ps = spawnSync("ps", ["-axo", "pid,ppid,pgid,etime,comm"], { encoding: "utf8", timeout: 3000 });
      const interesting = (ps.stdout || "").split("\n").filter((l) => /chrome|chromium|bloodtest|node|crashpad|PID/i.test(l));
      process.stderr.write(`[ui-ux-diag] darwin ps:\n${interesting.join("\n")}\n`);
    } catch {
      // diagnostic only
    }
  }
});
process.on("beforeExit", (code) => {
  process.stderr.write(`[ui-ux-diag] beforeExit ts=${new Date().toISOString()} code=${code}\n`);
});
process.on("exit", (code) => {
  process.stderr.write(`[ui-ux-diag] exit ts=${new Date().toISOString()} code=${code}\n`);
});
