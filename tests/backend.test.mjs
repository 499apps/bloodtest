import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import vm from "node:vm";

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
      const addr = srv.address();
      const port = addr.port;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
    srv.on("error", reject);
  });
}

function runCli(bin, args, opts = {}) {
  return spawnSync(bin, args, {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 15000,
    ...opts,
  });
}

function startUiServer(bin, port, maxReqs = 40) {
  return new Promise((resolve, reject) => {
    const proc = spawn(bin, ["ui", "--demo", "--port", String(port), "--max-requests", String(maxReqs)], {
      cwd: ROOT,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    const timer = setTimeout(() => {
      proc.kill();
      reject(new Error(`Timed out waiting for BloodTest UI startup token. Output: ${out}`));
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

function readPngSize(filePath) {
  const buf = fs.readFileSync(filePath);
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.ok(buf.length >= 24, `${filePath} too small to be a PNG`);
  assert.ok(buf.subarray(0, 8).equals(sig), `${filePath} missing valid PNG signature`);
  assert.equal(buf.subarray(12, 16).toString("ascii"), "IHDR", `${filePath} missing IHDR chunk`);
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

const FORBIDDEN_RE = /\b(malwarebytes|adwcleaner|mbam|farflt|mwac|mbae|vela)\b/i;

test("version parity across CLI source, daemon source, Web UI badge, and CLI output", () => {
  const bin = findBinary();
  const cliSrc = fs.readFileSync(path.join(ROOT, "packages", "cli", "bt_cli.blood"), "utf8");
  const daemonSrc = fs.readFileSync(path.join(ROOT, "packages", "daemon", "bt_daemon.blood"), "utf8");
  const webuiSrc = fs.readFileSync(path.join(ROOT, "packages", "webui", "bt_webui.blood"), "utf8");

  const cliVer = cliSrc.match(/priv const VERSION: str = "([^"]+)"/)?.[1];
  const daemonVer = daemonSrc.match(/priv const VERSION: str = "([^"]+)"/)?.[1];
  const uiVer = webuiSrc.match(/class=\\"brand-ver\\">v([^<]+)</)?.[1];

  assert.ok(cliVer, "CLI VERSION constant missing");
  assert.equal(daemonVer, cliVer, `Daemon version (${daemonVer}) drifted from CLI (${cliVer})`);
  assert.equal(uiVer, cliVer, `Web UI badge version (${uiVer}) drifted from CLI (${cliVer})`);

  const res = runCli(bin, ["version"]);
  assert.equal(res.status, 0, res.stderr);
  assert.ok(res.stdout.includes(`bloodtest ${cliVer}`), `CLI output did not include ${cliVer}: ${res.stdout}`);
  assert.ok(res.stdout.includes("telemetry=none"));
});

test("live demo HTTP server: auth, headers, JS syntax, cross-endpoint consistency, zero-PII, and CVE integrity", async () => {
  const bin = findBinary();
  const port = await getFreePort();
  const base = `http://127.0.0.1:${port}`;
  const { proc, token } = await startUiServer(bin, port, 40);
  const authHeaders = { Cookie: `bt_session=${token}` };

  try {
    // Bootstrap one-time token URL -> 302 cookie redirect
    const bootResp = await fetch(`${base}/?token=${token}`, { redirect: "manual" });
    assert.equal(bootResp.status, 302);
    assert.ok(bootResp.headers.get("set-cookie")?.includes(`bt_session=${token}`));

    // HTML + security headers + JS syntax check
    const htmlResp = await fetch(`${base}/`, { headers: authHeaders });
    assert.equal(htmlResp.status, 200);
    assert.equal(htmlResp.headers.get("x-content-type-options"), "nosniff");
    assert.equal(htmlResp.headers.get("cache-control"), "no-store");
    assert.equal(htmlResp.headers.get("content-security-policy"), "default-src 'self' 'unsafe-inline'");
    const html = await htmlResp.text();
    assert.ok(!FORBIDDEN_RE.test(html), "Forbidden trademark reference found in dashboard HTML");
    assert.ok(!/https?:\/\/[^\s"'<>]*(cdn\.|googleapis|unpkg|jsdelivr)/i.test(html), "External CDN reference found in dashboard HTML");

    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(scriptMatch, "Inline script tag missing");
    assert.doesNotThrow(() => new vm.Script(scriptMatch[1], { filename: "dashboard.inline.js" }));

    // Fetch all 8 demo APIs
    const endpoints = [
      "/api/health",
      "/api/hardening",
      "/api/ports",
      "/api/autoruns",
      "/api/vulns",
      "/api/adw",
      "/api/rootkit",
      "/api/quarantine",
    ];
    const data = {};
    for (const ep of endpoints) {
      const r = await fetch(`${base}${ep}`, { headers: authHeaders });
      assert.equal(r.status, 200, `${ep} failed`);
      assert.equal(r.headers.get("x-content-type-options"), "nosniff");
      assert.equal(r.headers.get("cache-control"), "no-store");
      assert.equal(r.headers.get("content-security-policy"), "default-src 'self' 'unsafe-inline'");
      assert.ok(r.headers.get("content-type")?.includes("application/json"), `${ep} wrong content-type`);
      const text = await r.text();
      assert.ok(!FORBIDDEN_RE.test(text), `Forbidden trademark in ${ep}`);
      data[ep] = JSON.parse(text);
    }

    // Cross-endpoint count consistency (prevents "12 apps checked" vs 9 listed regressions)
    const health = data["/api/health"];
    const hardening = data["/api/hardening"];
    const ports = data["/api/ports"];
    const autoruns = data["/api/autoruns"];
    const vulns = data["/api/vulns"];
    const rootkit = data["/api/rootkit"];
    const quarantine = data["/api/quarantine"];

    assert.equal(health.installed_apps, vulns.items_scanned);
    assert.equal(vulns.items_scanned, vulns.items.length);
    assert.equal(health.listening_ports, ports.listening_ports);
    assert.equal(ports.listening_ports, ports.ports.length);
    assert.equal(health.port_risks, ports.exposure_findings.length);
    assert.equal(health.autorun_entries, autoruns.entries_scanned);
    assert.equal(autoruns.entries_scanned, autoruns.entries.length);
    assert.equal(health.autorun_risks, autoruns.findings.length);
    assert.equal(health.hardening_failed, hardening.checks.filter((c) => c.status === "fail").length);
    assert.equal(health.vulnerabilities, vulns.vulnerabilities.length);
    assert.equal(rootkit.drivers_checked, rootkit.drivers.length);

    // Zero-PII check across every demo payload
    const allDemoJson = JSON.stringify(data);
    assert.ok(!/\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/.test(allDemoJson), "RFC 1918 10.x IP leaked into demo data");
    assert.ok(!/\b172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}\b/.test(allDemoJson), "RFC 1918 172.16-31.x IP leaked into demo data");
    assert.ok(!/\b192\.168\.\d{1,3}\.\d{1,3}\b/.test(allDemoJson), "RFC 1918 192.168.x IP leaked into demo data");
    const userPathMatches = allDemoJson.match(/C:\\Users\\([^\\"]+)/gi) || [];
    for (const m of userPathMatches) {
      assert.match(m, /^C:\\Users\\demo$/i, `Unexpected real username path in demo data: ${m}`);
    }

    // LLMNR wording check
    const llmnrCheck = hardening.checks.find((c) => c.id === "WIN-LLMNR");
    assert.ok(llmnrCheck, "WIN-LLMNR check missing in demo /api/hardening");
    assert.equal(llmnrCheck.title, "Turn off LLMNR multicast name resolution");
    assert.ok(!allDemoJson.includes("LLMNR Multicast Name Resolution Disabled"));

    // CVE / KEV integrity
    assert.ok(vulns.vulnerabilities.length >= 1);
    for (const v of vulns.vulnerabilities) {
      assert.match(v.cve, /^CVE-\d{4}-\d{4,}$/);
      assert.ok(v.cvss_x10 >= 1 && v.cvss_x10 <= 100);
      assert.ok(v.summary.length > 0 && v.fix.length > 0);
      if (v.cve === "CVE-2024-11477") {
        assert.equal(v.kev, false, "CVE-2024-11477 must never be marked CISA KEV");
      }
    }
    const zipVuln = vulns.vulnerabilities.find((v) => v.cve === "CVE-2025-0411");
    assert.ok(zipVuln, "Expected CVE-2025-0411 in demo /api/vulns");
    assert.equal(zipVuln.item, "7-Zip");
    assert.equal(zipVuln.fixed, "24.09");
    assert.equal(zipVuln.cvss_x10, 70);
    assert.equal(zipVuln.kev, true);

    // Quarantine schema check
    assert.ok(quarantine.records.length >= 1);
    for (const rec of quarantine.records) {
      assert.match(rec.sha256, /^[0-9a-f]{64}$/);
      assert.ok(rec.rule_id && rec.category && rec.severity);
    }

    // Functional endpoints: check-url, check-scam, POST scan, 404
    const badUrl = await (await fetch(`${base}/api/check-url?u=${encodeURIComponent("https://phishing.test.invalid/login")}`, { headers: authHeaders })).json();
    assert.ok(["malicious", "suspicious"].includes(badUrl.verdict));
    const goodUrl = await (await fetch(`${base}/api/check-url?u=${encodeURIComponent("https://example.com")}`, { headers: authHeaders })).json();
    assert.equal(goodUrl.verdict, "clean");

    const badScam = await (await fetch(`${base}/api/check-scam?m=${encodeURIComponent("URGENT Windows Defender alert call Microsoft Support buy gift card")}`, { headers: authHeaders })).json();
    assert.ok(["malicious", "suspicious"].includes(badScam.verdict));
    const goodScam = await (await fetch(`${base}/api/check-scam?m=${encodeURIComponent("Hey, see you at lunch tomorrow at noon.")}`, { headers: authHeaders })).json();
    assert.equal(goodScam.verdict, "clean");

    const scanGet = await fetch(`${base}/api/scan`, { headers: authHeaders });
    assert.equal(scanGet.status, 405);

    const scanMissing = await fetch(`${base}/api/scan`, {
      method: "POST",
      headers: { ...authHeaders, Origin: base, "X-BloodTest-Token": token, "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(scanMissing.status, 400);

    const scanOk = await (await fetch(`${base}/api/scan`, {
      method: "POST",
      headers: { ...authHeaders, Origin: base, "X-BloodTest-Token": token, "Content-Type": "application/json" },
      body: JSON.stringify({ path: "README.md" }),
    })).json();
    assert.equal(scanOk.threats, 0);

    const notFound = await fetch(`${base}/api/does-not-exist`, { headers: authHeaders });
    assert.equal(notFound.status, 404);
  } finally {
    proc.kill();
  }
});

test("CLI E2E: help, scan, URL/scam checks, encrypted quarantine round-trip, and Ed25519 feed verification", () => {
  const bin = findBinary();
  const helpRes = runCli(bin, ["help"]);
  assert.equal(helpRes.status, 0);
  assert.ok(helpRes.stdout.includes("--demo"));

  const urlRes = runCli(bin, ["check-url", "https://phishing.test.invalid/login", "--json"]);
  assert.equal(urlRes.status, 1);
  assert.ok(["malicious", "suspicious"].includes(JSON.parse(urlRes.stdout).verdict));

  const scamRes = runCli(bin, ["check-scam", "URGENT Windows Defender alert call Microsoft Support gift card", "--json"]);
  assert.equal(scamRes.status, 1);
  assert.ok(["malicious", "suspicious"].includes(JSON.parse(scamRes.stdout).verdict));

  const scanClean = runCli(bin, ["scan", "README.md", "--json"]);
  assert.equal(scanClean.status, 0);
  assert.equal(JSON.parse(scanClean.stdout).threats, 0);

  // Encrypted quarantine round-trip
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-backend-test-"));
  try {
    const vaultDir = path.join(tmpDir, "vault");
    const samplePath = path.join(tmpDir, "eicar_test.txt");
    const eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    fs.writeFileSync(samplePath, eicar, "utf8");

    const qRes = runCli(bin, ["scan", samplePath, "--quarantine", "--yes", "--vault", vaultDir, "--json"]);
    assert.equal(qRes.status, 1, qRes.stdout + qRes.stderr);
    const qJson = JSON.parse(qRes.stdout);
    assert.equal(qJson.threats, 1);
    assert.equal(qJson.quarantined.length, 1);
    assert.equal(fs.existsSync(samplePath), false, "Malicious test file should be removed after quarantine");

    const listRes = runCli(bin, ["quarantine", "list", "--vault", vaultDir, "--json"]);
    assert.equal(listRes.status, 0);
    const listJson = JSON.parse(listRes.stdout);
    assert.equal(listJson.records.length, 1);
    const recId = listJson.records[0].id;
    assert.equal(listJson.records[0].status, "quarantined");

    const restoredPath = path.join(tmpDir, "restored.txt");
    const restoreRes = runCli(bin, ["quarantine", "restore", recId, "--to", restoredPath, "--vault", vaultDir]);
    assert.equal(restoreRes.status, 0, restoreRes.stdout + restoreRes.stderr);
    assert.equal(fs.readFileSync(restoredPath, "utf8"), eicar, "Restored content mismatch");

    const purgeRes = runCli(bin, ["quarantine", "purge", recId, "--vault", vaultDir]);
    assert.equal(purgeRes.status, 0, purgeRes.stdout + purgeRes.stderr);

    // Ed25519 signed feed round-trip (pass + fail-closed wrong pubkey)
    const feedPath = path.join(tmpDir, "test.btfeed");
    const signRes = runCli(bin, ["feed", "test-sign", feedPath]);
    assert.equal(signRes.status, 0, signRes.stdout + signRes.stderr);
    const pubkey = signRes.stdout.match(/pubkey:\s*([0-9a-f]{64})/i)?.[1];
    assert.ok(pubkey, `Missing pubkey in sign output: ${signRes.stdout}`);

    const verifyOk = runCli(bin, ["feed", "verify", feedPath, "--pubkey", pubkey, "--json"]);
    assert.equal(verifyOk.status, 0, verifyOk.stdout + verifyOk.stderr);
    const verifyJson = JSON.parse(verifyOk.stdout);
    assert.equal(verifyJson.verified, true);
    assert.ok(verifyJson.advisories >= 1, "Expected advisories >= 1 in verified feed JSON");

    const badPubkey = "0".repeat(64);
    const verifyBad = runCli(bin, ["feed", "verify", feedPath, "--pubkey", badPubkey]);
    assert.equal(verifyBad.status, 2, "Wrong pubkey must fail closed with exit code 2");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("repository assets, README screenshot links, worker allowlist, and trademark hygiene", () => {
  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  const imgLinks = [...readme.matchAll(/!\[[^\]]*\]\(([^)]+)\)|src="([^"]+\.(?:png|svg))"/g)].map((m) => m[1] || m[2]);
  assert.ok(imgLinks.length >= 5, "Expected README icon + 4 screenshots");
  for (const rel of imgLinks) {
    if (rel.startsWith("http")) continue;
    assert.ok(fs.existsSync(path.join(ROOT, rel)), `README references missing asset: ${rel}`);
  }

  const assetsDir = path.join(ROOT, "docs", "assets");
  const expectedPngs = [
    "01-dashboard.png",
    "02-finding-dialog.png",
    "03-open-ports.png",
    "04-outdated-apps-cves.png",
  ];
  for (const name of expectedPngs) {
    const size = readPngSize(path.join(assetsDir, name));
    assert.equal(size.width, 1024, `${name} width must be 1024`);
    assert.equal(size.height, 640, `${name} height must be 640`);
  }

  const workerSrc = fs.readFileSync(path.join(ROOT, "site", "worker.js"), "utf8");
  for (const name of expectedPngs) {
    assert.ok(workerSrc.includes(`"${name}"`), `site/worker.js missing ${name} in ALLOWED_SCREENSHOTS`);
  }

  const intelWf = fs.readFileSync(path.join(ROOT, ".github", "workflows", "intel-feed.yml"), "utf8");
  assert.ok(intelWf.includes('cron: "0 */2 * * *"'), "intel-feed.yml must run every 2 hours");
  assert.ok(intelWf.includes("scripts/fetch-cve-feed.mjs"), "intel-feed.yml must run fetch-cve-feed.mjs");
  assert.ok(intelWf.includes("intel-feed-latest"), "intel-feed.yml must publish rolling intel-feed-latest release");

  // Scan key text files for zero forbidden trademark/legacy name references
  const textFiles = [
    "README.md",
    "docs/ARCHITECTURE.md",
    "workspace.blood",
    "packages/cli/bt_cli.blood",
    "packages/daemon/bt_daemon.blood",
    "packages/webui/bt_webui.blood",
    "packages/core-types/bt_core.blood",
    "packages/engine-adware/bt_adw.blood",
    "packages/engine-adware/bt_adw_tests.blood",
    "packages/engine-exploit/bt_exploit.blood",
    "packages/policy/bt_policy.blood",
    "site/worker.js",
    "site/public/index.html",
    "site/public/privacy/index.html",
    "site/public/404.html",
  ];
  for (const rel of textFiles) {
    const txt = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.ok(!FORBIDDEN_RE.test(txt), `Forbidden reference found in ${rel}`);
  }
});

test("TEMP PURPOSEFUL FAILURE PROOF (run 1: ubuntu, macos, windows-main)", () => {
  assert.fail("Intentional CI failure proof for ubuntu-latest, macos-15, and windows-main");
});
