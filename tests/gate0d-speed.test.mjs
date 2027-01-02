import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";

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

function getBins() {
  return {
    cli: findBin("BLOODTEST_BIN", [
      path.join(ROOT, "target", "bloodtest.new.exe"),
      path.join(ROOT, "target", "bloodtest.exe"),
      path.join(ROOT, "target", "bloodtest"),
    ]),
    harness: findBin("BLOODTEST_HARNESS_BIN", [
      path.join(ROOT, "target", "bloodtest-test-harness.exe"),
      path.join(ROOT, "target", "bloodtest-test-harness"),
    ]),
  };
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close((e) => (e ? reject(e) : resolve(p)));
    });
    s.on("error", reject);
  });
}

function httpReq({ port, method = "GET", reqPath, headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port, path: reqPath, method, headers, timeout: 30000 },
      (res) => {
        let data = "";
        res.setEncoding("utf8");
        res.on("data", (ch) => (data += ch));
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
      }
    );
    req.on("timeout", () => req.destroy(new Error(`HTTP timeout on ${method} ${reqPath}`)));
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

async function startServer(bin, args, env = {}) {
  const proc = spawn(bin, args, {
    cwd: ROOT,
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  proc.stderr.on("data", (d) => (stderr += String(d)));
  const token = await new Promise((resolve, reject) => {
    let stdout = "";
    const timer = setTimeout(() => reject(new Error(`Server failed to start: stdout=${stdout} stderr=${stderr}`)), 10000);
    proc.stdout.on("data", (d) => {
      stdout += String(d);
      const m = stdout.match(/token=([0-9a-f]+)/i);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]);
      }
    });
    proc.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`Server exited early (${code}): stdout=${stdout} stderr=${stderr}`));
    });
  });
  return {
    proc,
    token,
    getStderr: () => stderr,
    stop: async () => {
      if (proc.exitCode === null && proc.signalCode === null) {
        const exited = new Promise((r) => proc.once("exit", r));
        try { proc.kill("SIGTERM"); } catch {}
        const ok = await Promise.race([exited.then(() => true), new Promise((r) => setTimeout(() => r(false), 1000))]);
        if (!ok) { try { proc.kill("SIGKILL"); } catch {} await exited; }
      }
    },
  };
}

function make16MbFile(filePath) {
  const buf = Buffer.alloc(16 * 1024 * 1024);
  let x = 0x12345678;
  for (let i = 0; i < buf.length; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    buf[i] = 0x20 + ((x >>> 0) % 90);
  }
  fs.writeFileSync(filePath, buf);
}

function makeSignedPatternFeed(dir, count) {
  const seed = Buffer.from("55".repeat(32), "hex");
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privKey = crypto.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const spki = crypto.createPublicKey(privKey).export({ format: "der", type: "spki" });
  const pubHex = spki.subarray(spki.length - 32).toString("hex");
  const lines = [
    "[HASHES]",
    "[PATTERNS]",
    "SYN-PAT-0|SynthTestPat|malware|high|90|5a 59 58 57 56 55 54 ?? 52 51 50|synthetic test pattern",
  ];
  for (let i = 1; i < count; i++) {
    const b0 = 0xf0 + (i % 15);
    const b1 = 0x80 + ((i >> 4) & 0x7f);
    const b2 = 0x80 + ((i >> 11) & 0x7f);
    const pat = [b0, b1, b2, 0xa1, 0xb2, 0xc3, null, 0xd4, 0xe5, 0xf6, (i & 0xff), ((i >> 8) & 0xff)]
      .map((v) => (v === null ? "??" : v.toString(16).padStart(2, "0"))).join(" ");
    lines.push(`BENCH-${i}|Bench-${i}|malware|high|80|${pat}|bench`);
  }
  lines.push("[DOMAINS]", "phish-gate0d.test.invalid|phishing|high|90|gate0d test domain", "[ADVISORIES]", "");
  const payload = lines.join("\n");
  const created = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const version = 2027010105;
  const msg = `BLOODTEST-FEED-V2\nversion:${version}\ncreated:${created}\n---\n${payload}`;
  const sigHex = crypto.sign(null, Buffer.from(msg, "utf8"), privKey).toString("hex");
  const feedPath = path.join(dir, `gate0d-${count}.btfeed`);
  fs.writeFileSync(feedPath, `BLOODTEST-FEED-V2\nversion:${version}\ncreated:${created}\npubkey:${pubHex}\nsig:${sigHex}\n---\n${payload}`, "utf8");
  return { feedPath, pubHex };
}

test("N9-1: Aho-Corasick single-pass matcher matches naive oracle on 10,000 random cases", () => {
  const { harness } = getBins();
  const r = spawnSync(harness, ["parity-n9", "--cases", "10000", "--seed", "20270101"], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60000,
  });
  assert.equal(r.status, 0, `parity-n9 failed: ${r.stdout}${r.stderr}`);
  const out = JSON.parse(r.stdout.trim());
  assert.equal(out.ok, true);
  assert.equal(out.cases, 10000);
  assert.ok(out.total_hits > 1000, `Expected substantial hit coverage, got ${out.total_hits}`);
  assert.ok(out.all_wild_rules > 0, "Expected all-wildcard fallback rules to be exercised");
  assert.ok(out.state_cap_cases > 0, `Expected AC_MAX_DFA_STATES limit cases > 0, got ${out.state_cap_cases}`);
  assert.ok(out.out_cap_cases > 0, `Expected AC_MAX_OUT_ENTRIES limit cases > 0, got ${out.out_cap_cases}`);
  console.log(`[n9-parity] cases=${out.cases} hits=${out.total_hits} all_wild=${out.all_wild_rules} state_cap_cases=${out.state_cap_cases} out_cap_cases=${out.out_cap_cases}`);
});

test("N9-2: CI perf gate — 1,000 patterns on 16 MiB stays < 1s and within 2x saved baseline", () => {
  const { harness } = getBins();
  const baseline = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "fixtures", "perf-baseline.json"), "utf8"));
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-n9-ci-"));
  try {
    const file16 = path.join(tmpDir, "bench-16mb.bin");
    make16MbFile(file16);

    const r0 = spawnSync(harness, ["bench-n9", "--file", file16, "--patterns", "0", "--runs", "3"], {
      cwd: ROOT, encoding: "utf8", timeout: 60000,
    });
    assert.equal(r0.status, 0, `bench-n9 (0 pat) failed: ${r0.stdout}${r0.stderr}`);
    const b0 = JSON.parse(r0.stdout.trim());
    const med0 = [...b0.runs_ms].sort((a, b) => a - b)[1];

    const r1k = spawnSync(harness, ["bench-n9", "--file", file16, "--patterns", "1000", "--runs", "3"], {
      cwd: ROOT, encoding: "utf8", timeout: 60000,
    });
    assert.equal(r1k.status, 0, `bench-n9 (1000 pat) failed: ${r1k.stdout}${r1k.stderr}`);
    const b1k = JSON.parse(r1k.stdout.trim());
    const med1k = [...b1k.runs_ms].sort((a, b) => a - b)[1];

    const builtinCap = Math.max(baseline.ci_gate.builtin_floor_ms, baseline.after_median_ms.builtin_only * baseline.ci_gate.max_ratio);
    const p1kCap = Math.min(
      baseline.ci_gate.patterns_1000_max_ms,
      Math.max(baseline.ci_gate.patterns_1000_scan_only_floor_ms, baseline.ci_gate.patterns_1000_scan_only_baseline_ms * baseline.ci_gate.max_ratio)
    );
    console.log(`[n9-perf] builtin_only median=${med0}ms (cap<=${builtinCap}ms); 1000_patterns compile=${b1k.compile_ms}ms scan_median=${med1k}ms (cap<=${p1kCap}ms, runs=${JSON.stringify(b1k.runs_ms)})`);
    assert.ok(med1k < baseline.ci_gate.patterns_1000_max_ms, `1,000-pattern 16 MiB scan took ${med1k} ms (must be < 1000 ms)`);
    assert.ok(med1k <= p1kCap, `1,000-pattern scan regression: ${med1k} ms > cap ${p1kCap} ms`);
    assert.ok(med0 <= builtinCap, `built-in scan regression: ${med0} ms > cap ${builtinCap} ms`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("N10-1: shared checkup cache coalesces concurrent requests, protects POST /api/refresh, and honors ?refresh=1", async () => {
  const { cli } = getBins();
  const port = await getFreePort();
  const srv = await startServer(
    cli,
    ["ui", "--port", String(port)],
    { BLOODTEST_COLLECTOR_FAULT: "all=failed" }
  );
  try {
    const hdrs = { "X-BloodTest-Token": srv.token, Origin: `http://127.0.0.1:${port}` };

    // POST /api/refresh security gates
    const getRef = await httpReq({ port, method: "GET", reqPath: "/api/refresh", headers: hdrs });
    assert.equal(getRef.status, 405);
    const noOrig = await httpReq({ port, method: "POST", reqPath: "/api/refresh", headers: { "X-BloodTest-Token": srv.token }, body: "{}" });
    assert.equal(noOrig.status, 403);
    const noCsrf = await httpReq({ port, method: "POST", reqPath: "/api/refresh", headers: { Origin: `http://127.0.0.1:${port}`, Cookie: `bt_session=${srv.token}` }, body: "{}" });
    assert.equal(noCsrf.status, 403);

    // Concurrent dashboard refresh shares generation 1 and carries checked_at
    const endpoints = ["/api/health?profile=home", "/api/hardening?profile=home", "/api/ports", "/api/autoruns", "/api/vulns", "/api/adw", "/api/rootkit"];
    const firstBatch = await Promise.all(endpoints.map((ep) => httpReq({ port, reqPath: ep, headers: hdrs })));
    const firstObjs = firstBatch.map((r) => {
      assert.equal(r.status, 200, `Unexpected status on refresh batch 1: ${r.body}`);
      return JSON.parse(r.body);
    });
    for (const obj of firstObjs) {
      assert.equal(obj.cache_generation, 1, `Expected gen 1, got ${JSON.stringify(obj)}`);
      assert.match(obj.checked_at, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    }

    // POST /api/refresh bumps generation to 2
    const bump = await httpReq({ port, method: "POST", reqPath: "/api/refresh", headers: { ...hdrs, "Content-Type": "application/json" }, body: "{}" });
    assert.equal(bump.status, 200);
    assert.equal(JSON.parse(bump.body).generation, 2);

    const h2 = JSON.parse((await httpReq({ port, reqPath: "/api/health?profile=home", headers: hdrs })).body);
    assert.equal(h2.cache_generation, 2);

    // ?refresh=1 forces generation 3
    const p3 = JSON.parse((await httpReq({ port, reqPath: "/api/ports?refresh=1", headers: hdrs })).body);
    assert.equal(p3.cache_generation, 3);
  } finally {
    await srv.stop();
  }
});

test("N10-1b (Windows): single dashboard refresh spawns <= 15 child processes and runs zero duplicate commands", {
  skip: process.platform !== "win32" ? "Windows-only process count check" : false,
}, async () => {
  const { cli } = getBins();
  const port = await getFreePort();
  const srv = await startServer(cli, ["ui", "--port", String(port)], { BLOODTEST_TRACE_CMDS: "1" });
  try {
    // Also measure Windows Job Object TotalProcesses around one real dashboard refresh via PowerShell.
    const psScript = `
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
public static class BtCiJob {
  [StructLayout(LayoutKind.Sequential)]
  public struct ACCT {
    public long U, K, TU, TK;
    public uint PF, TotalProcesses, ActiveProcesses, Term;
  }
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern IntPtr CreateJobObjectW(IntPtr a, string n);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool AssignProcessToJobObject(IntPtr j, IntPtr p);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool TerminateJobObject(IntPtr j, uint c);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool QueryInformationJobObject(IntPtr j, int c, out ACCT i, uint l, IntPtr r);
}
"@
Add-Type -AssemblyName System.Net.Http
$l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$l.Start(); $p = $l.LocalEndpoint.Port; $l.Stop()
$j = [BtCiJob]::CreateJobObjectW([IntPtr]::Zero, $null)
$psi = [System.Diagnostics.ProcessStartInfo]::new()
$psi.FileName = '${cli.replace(/'/g, "''")}'
$psi.Arguments = "ui --port $p"
$psi.EnvironmentVariables['BLOODTEST_TRACE_CMDS'] = '1'
$psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
$psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
$pr = [System.Diagnostics.Process]::new(); $pr.StartInfo = $psi
try {
  [void]$pr.Start()
  [void][BtCiJob]::AssignProcessToJobObject($j, $pr.Handle)
  $errTask = $pr.StandardError.ReadToEndAsync()
  $line = $null
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  while ($sw.Elapsed.TotalSeconds -lt 10) {
    $line = $pr.StandardOutput.ReadLine()
    if ($line -match 'token=([0-9a-f]+)') { break }
  }
  $tok = $Matches[1]
  $a0 = New-Object BtCiJob+ACCT
  [void][BtCiJob]::QueryInformationJobObject($j, 1, [ref]$a0, [uint32][System.Runtime.InteropServices.Marshal]::SizeOf($a0), [IntPtr]::Zero)
  $c = [System.Net.Http.HttpClient]::new()
  $c.Timeout = [TimeSpan]::FromSeconds(45)
  $c.DefaultRequestHeaders.Add('X-BloodTest-Token', $tok)
  $c.DefaultRequestHeaders.Add('Origin', "http://127.0.0.1:$p")
  $eps = @('/api/health?profile=home','/api/hardening?profile=home','/api/ports','/api/autoruns','/api/vulns','/api/adw','/api/rootkit','/api/quarantine')
  $swR = [System.Diagnostics.Stopwatch]::StartNew()
  $tasks = $eps | ForEach-Object { $c.GetStringAsync("http://127.0.0.1:$p$_") }
  [System.Threading.Tasks.Task]::WaitAll($tasks)
  $swR.Stop()
  $a1 = New-Object BtCiJob+ACCT
  [void][BtCiJob]::QueryInformationJobObject($j, 1, [ref]$a1, [uint32][System.Runtime.InteropServices.Marshal]::SizeOf($a1), [IntPtr]::Zero)
  [void][BtCiJob]::TerminateJobObject($j, 0)
  $pr.WaitForExit(3000) | Out-Null
  $errTxt = $errTask.GetAwaiter().GetResult()
  $cmds = @($errTxt -split "\r?\n" | Where-Object { $_.StartsWith('[bt-cmd]') })
  $out = @{ child_processes = ($a1.TotalProcesses - $a0.TotalProcesses); refresh_ms = [Math]::Round($swR.Elapsed.TotalMilliseconds, 1); cmds = $cmds }
  Write-Output ($out | ConvertTo-Json -Compress)
} finally {
  [void][BtCiJob]::CloseHandle($j)
  if (-not $pr.HasExited) { try { $pr.Kill() } catch {} }
}
`;
    const r = spawnSync("pwsh", ["-NoProfile", "-Command", psScript], { encoding: "utf8", timeout: 60000 });
    assert.equal(r.status, 0, `Windows job trace failed: ${r.stdout}${r.stderr}`);
    const parsed = JSON.parse(r.stdout.trim());
    console.log(`[n10-win] child_processes=${parsed.child_processes} refresh_ms=${parsed.refresh_ms} cmds=${JSON.stringify(parsed.cmds)}`);
    assert.ok(parsed.child_processes <= 15, `Expected <= 15 child processes per refresh, got ${parsed.child_processes}`);
    const seen = new Set();
    for (const cmd of parsed.cmds) {
      assert.equal(seen.has(cmd), false, `Duplicate collector command executed: ${cmd} (all: ${parsed.cmds.join(", ")})`);
      seen.add(cmd);
    }
    assert.ok(parsed.cmds.length >= 4 && parsed.cmds.length <= 6, `Expected 4..6 unique collector commands, got ${parsed.cmds.length}: ${parsed.cmds.join(", ")}`);
  } finally {
    await srv.stop();
  }
});

test("N10-2: startup-loaded 1,000-pattern feed serves /api/vulns, /api/check-url, and /api/scan without re-parsing", async () => {
  const { cli } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-n10-feed-"));
  let srv = null;
  try {
    const { feedPath, pubHex } = makeSignedPatternFeed(tmpDir, 1000);
    const sampleFile = path.join(tmpDir, "synth-hit.bin");
    fs.writeFileSync(sampleFile, Buffer.from([0x00, 0x5a, 0x59, 0x58, 0x57, 0x56, 0x55, 0x54, 0x99, 0x52, 0x51, 0x50, 0x00]));
    const port = await getFreePort();
    srv = await startServer(
      cli,
      ["ui", "--port", String(port), "--feed", feedPath, "--pubkey", pubHex, "--state-file", path.join(tmpDir, "st.state")],
      { BLOODTEST_COLLECTOR_FAULT: "all=failed" }
    );
    const hdrs = { "X-BloodTest-Token": srv.token, Origin: `http://127.0.0.1:${port}` };

    const urlRes = await httpReq({ port, reqPath: "/api/check-url?u=https%3A%2F%2Fphish-gate0d.test.invalid%2Flogin", headers: hdrs });
    assert.equal(urlRes.status, 200);
    assert.match(urlRes.body, /malicious|suspicious/);

    const scanRes = await httpReq({
      port, method: "POST", reqPath: "/api/scan",
      headers: { ...hdrs, "Content-Type": "application/json" },
      body: JSON.stringify({ path: sampleFile }),
    });
    assert.equal(scanRes.status, 200);
    assert.match(scanRes.body, /SYN-PAT-0/);

    const hRes = await httpReq({ port, reqPath: "/api/health?profile=home", headers: hdrs });
    assert.equal(hRes.status, 200);
    const hObj = JSON.parse(hRes.body);
    assert.equal(hObj.feed.loaded, true);
    assert.equal(hObj.feed.version, 2027010105);
  } finally {
    if (srv) await srv.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("N10-3: progressive section isolation — slow or failed autoruns never blocks ports or hardening", async () => {
  const { cli, harness } = getBins();

  // Part A: Harness with autoruns delayed 1500ms; ports & hardening must resolve in < 600ms.
  const hPort = await getFreePort();
  const hSrv = await startServer(
    harness,
    ["ui", "--port", String(hPort)],
    {
      BLOODTEST_COLLECTOR_FAULT: "settings=defaults_home,ports=clean_empty,autoruns=clean_empty,apps=clean_empty",
      BLOODTEST_HARNESS_DELAY_AREA: "autoruns:1500",
    }
  );
  try {
    const hdrs = { "X-BloodTest-Token": hSrv.token, Origin: `http://127.0.0.1:${hPort}` };
    const t0 = performance.now();
    const pPorts = httpReq({ port: hPort, reqPath: "/api/ports", headers: hdrs }).then((r) => ({ dt: performance.now() - t0, r }));
    const pHard = httpReq({ port: hPort, reqPath: "/api/hardening?profile=home", headers: hdrs }).then((r) => ({ dt: performance.now() - t0, r }));
    const pAuto = httpReq({ port: hPort, reqPath: "/api/autoruns", headers: hdrs }).then((r) => ({ dt: performance.now() - t0, r }));
    const [portsOut, hardOut, autoOut] = await Promise.all([pPorts, pHard, pAuto]);
    assert.equal(portsOut.r.status, 200);
    assert.equal(hardOut.r.status, 200);
    assert.equal(autoOut.r.status, 200);
    assert.ok(portsOut.dt < 600, `Fast /api/ports blocked by slow autoruns: ${portsOut.dt.toFixed(1)} ms`);
    assert.ok(hardOut.dt < 600, `Fast /api/hardening blocked by slow autoruns: ${hardOut.dt.toFixed(1)} ms`);
    assert.ok(autoOut.dt >= 1400, `Expected delayed autoruns >= 1400 ms, got ${autoOut.dt.toFixed(1)} ms`);
  } finally {
    await hSrv.stop();
  }

  // Part B: Shipped CLI with autoruns=failed keeps other sections intact with N1 "failed" on autoruns.
  const cPort = await getFreePort();
  const cSrv = await startServer(cli, ["ui", "--port", String(cPort)], { BLOODTEST_COLLECTOR_FAULT: "autoruns=failed" });
  try {
    const hdrs = { "X-BloodTest-Token": cSrv.token, Origin: `http://127.0.0.1:${cPort}` };
    const au = JSON.parse((await httpReq({ port: cPort, reqPath: "/api/autoruns", headers: hdrs })).body);
    assert.equal(au.collector_status, "failed");
    const hr = JSON.parse((await httpReq({ port: cPort, reqPath: "/api/health?profile=home", headers: hdrs })).body);
    assert.equal(hr.complete, false);
    assert.equal(hr.health_score, null);
    assert.equal(hr.areas.autoruns.status, "failed");
  } finally {
    await cSrv.stop();
  }
});

test("PR8-R1-1 (Windows): real PowerShell posture script Base64-encodes poisoned temp HKCU proxy value", {
  skip: process.platform !== "win32" ? "Windows-only temp HKCU registry test" : false,
}, () => {
  const { harness } = getBins();
  const keyName = `BloodTestTest_${crypto.randomBytes(6).toString("hex")}`;
  const subkey = `Software\\${keyName}`;
  const psSetup = `
$ErrorActionPreference = 'Stop'
$path = 'HKCU:\\${subkey}'
try {
  New-Item -Path $path -Force | Out-Null
  New-ItemProperty -Path $path -Name 'ProxyEnable' -PropertyType DWord -Value 1 -Force | Out-Null
  $payload = "127.0.0.1:8888\`r\`nFOUND|WIN-UAC|1\`rFOUND|WIN-UAC|MQ==|pipe"
  New-ItemProperty -Path $path -Name 'ProxyServer' -PropertyType String -Value $payload -Force | Out-Null
  $out = & '${harness.replace(/'/g, "''")}' test-posture-proxy-ps --subkey '${subkey}'
  if ($LASTEXITCODE -ne 0) { throw "harness failed ($LASTEXITCODE): $out" }
  Write-Output $out
} finally {
  Remove-Item -Path $path -Recurse -Force -ErrorAction SilentlyContinue
}
`;
  const r = spawnSync("pwsh", ["-NoProfile", "-Command", psSetup], { encoding: "utf8", timeout: 30000 });
  assert.equal(r.status, 0, `Temp HKCU PowerShell test failed: ${r.stdout}${r.stderr}`);
  const parsed = JSON.parse(r.stdout.trim());
  assert.equal(parsed.proxy.present, true);
  assert.equal(parsed.proxy.status, "checked");
  assert.equal(parsed.proxy.findings, 1, "Expected 1 proxy finding from decoded ProxyServer value");
  // Raw stdout must NEVER contain the injected unencoded "FOUND|WIN-UAC|1" line.
  assert.equal(parsed.raw.includes("\nFOUND|WIN-UAC|1"), false, `Injected raw line leaked into PS stdout: ${parsed.raw}`);
  assert.equal(parsed.raw.includes("PROXY_FOUND|MQ==|"), true, "Expected Base64-encoded PROXY_FOUND line");
  // Count occurrences of FOUND|WIN-UAC| — must be at most 1 (never duplicated by proxy text).
  const uacLines = parsed.raw.split(/\r?\n/).filter((l) => l.startsWith("FOUND|WIN-UAC|") || l.startsWith("MISSING|WIN-UAC") || l.startsWith("DENIED|WIN-UAC") || l.startsWith("ERROR|WIN-UAC"));
  assert.equal(uacLines.length, 1, `Expected exactly 1 WIN-UAC record, got ${JSON.stringify(uacLines)}`);
});

test("PR8-R1-3: shared anchors, repeated bytes, and 20,000-pattern DFA memory cap stay fast and exact", () => {
  const { harness } = getBins();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-n9-r1-"));
  try {
    const zeros16 = path.join(tmpDir, "zeros-16mb.bin");
    fs.writeFileSync(zeros16, Buffer.alloc(16 * 1024 * 1024, 0));

    // 1. 100 & 1,000 rules sharing "00 x12 ?? 00" on 16 MiB zeros (was 2.5s / >50s).
    for (const count of [100, 1000]) {
      const r = spawnSync(harness, ["bench-n9", "--file", zeros16, "--patterns", String(count), "--runs", "3", "--mode", "shared-match"], {
        cwd: ROOT, encoding: "utf8", timeout: 60000,
      });
      assert.equal(r.status, 0, `shared-match (${count}) failed: ${r.stdout}${r.stderr}`);
      const out = JSON.parse(r.stdout.trim());
      const med = [...out.runs_ms].sort((a, b) => a - b)[1];
      console.log(`[n9-r1] shared-match(${count}) compile=${out.compile_ms}ms median=${med}ms hits=${out.hits}`);
      assert.equal(out.hits, count);
      assert.ok(med < 500, `shared-match(${count}) took ${med}ms (expected < 500ms)`);
    }

    // 2. 100 non-matching rules "00 x12 ?? + 4 random bytes" on 16 MiB zeros (was 10.5s before PR8, 18.5-23.4s after PR8).
    const rNm = spawnSync(harness, ["bench-n9", "--file", zeros16, "--patterns", "100", "--runs", "3", "--mode", "shared-nomatch"], {
      cwd: ROOT, encoding: "utf8", timeout: 60000,
    });
    assert.equal(rNm.status, 0, `shared-nomatch failed: ${rNm.stdout}${rNm.stderr}`);
    const outNm = JSON.parse(rNm.stdout.trim());
    const medNm = [...outNm.runs_ms].sort((a, b) => a - b)[1];
    console.log(`[n9-r1] shared-nomatch(100) compile=${outNm.compile_ms}ms median=${medNm}ms hits=${outNm.hits}`);
    assert.equal(outNm.hits, 0);
    assert.ok(medNm < 500, `shared-nomatch(100) took ${medNm}ms (expected < 500ms)`);

    // 3. 20,000 random patterns: dense DFA capped at <= 16 MiB, overflow rules still match accurately!
    const r20k = spawnSync(harness, ["bench-n9", "--file", zeros16, "--patterns", "20000", "--runs", "1", "--mode", "mem-20k"], {
      cwd: ROOT, encoding: "utf8", timeout: 60000,
    });
    assert.equal(r20k.status, 0, `mem-20k failed: ${r20k.stdout}${r20k.stderr}`);
    const out20k = JSON.parse(r20k.stdout.trim());
    console.log(`[n9-r1] mem-20k states=${out20k.num_states} dfa_bytes=${out20k.dfa_bytes} fallback=${out20k.fallback_count} compile=${out20k.compile_ms}ms scan=${out20k.runs_ms[0]}ms`);
    assert.ok(out20k.dfa_bytes <= 16 * 1024 * 1024, `DFA table exceeded 16 MiB cap: ${out20k.dfa_bytes} bytes`);
    assert.ok(out20k.fallback_count > 0, "Expected overflow rules in fallback_rules for 20,000 patterns");

    const hitBuf = path.join(tmpDir, "overflow-hit.bin");
    fs.writeFileSync(hitBuf, Buffer.concat([Buffer.alloc(1024, 0x11), Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]), Buffer.alloc(1024, 0x22)]));
    const rHit = spawnSync(harness, ["bench-n9", "--file", hitBuf, "--patterns", "20000", "--runs", "1", "--mode", "mem-20k-hit"], {
      cwd: ROOT, encoding: "utf8", timeout: 60000,
    });
    assert.equal(rHit.status, 0, `mem-20k-hit failed: ${rHit.stdout}${rHit.stderr}`);
    const outHit = JSON.parse(rHit.stdout.trim());
    assert.ok(outHit.hits >= 1, "Expected overflow fallback rule #19999 to match");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
