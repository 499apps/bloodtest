#!/usr/bin/env node
// Runs Node test files in parallel with immediate per-file output streaming and per-file timeout
// (no TAP interleaving, no retries, clear timeout error + process-tree cleanup).
// Usage: node scripts/run-node-tests-parallel.mjs <file1> <file2> ... [--sequential <fileX> ...]
import { spawn, spawnSync } from "node:child_process";

const args = process.argv.slice(2);
const parallelFiles = [];
const sequentialFiles = [];
let inSeq = false;
for (const a of args) {
  if (a === "--sequential") {
    inSeq = true;
    continue;
  }
  if (inSeq) sequentialFiles.push(a);
  else parallelFiles.push(a);
}

if (parallelFiles.length === 0 && sequentialFiles.length === 0) {
  console.error("Usage: node scripts/run-node-tests-parallel.mjs <test-files...> [--sequential <files...>]");
  process.exit(2);
}

const rawTimeout = Number(process.env.NODE_TEST_TIMEOUT_MS || 240000);
const timeoutMs = Number.isFinite(rawTimeout) && rawTimeout > 0 ? Math.floor(rawTimeout) : 240000;

function killTree(cp) {
  if (!cp || cp.pid == null) return;
  try {
    if (process.platform === "win32") {
      spawnSync("taskkill", ["/PID", String(cp.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      process.kill(-cp.pid, "SIGKILL");
    }
  } catch {
    try { cp.kill("SIGKILL"); } catch { /* ignore */ }
  }
}

function printResult(r) {
  const statusTag = r.timedOut ? "TIMEOUT" : `exit=${r.code}`;
  console.log(`=== ${r.file} (${(r.ms / 1000).toFixed(2)}s, ${statusTag}) ===`);
  if (r.stdout) process.stdout.write(r.stdout.endsWith("\n") ? r.stdout : r.stdout + "\n");
  if (r.stderr) process.stderr.write(r.stderr.endsWith("\n") ? r.stderr : r.stderr + "\n");
  if (r.timedOut) {
    console.log(`::error::Node test suite TIMED OUT after ${(timeoutMs / 1000).toFixed(1)}s: ${r.file}`);
  } else if (r.code !== 0) {
    console.log(`::error::Node test suite failed: ${r.file} (exit ${r.code})`);
  }
}

function runOne(file) {
  return new Promise((resolve) => {
    const start = Date.now();
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let settled = false;

    const cp = spawn(process.execPath, ["--test", file], {
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
      detached: process.platform !== "win32",
    });

    const timer = setTimeout(() => {
      if (settled) return;
      timedOut = true;
      killTree(cp);
      // Safety net in case stdout/stderr handles stay open after forced kill.
      setTimeout(() => {
        if (settled) return;
        settled = true;
        const r = { file, code: 124, signal: "SIGKILL", timedOut: true, ms: Date.now() - start, stdout, stderr };
        printResult(r);
        resolve(r);
      }, 1000).unref();
    }, timeoutMs);

    cp.stdout.on("data", (d) => { stdout += String(d); });
    cp.stderr.on("data", (d) => { stderr += String(d); });
    cp.once("close", (code, signal) => {
      clearTimeout(timer);
      if (settled) return;
      settled = true;
      const r = {
        file,
        code: timedOut ? 124 : (code ?? (signal ? 1 : 0)),
        signal,
        timedOut,
        ms: Date.now() - start,
        stdout,
        stderr,
      };
      printResult(r);
      resolve(r);
    });
  });
}

console.log(
  `Running ${parallelFiles.length} parallel + ${sequentialFiles.length} sequential Node test file(s) (timeout=${(timeoutMs / 1000).toFixed(1)}s per file)...`
);

const wallStart = Date.now();
const results = await Promise.all(parallelFiles.map((f) => runOne(f)));
for (const f of sequentialFiles) {
  results.push(await runOne(f));
}
const wallMs = Date.now() - wallStart;

const failed = results.filter((r) => r.code !== 0).length;
console.log("=== Parallel Node Test Summary ===");
for (const r of results) {
  const label = r.timedOut ? "TIMEOUT" : (r.code === 0 ? "PASS" : "FAIL");
  console.log(`  ${label.padEnd(7)} ${(r.ms / 1000).toFixed(2).padStart(7)}s  ${r.file}`);
}
console.log(`Total wall time: ${(wallMs / 1000).toFixed(2)}s (${failed} failed of ${results.length})`);
process.exit(failed === 0 ? 0 : 1);
