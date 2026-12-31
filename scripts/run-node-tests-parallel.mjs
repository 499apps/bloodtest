#!/usr/bin/env node
// Runs Node test files in parallel with per-file buffered TAP output (zero interleaving, zero retries).
// Usage: node scripts/run-node-tests-parallel.mjs <file1> <file2> ... [--sequential <fileX> ...]
import { spawn } from "node:child_process";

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

function runOne(file) {
  return new Promise((resolve) => {
    const start = Date.now();
    const cp = spawn(process.execPath, ["--test", file], {
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    cp.stdout.on("data", (d) => { stdout += String(d); });
    cp.stderr.on("data", (d) => { stderr += String(d); });
    cp.once("close", (code, signal) => {
      resolve({
        file,
        code: code ?? (signal ? 1 : 0),
        signal,
        ms: Date.now() - start,
        stdout,
        stderr,
      });
    });
  });
}

const wallStart = Date.now();
const results = await Promise.all(parallelFiles.map((f) => runOne(f)));
for (const f of sequentialFiles) {
  results.push(await runOne(f));
}
const wallMs = Date.now() - wallStart;

let failed = 0;
for (const r of results) {
  console.log(`=== ${r.file} (${(r.ms / 1000).toFixed(2)}s, exit=${r.code}) ===`);
  if (r.stdout) process.stdout.write(r.stdout.endsWith("\n") ? r.stdout : r.stdout + "\n");
  if (r.stderr) process.stderr.write(r.stderr.endsWith("\n") ? r.stderr : r.stderr + "\n");
  if (r.code !== 0) {
    console.log(`::error::Node test suite failed: ${r.file} (exit ${r.code})`);
    failed++;
  }
}

console.log("=== Parallel Node Test Summary ===");
for (const r of results) {
  console.log(`  ${r.code === 0 ? "PASS" : "FAIL"}  ${(r.ms / 1000).toFixed(2).padStart(7)}s  ${r.file}`);
}
console.log(`Total wall time: ${(wallMs / 1000).toFixed(2)}s (${failed} failed of ${results.length})`);
process.exit(failed === 0 ? 0 : 1);
