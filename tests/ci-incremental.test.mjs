import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  GATE0B_PART_1_TESTS,
  GATE0B_PART_2_TESTS,
  getGate0bPart,
  shouldRunGate0bTest,
  validateGate0bShards,
} from "./gate0b-shards.mjs";
import {
  computeFingerprint,
  evaluateGate,
  isExcludedForWindowsMacos,
  shouldForceFullRun,
  verifyMarkerFile,
} from "../scripts/ci-plan.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

test("Gate 0b shard guard: every test in gate0b-reliability.test.mjs is in exactly one part", () => {
  const src = fs.readFileSync(path.join(ROOT, "tests", "gate0b-reliability.test.mjs"), "utf8");
  const res = validateGate0bShards(src);
  assert.deepEqual(res.errors, [], `Gate 0b shard errors:\n${res.errors.join("\n")}`);
  assert.equal(res.part1Count + res.part2Count, res.total);
  assert.ok(res.part1Count >= 1 && res.part2Count >= 1);

  assert.equal(getGate0bPart(undefined), null);
  assert.equal(getGate0bPart(""), null);
  assert.equal(getGate0bPart("1"), 1);
  assert.equal(getGate0bPart("2"), 2);
  assert.throws(() => getGate0bPart("3"), /Invalid BLOODTEST_GATE0B_PART/);

  assert.equal(shouldRunGate0bTest(GATE0B_PART_1_TESTS[0], 1), true);
  assert.equal(shouldRunGate0bTest(GATE0B_PART_1_TESTS[0], 2), false);
  assert.equal(shouldRunGate0bTest(GATE0B_PART_2_TESTS[0], 1), false);
  assert.equal(shouldRunGate0bTest(GATE0B_PART_2_TESTS[0], 2), true);
  assert.equal(shouldRunGate0bTest(GATE0B_PART_1_TESTS[0], null), true);
  assert.throws(() => shouldRunGate0bTest("unassigned test title", 1), /not assigned to any shard/);
});

test("Gate 0b shard guard catches unassigned, duplicate, stale, and bare test() additions", () => {
  const baseSrc = `
partTest("alpha", () => {});
partTest("beta", () => {});
`;
  assert.deepEqual(validateGate0bShards(baseSrc, ["alpha"], ["beta"]).errors, []);

  // Added test not in any part (0 parts)
  const missingRes = validateGate0bShards(baseSrc + `\npartTest("gamma", () => {});\n`, ["alpha"], ["beta"]);
  assert.ok(missingRes.errors.some((e) => e.includes("NO shard") && e.includes("gamma")), missingRes.errors.join("\n"));

  // Test in both parts (2 parts)
  const dupRes = validateGate0bShards(baseSrc, ["alpha", "beta"], ["beta"]);
  assert.ok(dupRes.errors.some((e) => e.includes("BOTH shards") && e.includes("beta")), dupRes.errors.join("\n"));

  // Direct bare test(...) call bypassing partTest(...)
  const bareRes = validateGate0bShards(baseSrc + `\ntest("sneaky", () => {});\n`, ["alpha"], ["beta"]);
  assert.ok(bareRes.errors.some((e) => e.includes("bypasses partTest")), bareRes.errors.join("\n"));

  // Stale entry in shard list
  const staleRes = validateGate0bShards(baseSrc, ["alpha", "ghost"], ["beta"]);
  assert.ok(staleRes.errors.some((e) => e.includes("Stale entry") && e.includes("ghost")), staleRes.errors.join("\n"));
});

test("ci-plan fingerprint includes all files by default and excludes only the reviewed list", () => {
  const excludedSamples = [
    "README.md",
    "AGENTS.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/PLAN.md",
    "docs/assets/01.png",
    "evidence/ci-incremental/summary.md",
    "site/public/index.html",
    "browser-guard/README.md",
    ".github/pull_request_template.md",
    ".github/CODEOWNERS",
    ".github/workflows/intel-feed.yml",
    "scripts/fetch-cve-feed.mjs",
  ];
  for (const f of excludedSamples) {
    assert.equal(isExcludedForWindowsMacos(f), true, `Expected excluded: ${f}`);
  }

  const includedSamples = [
    "unknown-root-file.txt",
    "packages/cli/bt_cli.blood",
    "packages/cli/README.md",
    "tests/ui-ux.test.mjs",
    "scripts/ci-plan.mjs",
    "scripts/run-node-tests-parallel.mjs",
    "scripts/test-all.ps1",
    ".github/workflows/ci.yml",
    "Blood.toml",
    "browser-guard/manifest.json",
  ];
  for (const f of includedSamples) {
    assert.equal(isExcludedForWindowsMacos(f), false, `Expected INCLUDED: ${f}`);
  }

  const baseTree = [
    "100644 blob 1111111111111111111111111111111111111111\tBlood.toml",
    "100644 blob 2222222222222222222222222222222222222222\tREADME.md",
    "100644 blob 3333333333333333333333333333333333333333\tdocs/PLAN.md",
  ].join("\n");

  const docsChangedTree = [
    "100644 blob 1111111111111111111111111111111111111111\tBlood.toml",
    "100644 blob aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\tREADME.md",
    "100644 blob bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\tdocs/PLAN.md",
    "100644 blob cccccccccccccccccccccccccccccccccccccccc\tevidence/run.txt",
  ].join("\n");

  const unknownRootTree = baseTree + "\n100644 blob 4444444444444444444444444444444444444444\tnew-unknown.txt";
  const nestedMdTree = baseTree + "\n100644 blob 5555555555555555555555555555555555555555\tpackages/cli/README.md";

  const fpBase = computeFingerprint(baseTree, { group: "windows", bloodVersion: "0.0.28" });
  const fpDocs = computeFingerprint(docsChangedTree, { group: "windows", bloodVersion: "0.0.28" });
  const fpUnknown = computeFingerprint(unknownRootTree, { group: "windows", bloodVersion: "0.0.28" });
  const fpNestedMd = computeFingerprint(nestedMdTree, { group: "windows", bloodVersion: "0.0.28" });
  const fpMac = computeFingerprint(baseTree, { group: "macos", bloodVersion: "0.0.28" });

  assert.equal(fpDocs.fingerprint, fpBase.fingerprint, "Excluded-only changes must keep same fingerprint");
  assert.notEqual(fpUnknown.fingerprint, fpBase.fingerprint, "New unknown root file must change fingerprint");
  assert.notEqual(fpNestedMd.fingerprint, fpBase.fingerprint, "Nested .md must change fingerprint");
  assert.notEqual(fpMac.fingerprint, fpBase.fingerprint, "Windows and macOS fingerprints must be distinct");
});

test("ci-plan marker verification, force-full triggers, and CI Gate enforcement", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-ci-plan-"));
  try {
    const markerPath = path.join(tmpDir, "windows.json");
    assert.equal(verifyMarkerFile(markerPath, { group: "windows", expectedFingerprint: "abc" }).ok, false);

    fs.writeFileSync(markerPath, "{bad json", "utf8");
    assert.equal(verifyMarkerFile(markerPath, { group: "windows", expectedFingerprint: "abc" }).ok, false);

    const valid = {
      schema: "v1",
      group: "windows",
      fingerprint: "abc123",
      run_id: "12345",
      run_url: "https://github.com/499apps/bloodtest/actions/runs/12345",
      head_sha: "deadbeef",
    };
    fs.writeFileSync(markerPath, JSON.stringify(valid), "utf8");
    assert.equal(verifyMarkerFile(markerPath, { group: "windows", expectedFingerprint: "abc123" }).ok, true);
    assert.equal(verifyMarkerFile(markerPath, { group: "windows", expectedFingerprint: "other" }).ok, false);
    assert.equal(verifyMarkerFile(markerPath, { group: "macos", expectedFingerprint: "abc123" }).ok, false);

    fs.writeFileSync(markerPath, JSON.stringify({ ...valid, run_url: "http://evil.example/run" }), "utf8");
    assert.equal(verifyMarkerFile(markerPath, { group: "windows", expectedFingerprint: "abc123" }).ok, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  assert.equal(shouldForceFullRun({ eventName: "push", ref: "refs/heads/main", labelsJson: "[]" }).force, true);
  assert.equal(shouldForceFullRun({ eventName: "workflow_dispatch", ref: "refs/heads/x", labelsJson: "[]" }).force, true);
  assert.equal(shouldForceFullRun({ eventName: "pull_request", ref: "refs/pull/1/merge", labelsJson: '["full-ci"]' }).force, true);
  assert.equal(shouldForceFullRun({ eventName: "pull_request", ref: "refs/pull/1/merge", labelsJson: '["bug"]' }).force, false);

  const prevUrl = "https://github.com/499apps/bloodtest/actions/runs/999";

  // 1) All ran and passed -> pass
  const gPass = evaluateGate({
    PLAN_RESULT: "success",
    LINUX_RESULT: "success",
    RUN_WINDOWS: "true",
    SKIP_WINDOWS: "false",
    WINDOWS_CORE_RESULT: "success",
    WINDOWS_GATE0B_RESULT: "success",
    WINDOWS_N2_RESULT: "success",
    RUN_MACOS: "true",
    SKIP_MACOS: "false",
    MACOS_BLOOD_RESULT: "success",
    MACOS_NODE_RESULT: "success",
  });
  assert.equal(gPass.ok, true);
  assert.match(gPass.markdown, /\| Windows \(`windows-latest`\) \| ran \|/);
  assert.match(gPass.markdown, /\| macOS \(`macos-15`\) \| ran \|/);

  // 2) Authorized exact-marker skip -> pass with run link
  const gSkip = evaluateGate({
    PLAN_RESULT: "success",
    LINUX_RESULT: "success",
    RUN_WINDOWS: "false",
    SKIP_WINDOWS: "true",
    WINDOWS_PREV_RUN: prevUrl,
    WINDOWS_CORE_RESULT: "skipped",
    WINDOWS_GATE0B_RESULT: "skipped",
    WINDOWS_N2_RESULT: "skipped",
    RUN_MACOS: "false",
    SKIP_MACOS: "true",
    MACOS_PREV_RUN: prevUrl,
    MACOS_BLOOD_RESULT: "skipped",
    MACOS_NODE_RESULT: "skipped",
  });
  assert.equal(gSkip.ok, true);
  assert.match(gSkip.markdown, /skipped: already passed in run https:\/\/github\.com\/499apps\/bloodtest\/actions\/runs\/999/);

  // 3) Unauthorized skip (e.g. Windows skipped when run_windows=true) -> FAIL
  const gBadSkip = evaluateGate({
    PLAN_RESULT: "success",
    LINUX_RESULT: "success",
    RUN_WINDOWS: "true",
    SKIP_WINDOWS: "false",
    WINDOWS_CORE_RESULT: "skipped",
    WINDOWS_GATE0B_RESULT: "success",
    WINDOWS_N2_RESULT: "success",
    RUN_MACOS: "false",
    SKIP_MACOS: "true",
    MACOS_PREV_RUN: prevUrl,
    MACOS_BLOOD_RESULT: "skipped",
    MACOS_NODE_RESULT: "skipped",
  });
  assert.equal(gBadSkip.ok, false);

  // 4) Plan failure -> FAIL even if all other jobs succeeded
  const gPlanFail = evaluateGate({
    PLAN_RESULT: "failure",
    LINUX_RESULT: "success",
    RUN_WINDOWS: "",
    SKIP_WINDOWS: "",
    WINDOWS_CORE_RESULT: "success",
    WINDOWS_GATE0B_RESULT: "success",
    WINDOWS_N2_RESULT: "success",
    RUN_MACOS: "",
    SKIP_MACOS: "",
    MACOS_BLOOD_RESULT: "success",
    MACOS_NODE_RESULT: "success",
  });
  assert.equal(gPlanFail.ok, false);
});

test("ci.yml invariants: Plan, CI Gate, exact cache keys (no restore-keys), no paths filter, Gate 0b split", () => {
  const ciSrc = fs.readFileSync(path.join(ROOT, ".github", "workflows", "ci.yml"), "utf8");

  assert.match(ciSrc, /^\s*name:\s*Plan\s*$/m, "ci.yml must have a job named 'Plan'");
  assert.match(ciSrc, /^\s*name:\s*CI Gate\s*$/m, "ci.yml must keep the required job named 'CI Gate'");
  assert.equal(/restore-keys\s*:/i.test(ciSrc), false, "ci.yml must NEVER use restore-keys for pass markers");
  assert.equal(/^\s{2}paths(-ignore)?:/m.test(ciSrc), false, "ci.yml must NEVER use workflow-level paths/paths-ignore filters");
  assert.match(ciSrc, /labeled/, "ci.yml pull_request trigger must include 'labeled' for full-ci label");
  assert.match(ciSrc, /BLOODTEST_GATE0B_PART\s*=\s*"\$\{\{\s*matrix\.part\s*\}\}"/, "windows-gate0b must wire BLOODTEST_GATE0B_PART to matrix.part");
  assert.match(ciSrc, /part:\s*\[1,\s*2\]/, "windows-gate0b must run exactly parts [1, 2]");
  assert.match(ciSrc, /Blood \(macos-15\) Blood Tests/, "macOS Blood job must be split with clear name");
  assert.match(ciSrc, /Blood \(macos-15\) Node Tests/, "macOS Node job must be split with clear name");
  assert.match(ciSrc, /needs\.windows-core\.result == 'success' && needs\.windows-gate0b\.result == 'success' && needs\.windows-n2\.result == 'success'/, "Windows marker must require ALL Windows jobs to pass");
  assert.match(ciSrc, /needs\.macos-blood\.result == 'success' && needs\.macos-node\.result == 'success'/, "macOS marker must require ALL macOS jobs to pass");
  assert.match(ciSrc, /needs\.plan\.result != 'success' \|\| needs\.plan\.outputs\.run_windows != 'false'/, "Windows must run if Plan fails");
  assert.match(ciSrc, /needs\.plan\.result != 'success' \|\| needs\.plan\.outputs\.run_macos != 'false'/, "macOS must run if Plan fails");

  // Linux job must NOT wait on Plan.
  const linuxStart = ciSrc.indexOf("\n  linux:");
  assert.ok(linuxStart !== -1, "Missing linux job");
  const linuxNext = ciSrc.slice(linuxStart + 1).match(/\n  [a-z][a-z0-9_-]*:/);
  const linuxBlock = linuxNext ? ciSrc.slice(linuxStart, linuxStart + 1 + linuxNext.index) : ciSrc.slice(linuxStart);
  assert.equal(/^\s*needs:/m.test(linuxBlock), false, "Linux job must run in parallel immediately without waiting on Plan");
});

function validateCiTestFileCoverage(ciYamlSrc, testFiles) {
  const jobsIdx = ciYamlSrc.search(/^jobs:\s*$/m);
  if (jobsIdx === -1) {
    return { ok: false, missing: testFiles.map((file) => ({ os: "all", file })), checkedFiles: testFiles };
  }
  const jobsSection = ciYamlSrc.slice(jobsIdx);
  const jobHeaderRe = /^  ([a-zA-Z0-9_-]+):\s*$/gm;
  const headers = [...jobsSection.matchAll(jobHeaderRe)];
  const buckets = { linux: [], macos: [], windows: [] };

  for (let i = 0; i < headers.length; i++) {
    const id = headers[i][1];
    const start = headers[i].index;
    const end = i + 1 < headers.length ? headers[i + 1].index : jobsSection.length;
    const block = jobsSection
      .slice(start, end)
      .split(/\r?\n/)
      .filter((line) => !/^\s*#/.test(line))
      .join("\n");
    if (id === "plan" || id === "ci-gate") continue;
    const runsOnMatch = block.match(/^\s{4}runs-on:\s*([^\r\n]+)/m);
    if (!runsOnMatch) continue;
    const runsOn = runsOnMatch[1].trim().toLowerCase();
    if (runsOn.includes("ubuntu")) buckets.linux.push(block);
    else if (runsOn.includes("macos")) buckets.macos.push(block);
    else if (runsOn.includes("windows")) buckets.windows.push(block);
  }

  const missing = [];
  for (const osName of ["linux", "macos", "windows"]) {
    const combined = buckets[osName].join("\n");
    for (const file of testFiles) {
      const escaped = file.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const re = new RegExp(`(?<![A-Za-z0-9_./-])${escaped}(?![A-Za-z0-9_./-])`);
      if (!re.test(combined)) {
        missing.push({ os: osName, file });
      }
    }
  }
  return { ok: missing.length === 0, missing, checkedFiles: testFiles };
}

test("ci.yml runs every tests/*.test.mjs file on Linux, macOS, and Windows", () => {
  const ciSrc = fs.readFileSync(path.join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
  const diskTestFiles = fs
    .readdirSync(path.join(ROOT, "tests"))
    .filter((name) => name.endsWith(".test.mjs"))
    .sort()
    .map((name) => `tests/${name}`);
  assert.ok(diskTestFiles.length > 0, "Expected at least one tests/*.test.mjs file");

  const res = validateCiTestFileCoverage(ciSrc, diskTestFiles);
  assert.deepEqual(
    res.missing,
    [],
    `Test file(s) missing from CI jobs:\n${res.missing.map((m) => `  - ${m.os}: ${m.file}`).join("\n")}`
  );

  // Self-check: removing a file from Linux, macOS, or Windows must fail.
  const synth = `
jobs:
  plan:
    runs-on: ubuntu-latest
  linux:
    runs-on: ubuntu-latest
    steps:
      - run: node tests/a.test.mjs tests/b.test.mjs
  macos-node:
    runs-on: macos-15
    steps:
      - run: node tests/a.test.mjs tests/b.test.mjs
  windows-core:
    runs-on: windows-latest
    steps:
      - run: node tests/a.test.mjs
  windows-extra:
    runs-on: windows-latest
    steps:
      - run: node tests/b.test.mjs
  ci-gate:
    runs-on: ubuntu-latest
`;
  assert.equal(validateCiTestFileCoverage(synth, ["tests/a.test.mjs", "tests/b.test.mjs"]).ok, true);
  assert.deepEqual(
    validateCiTestFileCoverage(synth.replace(" tests/b.test.mjs", ""), ["tests/a.test.mjs", "tests/b.test.mjs"]).missing,
    [{ os: "linux", file: "tests/b.test.mjs" }]
  );
  assert.deepEqual(
    validateCiTestFileCoverage(synth.replace("macos-15\n    steps:\n      - run: node tests/a.test.mjs tests/b.test.mjs", "macos-15\n    steps:\n      - run: node tests/a.test.mjs"), ["tests/a.test.mjs", "tests/b.test.mjs"]).missing,
    [{ os: "macos", file: "tests/b.test.mjs" }]
  );
  assert.deepEqual(
    validateCiTestFileCoverage(synth.replace("node tests/b.test.mjs", "node --version"), ["tests/a.test.mjs", "tests/b.test.mjs"]).missing,
    [{ os: "windows", file: "tests/b.test.mjs" }]
  );
});
