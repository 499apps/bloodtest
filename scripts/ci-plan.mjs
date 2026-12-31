#!/usr/bin/env node
// Incremental CI planner, exact-fingerprint cache marker verifier, and CI Gate enforcer.
//
// Design:
// - Includes EVERY tracked file in `git ls-tree -r --full-tree HEAD` by default.
// - Excludes ONLY the reviewed docs/non-Windows/non-macOS list below (all tests reading
//   these excluded files run on Ubuntu Linux on every CI run).
// - Any new or unknown file changes the SHA-256 fingerprint and forces a full run.
// - Never uses changed-files-in-last-push diffs or workflow-level paths filters.
// - Uses exact cache keys ONLY (no restore-keys, no partial matches).
// - Forces full runs on push to main, workflow_dispatch, PR label `full-ci`, or Plan failure.

import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

export const SCHEMA_VERSION = "v1";

export const EXCLUDED_EXACT = new Set([
  "browser-guard/README.md",
  ".github/pull_request_template.md",
  ".github/CODEOWNERS",
  ".github/workflows/intel-feed.yml",
  "scripts/fetch-cve-feed.mjs",
]);

export const EXCLUDED_PREFIXES = [
  "docs/",
  "evidence/",
  "site/",
];

const RUN_URL_RE = /^https:\/\/github\.com\/[^/\s]+\/[^/\s]+\/actions\/runs\/\d+$/;

export function isExcludedForWindowsMacos(relPath) {
  const p = String(relPath || "").replace(/\\/g, "/").replace(/^\.\//, "");
  if (!p) return false;
  // Root *.md files only (nested *.md files remain INCLUDED unless listed in EXCLUDED_EXACT).
  if (/^[^/]+\.md$/i.test(p)) return true;
  if (EXCLUDED_EXACT.has(p)) return true;
  if (EXCLUDED_PREFIXES.some((prefix) => p.startsWith(prefix))) return true;
  return false;
}

export function parseLsTree(lsTreeOutput) {
  const entries = [];
  for (const rawLine of String(lsTreeOutput || "").split(/\r?\n/)) {
    if (!rawLine) continue;
    const tabIdx = rawLine.indexOf("\t");
    if (tabIdx === -1) {
      throw new Error(`Malformed git ls-tree line (missing tab): ${rawLine}`);
    }
    const meta = rawLine.slice(0, tabIdx);
    const filePath = rawLine.slice(tabIdx + 1);
    entries.push({ meta, path: filePath, line: rawLine });
  }
  return entries;
}

export function computeFingerprint(
  lsTreeOutput,
  { group, bloodVersion, schemaVersion = SCHEMA_VERSION }
) {
  if (!group || !["windows", "macos"].includes(group)) {
    throw new Error(`Invalid group "${group}" (expected "windows" or "macos")`);
  }
  if (!bloodVersion || typeof bloodVersion !== "string") {
    throw new Error("Missing bloodVersion for fingerprint calculation");
  }
  const entries = parseLsTree(lsTreeOutput);
  const included = [];
  let excludedCount = 0;
  for (const ent of entries) {
    if (isExcludedForWindowsMacos(ent.path)) {
      excludedCount++;
    } else {
      included.push(ent);
    }
  }
  included.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const hash = crypto.createHash("sha256");
  hash.update(`schema=${schemaVersion}\ngroup=${group}\nblood=${bloodVersion}\n`, "utf8");
  for (const ent of included) {
    hash.update(ent.line, "utf8");
    hash.update("\n", "utf8");
  }
  const fingerprint = hash.digest("hex");
  const cacheKey = `bt-ci-pass-${schemaVersion}-${group}-${fingerprint}`;
  return { fingerprint, includedCount: included.length, excludedCount, cacheKey };
}

export function verifyMarkerFile(
  markerPath,
  { group, expectedFingerprint, schemaVersion = SCHEMA_VERSION }
) {
  if (!markerPath || !fs.existsSync(markerPath)) {
    return { ok: false, reason: "marker file missing" };
  }
  let data;
  try {
    data = JSON.parse(fs.readFileSync(markerPath, "utf8"));
  } catch (err) {
    return { ok: false, reason: `invalid marker JSON: ${err.message}` };
  }
  if (!data || typeof data !== "object") {
    return { ok: false, reason: "marker JSON is not an object" };
  }
  if (data.schema !== schemaVersion) {
    return { ok: false, reason: `schema mismatch (${data.schema} !== ${schemaVersion})` };
  }
  if (data.group !== group) {
    return { ok: false, reason: `group mismatch (${data.group} !== ${group})` };
  }
  if (!expectedFingerprint || data.fingerprint !== expectedFingerprint) {
    return { ok: false, reason: "fingerprint mismatch" };
  }
  if (typeof data.run_url !== "string" || !RUN_URL_RE.test(data.run_url)) {
    return { ok: false, reason: `invalid run_url (${String(data.run_url)})` };
  }
  return {
    ok: true,
    runUrl: data.run_url,
    runId: String(data.run_id || ""),
    headSha: String(data.head_sha || ""),
  };
}

export function shouldForceFullRun({ eventName, ref, labelsJson }) {
  if (eventName === "workflow_dispatch") {
    return { force: true, reason: "manual workflow_dispatch run" };
  }
  if (eventName === "push" && ref === "refs/heads/main") {
    return { force: true, reason: "push to main" };
  }
  let labels = [];
  if (labelsJson && labelsJson.trim()) {
    try {
      const parsed = JSON.parse(labelsJson);
      if (Array.isArray(parsed)) labels = parsed;
    } catch {
      return { force: true, reason: "could not parse PR labels JSON" };
    }
  }
  if (labels.includes("full-ci")) {
    return { force: true, reason: "PR has full-ci label" };
  }
  return { force: false, reason: "" };
}

function appendGithubOutput(kv) {
  const outPath = process.env.GITHUB_OUTPUT;
  const lines = Object.entries(kv).map(([k, v]) => `${k}=${String(v ?? "")}`);
  if (outPath) {
    fs.appendFileSync(outPath, lines.join("\n") + "\n", "utf8");
  }
  for (const line of lines) console.log(line);
}

function appendSummary(markdown) {
  const sumPath = process.env.GITHUB_STEP_SUMMARY;
  if (sumPath) {
    fs.appendFileSync(sumPath, markdown + "\n", "utf8");
  }
  console.log(markdown);
}

function getArg(args, flag) {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return "";
  return args[idx + 1];
}

export function evaluateGate(env) {
  const planResult = env.PLAN_RESULT || "";
  const linuxResult = env.LINUX_RESULT || "";
  const macosBlood = env.MACOS_BLOOD_RESULT || "";
  const macosNode = env.MACOS_NODE_RESULT || "";
  const winCore = env.WINDOWS_CORE_RESULT || "";
  const winGate0b = env.WINDOWS_GATE0B_RESULT || "";
  const winN2 = env.WINDOWS_N2_RESULT || "";

  const runWindows = env.RUN_WINDOWS || "";
  const skipWindows = env.SKIP_WINDOWS || "";
  const winPrevRun = env.WINDOWS_PREV_RUN || "";
  const runMacos = env.RUN_MACOS || "";
  const skipMacos = env.SKIP_MACOS || "";
  const macPrevRun = env.MACOS_PREV_RUN || "";

  const errors = [];
  const rows = [];

  if (planResult !== "success") {
    errors.push(`Plan job did not succeed (result=${planResult || "missing"})`);
  }

  if (linuxResult === "success") {
    rows.push({ group: "Linux (`ubuntu-latest`)", status: "ran", detail: "passed" });
  } else {
    rows.push({ group: "Linux (`ubuntu-latest`)", status: "failed", detail: `result=${linuxResult || "missing"}` });
    errors.push(`Linux job did not succeed (result=${linuxResult || "missing"})`);
  }

  const checkGroup = (label, { runFlag, skipFlag, prevRun, jobs }) => {
    const authorizedSkip =
      planResult === "success" &&
      runFlag === "false" &&
      skipFlag === "true" &&
      RUN_URL_RE.test(prevRun);

    if (authorizedSkip) {
      const bad = jobs.filter((j) => j.result !== "skipped");
      if (bad.length > 0) {
        const desc = bad.map((j) => `${j.name}=${j.result || "missing"}`).join(", ");
        rows.push({ group: label, status: "failed", detail: `expected skipped, got ${desc}` });
        errors.push(`${label} skip mismatch: ${desc}`);
      } else {
        rows.push({
          group: label,
          status: `skipped: already passed in run ${prevRun}`,
          detail: "exact fingerprint marker",
        });
      }
      return;
    }

    const bad = jobs.filter((j) => j.result !== "success");
    if (bad.length > 0) {
      const desc = bad.map((j) => `${j.name}=${j.result || "missing"}`).join(", ");
      rows.push({ group: label, status: "failed", detail: desc });
      errors.push(`${label} did not succeed: ${desc}`);
    } else {
      rows.push({ group: label, status: "ran", detail: "passed" });
    }
  };

  checkGroup("Windows (`windows-latest`)", {
    runFlag: runWindows,
    skipFlag: skipWindows,
    prevRun: winPrevRun,
    jobs: [
      { name: "windows-core", result: winCore },
      { name: "windows-gate0b", result: winGate0b },
      { name: "windows-n2", result: winN2 },
    ],
  });

  checkGroup("macOS (`macos-15`)", {
    runFlag: runMacos,
    skipFlag: skipMacos,
    prevRun: macPrevRun,
    jobs: [
      { name: "macos-blood", result: macosBlood },
      { name: "macos-node", result: macosNode },
    ],
  });

  const md = [
    "### CI Gate Summary",
    "",
    "| Group | Status | Details |",
    "| --- | --- | --- |",
    ...rows.map((r) => `| ${r.group} | ${r.status} | ${r.detail} |`),
    "",
    errors.length === 0
      ? "Result: **PASS**"
      : `Result: **FAIL**\n\nErrors:\n${errors.map((e) => `- ${e}`).join("\n")}`,
  ].join("\n");

  return { ok: errors.length === 0, errors, rows, markdown: md };
}

function main() {
  const args = process.argv.slice(2);
  const cmd = args[0] || "";

  if (cmd === "compute") {
    const bloodVersion = process.env.BLOOD_VERSION || "";
    const lsTree = execFileSync("git", ["ls-tree", "-r", "--full-tree", "HEAD"], {
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    });
    const win = computeFingerprint(lsTree, { group: "windows", bloodVersion });
    const mac = computeFingerprint(lsTree, { group: "macos", bloodVersion });
    const force = shouldForceFullRun({
      eventName: process.env.GITHUB_EVENT_NAME || "",
      ref: process.env.GITHUB_REF || "",
      labelsJson: process.env.CI_PR_LABELS_JSON || "",
    });
    console.log(
      `[ci-plan] windows: included=${win.includedCount} excluded=${win.excludedCount} fp=${win.fingerprint.slice(0, 12)}`
    );
    console.log(
      `[ci-plan] macos:   included=${mac.includedCount} excluded=${mac.excludedCount} fp=${mac.fingerprint.slice(0, 12)}`
    );
    console.log(`[ci-plan] force_full=${force.force}${force.reason ? ` (${force.reason})` : ""}`);
    appendGithubOutput({
      windows_fp: win.fingerprint,
      windows_cache_key: win.cacheKey,
      macos_fp: mac.fingerprint,
      macos_cache_key: mac.cacheKey,
      force_full: String(force.force),
      force_reason: force.reason,
    });
    return;
  }

  if (cmd === "decide") {
    const forceFull = process.env.FORCE_FULL === "true";
    const forceReason = process.env.FORCE_REASON || "";
    const winFp = process.env.WINDOWS_FP || "";
    const macFp = process.env.MACOS_FP || "";
    const winMarkerPath = process.env.WINDOWS_MARKER_PATH || ".ci-markers/windows.json";
    const macMarkerPath = process.env.MACOS_MARKER_PATH || ".ci-markers/macos.json";

    const decideOne = (group, fp, markerPath) => {
      if (forceFull) {
        return { run: true, skip: false, prevRun: "", reason: forceReason || "force full run" };
      }
      const res = verifyMarkerFile(markerPath, { group, expectedFingerprint: fp });
      if (res.ok) {
        return { run: false, skip: true, prevRun: res.runUrl, reason: `exact marker hit (${res.runUrl})` };
      }
      return { run: true, skip: false, prevRun: "", reason: res.reason };
    };

    const win = decideOne("windows", winFp, winMarkerPath);
    const mac = decideOne("macos", macFp, macMarkerPath);
    console.log(`[ci-plan] windows -> run=${win.run} skip=${win.skip} (${win.reason})`);
    console.log(`[ci-plan] macos   -> run=${mac.run} skip=${mac.skip} (${mac.reason})`);
    appendGithubOutput({
      run_windows: String(win.run),
      skip_windows: String(win.skip),
      windows_prev_run: win.prevRun,
      run_macos: String(mac.run),
      skip_macos: String(mac.skip),
      macos_prev_run: mac.prevRun,
    });
    return;
  }

  if (cmd === "write-marker") {
    const group = getArg(args, "--group");
    const fingerprint = getArg(args, "--fingerprint");
    const outPath = getArg(args, "--out");
    if (!group || !fingerprint || !outPath) {
      throw new Error("Usage: ci-plan.mjs write-marker --group <windows|macos> --fingerprint <hex> --out <path>");
    }
    const repo = process.env.GITHUB_REPOSITORY || "";
    const runId = process.env.GITHUB_RUN_ID || "";
    const serverUrl = process.env.GITHUB_SERVER_URL || "https://github.com";
    const runUrl = `${serverUrl}/${repo}/actions/runs/${runId}`;
    if (!RUN_URL_RE.test(runUrl)) {
      throw new Error(`Invalid constructed run_url: ${runUrl}`);
    }
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    const payload = {
      schema: SCHEMA_VERSION,
      group,
      fingerprint,
      run_id: runId,
      run_url: runUrl,
      head_sha: process.env.GITHUB_SHA || "",
      created_at: new Date().toISOString(),
    };
    fs.writeFileSync(outPath, JSON.stringify(payload, null, 2) + "\n", "utf8");
    console.log(`[ci-plan] wrote marker ${outPath} for ${group} (${fingerprint.slice(0, 12)}) -> ${runUrl}`);
    return;
  }

  if (cmd === "gate") {
    const res = evaluateGate(process.env);
    appendSummary(res.markdown);
    if (!res.ok) {
      for (const e of res.errors) {
        console.error(`::error::${e}`);
      }
      process.exit(1);
    }
    return;
  }

  throw new Error(`Unknown ci-plan command: "${cmd}" (expected compute, decide, write-marker, or gate)`);
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  main();
}
