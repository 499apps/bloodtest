import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const REPO_ROOT = process.cwd();
const TWO_WORD_CMDS = new Set(["quarantine", "feed"]);

function resolveBinary() {
  if (process.env.BLOODTEST_BIN) return process.env.BLOODTEST_BIN;
  const exe = process.platform === "win32" ? "bloodtest.exe" : "bloodtest";
  const candidate = path.join(REPO_ROOT, "target", exe);
  if (fs.existsSync(candidate)) return candidate;
  throw new Error(`bloodtest binary not found (checked BLOODTEST_BIN and ${candidate})`);
}

function stripQuoted(line) {
  return line.replace(/"[^"]*"/g, '""').replace(/'[^']*'/g, "''");
}

function stripTrailingAnnotation(line) {
  return line.replace(/\s+\([^)]*\)\s*$/, "").trim();
}

function extractCommandAndOptions(rawLine) {
  const withoutQuotes = stripQuoted(stripTrailingAnnotation(rawLine));
  const tokens = withoutQuotes.split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return null;

  const first = tokens[0];
  let cmd = first;
  let optStart = 1;
  if (TWO_WORD_CMDS.has(first) && tokens.length >= 2 && !tokens[1].startsWith("-") && !tokens[1].startsWith("[")) {
    cmd = `${first} ${tokens[1]}`;
    optStart = 2;
  }

  const options = new Set();
  const rest = tokens.slice(optStart).join(" ");
  const flagRe = /(?:^|[\s\[])(--[a-z][a-z0-9-]*)/g;
  let m;
  while ((m = flagRe.exec(rest)) !== null) {
    options.add(m[1]);
  }
  return { cmd, options };
}

export function parseHelpUsage(helpText) {
  const commands = new Map();
  const exitCodes = new Set();
  let inUsage = false;

  for (const raw of helpText.split(/\r?\n/)) {
    const trimmed = raw.trim();
    if (trimmed === "Usage:") {
      inUsage = true;
      continue;
    }
    if (inUsage && trimmed.startsWith("Exit codes:")) {
      inUsage = false;
      const codeRe = /\b(\d+)=/g;
      let m;
      while ((m = codeRe.exec(trimmed)) !== null) {
        exitCodes.add(m[1]);
      }
      continue;
    }
    if (inUsage) {
      const m = raw.match(/^\s+bloodtest\s+(.+)$/);
      if (!m) continue;
      const parsed = extractCommandAndOptions(m[1]);
      if (!parsed) continue;
      const existing = commands.get(parsed.cmd) || new Set();
      for (const opt of parsed.options) existing.add(opt);
      commands.set(parsed.cmd, existing);
    } else if (trimmed.startsWith("Exit codes:")) {
      const codeRe = /\b(\d+)=/g;
      let m;
      while ((m = codeRe.exec(trimmed)) !== null) {
        exitCodes.add(m[1]);
      }
    }
  }

  return { commands, exitCodes };
}

export function parseReadmeCommands(readmeText) {
  const commands = new Map();
  let inFence = false;
  const invRe = /^\s*(?:bloodtest|\.?[\\/]target[\\/]bloodtest(?:\.exe)?)\s+(.+)$/;

  for (const raw of readmeText.split(/\r?\n/)) {
    if (raw.trim().startsWith("```")) {
      inFence = !inFence;
      continue;
    }
    if (!inFence) continue;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    const m = raw.match(invRe);
    if (!m) continue;

    // Strip unquoted trailing `# comment` if present.
    const cmdText = m[1].replace(/\s+#.*$/, "").trim();
    const parsed = extractCommandAndOptions(cmdText);
    if (!parsed) continue;
    const existing = commands.get(parsed.cmd) || new Set();
    for (const opt of parsed.options) existing.add(opt);
    commands.set(parsed.cmd, existing);
  }

  return { commands };
}

function findExitCodesSection(readmeText) {
  const lines = readmeText.split(/\r?\n/);
  let inSection = false;
  const out = [];
  for (const line of lines) {
    if (/^#{1,4}\s+Exit Codes\b/i.test(line.trim())) {
      inSection = true;
      out.push(line);
      continue;
    }
    if (inSection && /^#{1,4}\s+/.test(line.trim())) {
      break;
    }
    if (inSection) out.push(line);
  }
  return out.join("\n");
}

export function compareHelpAndReadme(helpParsed, readmeParsed, readmeText) {
  const missingCommands = [];
  const extraCommands = [];
  const missingOptions = [];
  const extraOptions = [];
  const missingExitCodes = [];

  for (const [cmd, helpOpts] of helpParsed.commands) {
    if (!readmeParsed.commands.has(cmd)) {
      missingCommands.push(cmd);
      continue;
    }
    const readmeOpts = readmeParsed.commands.get(cmd);
    for (const opt of helpOpts) {
      if (!readmeOpts.has(opt)) missingOptions.push(`${cmd} ${opt}`);
    }
    for (const opt of readmeOpts) {
      if (!helpOpts.has(opt)) extraOptions.push(`${cmd} ${opt}`);
    }
  }

  for (const cmd of readmeParsed.commands.keys()) {
    if (!helpParsed.commands.has(cmd)) {
      extraCommands.push(cmd);
    }
  }

  const exitSection = findExitCodesSection(readmeText);
  for (const code of helpParsed.exitCodes) {
    const codeRe = new RegExp(`(?:\`${code}\`|\\b${code}\\b)`);
    if (!exitSection || !codeRe.test(exitSection)) {
      missingExitCodes.push(code);
    }
  }

  missingCommands.sort();
  extraCommands.sort();
  missingOptions.sort();
  extraOptions.sort();
  missingExitCodes.sort();

  return {
    missingCommands,
    extraCommands,
    missingOptions,
    extraOptions,
    missingExitCodes,
  };
}

function loadActualComparison() {
  const bin = resolveBinary();
  const res = spawnSync(bin, ["help"], { encoding: "utf8" });
  assert.equal(res.status, 0, `bloodtest help failed (status=${res.status}): ${res.stderr}`);
  const helpParsed = parseHelpUsage(res.stdout);
  assert.ok(helpParsed.commands.size > 0, "parsed 0 commands from bloodtest help");
  const readmeText = fs.readFileSync(path.join(REPO_ROOT, "README.md"), "utf8");
  const readmeParsed = parseReadmeCommands(readmeText);
  return { helpParsed, readmeParsed, diff: compareHelpAndReadme(helpParsed, readmeParsed, readmeText) };
}

test("README documents every command in bloodtest help", () => {
  const { diff } = loadActualComparison();
  assert.deepEqual(
    diff.missingCommands,
    [],
    `Commands in bloodtest help missing from README.md: ${diff.missingCommands.join(", ")}`
  );
});

test("README documents every option for every command in bloodtest help", () => {
  const { diff } = loadActualComparison();
  assert.deepEqual(
    diff.missingOptions,
    [],
    `Options in bloodtest help missing from README.md: ${diff.missingOptions.join(", ")}`
  );
});

test("README does not show any bloodtest command missing from bloodtest help", () => {
  const { diff } = loadActualComparison();
  assert.deepEqual(
    diff.extraCommands,
    [],
    `Commands in README.md missing from bloodtest help: ${diff.extraCommands.join(", ")}`
  );
});

test("README does not show any option missing from bloodtest help", () => {
  const { diff } = loadActualComparison();
  assert.deepEqual(
    diff.extraOptions,
    [],
    `Options in README.md missing from bloodtest help: ${diff.extraOptions.join(", ")}`
  );
});

test("README documents all exit codes from bloodtest help (0, 1, 2, 3)", () => {
  const { helpParsed, diff } = loadActualComparison();
  assert.ok(helpParsed.exitCodes.size >= 4, `expected at least 4 exit codes in help, got ${[...helpParsed.exitCodes]}`);
  assert.deepEqual(
    diff.missingExitCodes,
    [],
    `Exit codes in bloodtest help missing from README.md Exit Codes section: ${diff.missingExitCodes.join(", ")}`
  );
});

test("Self-check: comparator catches missing help commands/options and nonexistent README commands/options", () => {
  const sampleHelp = [
    "BloodTest 1.0.0-rc1",
    "Usage:",
    "  bloodtest scan <path> [--quarantine [--yes]] [--json]",
    "  bloodtest quarantine list [--vault <dir>] [--json]",
    "  bloodtest feed verify <file> --pubkey <64-hex>",
    "Exit codes: 0=clean, 1=threats, 2=error, 3=incomplete",
  ].join("\n");

  const driftedReadme = [
    "## Usage",
    "```powershell",
    ".\\target\\bloodtest.exe scan file.txt --json --bogus-flag",
    ".\\target\\bloodtest.exe quarantine list",
    ".\\target\\bloodtest.exe nonexistent-cmd --foo",
    "```",
  ].join("\n");

  const diff = compareHelpAndReadme(parseHelpUsage(sampleHelp), parseReadmeCommands(driftedReadme), driftedReadme);
  assert.deepEqual(diff.missingCommands, ["feed verify"]);
  assert.deepEqual(diff.extraCommands, ["nonexistent-cmd"]);
  assert.deepEqual(diff.missingOptions, [
    "quarantine list --json",
    "quarantine list --vault",
    "scan --quarantine",
    "scan --yes",
  ]);
  assert.deepEqual(diff.extraOptions, ["scan --bogus-flag"]);
  assert.deepEqual(diff.missingExitCodes, ["0", "1", "2", "3"]);
});
