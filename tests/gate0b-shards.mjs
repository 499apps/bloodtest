// Exact shard assignment for tests/gate0b-reliability.test.mjs on Windows CI.
// Part 1 (~48.6s) and Part 2 (~48.6s) each run alone on separate runners.
// Every test in tests/gate0b-reliability.test.mjs must use partTest(...) and appear
// in EXACTLY ONE list below. tests/ci-incremental.test.mjs enforces this statically.

export const GATE0B_PART_1_TESTS = [
  "N1: health never scores incomplete checks across all 4 areas, failure modes, and UI",
  "N3: no-overwrite restore, crash stages, pre-delete file-changed guard, and needs_attention listing",
  "N4: scan reports skipped reasons separately, exit codes 0/1/2/3, and missing dir exits 2 on CLI and daemon",
  "N5: single shared quarantine guard blocks OS paths, relative/case/8.3/symlink, sig timeout, and dashboard is read-only",
  "Fix 1 (N1): partial settings failure blocks score/grade; 1-of-12 readable shows no score in CLI, JSON, UI; normal Windows PC scores",
  "Fix 2 (N3): unreadable vault never looks empty across list, restore --all, and dashboard API",
  "Fix 3 (N1): locale-independent netstat parsing via fake DE/FR/ES netstat.exe on PATH",
  "Fix 4 (N1): single commands say 'Not checked' with null counts/score for not_supported, timed_out, failed",
  "Round 2 Fix 2: healthy defaults score 100 exit 0 in Home, 2 failed exit 1 in Strict, 1 failed exit 1 with UAC off",
  "Round 2 Fix 3: incomplete areas show 'Not fully checked' + findings so far in health and dashboard; empty shows 'Not checked'",
  "Pre-0c Fix 1: delayed 8.3 long-path lookup still quarantines .txt quickly and unresolvable root refuses in plain English",
  "PR3 Review: file removed by another program before final step reports gone and keeps restorable backup (CLI + daemon)",
];

export const GATE0B_PART_2_TESTS = [
  "Round 2 Fix 4: unreadable/damaged vault records exit 3 reported once, restore good record, failed restore and unreadable vault exit 2",
  "Round 2 Fix 5: shipped bloodtest binary ignores fake-result BLOODTEST_COLLECTOR_FAULT values alone and together in CLI and dashboard",
  "Pre-0c Fix 2 & 3: brief file lock retries safely, persistent lock explains plainly, and modified file is never deleted",
  "Pre-0c Fix 3: daemon refused_details explain in plain words that file is still there, why, and what to do next",
  "PR3 Review: no permission to delete reports permission_denied (not file_locked), honest original_not_removed status, and restorable backup (CLI + daemon)",
  "PR3 Review: two scans of an unremovable file reuse one backup and promote once permission is restored",
  "PR3 Review: crash before removal (--stop-stage 3 and --stop-stage 4) records original_not_removed honestly",
  "PR3 R2 Point 1: CLI and daemon read vault at most once per scan across many threats and still reuse verified unremoved backups",
  "PR3 R2 Point 2: post-removal mark_record_quarantined failure says BloodTest removed the file, backup is safe, and record could not be updated (CLI + daemon)",
  "PR3 R2 Point 3: quarantine list checks original path only for original_not_removed records (gone -> original no longer there, backup kept; unreadable -> could not tell; never deletes backup)",
  "PR3 R2 Point 4: Windows FileShare.None lock after backup retries and reports file_locked (not permission_denied)",
];

const PART_1_SET = new Set(GATE0B_PART_1_TESTS);
const PART_2_SET = new Set(GATE0B_PART_2_TESTS);

export function getGate0bPart(envValue = process.env.BLOODTEST_GATE0B_PART) {
  if (envValue === undefined || envValue === null || envValue === "") return null;
  if (envValue === "1") return 1;
  if (envValue === "2") return 2;
  throw new Error(`Invalid BLOODTEST_GATE0B_PART="${envValue}" (expected "", "1", or "2")`);
}

export function shouldRunGate0bTest(title, part = getGate0bPart()) {
  const in1 = PART_1_SET.has(title);
  const in2 = PART_2_SET.has(title);
  if (in1 && in2) {
    throw new Error(`Gate 0b shard error: test is assigned to BOTH part 1 and part 2: "${title}"`);
  }
  if (!in1 && !in2) {
    throw new Error(`Gate 0b shard error: test is not assigned to any shard in tests/gate0b-shards.mjs: "${title}"`);
  }
  if (part === null) return true;
  if (part === 1) return in1;
  if (part === 2) return in2;
  throw new Error(`Invalid Gate 0b shard part: ${part}`);
}

/**
 * Statically validates tests/gate0b-reliability.test.mjs against GATE0B_PART_1_TESTS
 * and GATE0B_PART_2_TESTS so every test runs in EXACTLY one part (including future additions).
 */
export function validateGate0bShards(
  sourceText,
  part1 = GATE0B_PART_1_TESTS,
  part2 = GATE0B_PART_2_TESTS
) {
  const errors = [];

  // Catch any direct test(...) call (single/double/template quoted or dynamic) bypassing partTest(...).
  for (const m of sourceText.matchAll(/(^|\n)[ \t]*test\s*\(/g)) {
    const lineNum = sourceText.slice(0, m.index + (m[1] ? m[1].length : 0)).split(/\r?\n/).length;
    errors.push(`Line ${lineNum}: direct test(...) call bypasses partTest(...) shard routing`);
  }

  // Extract every top-level partTest(...) title.
  const seenInSource = new Map();
  const titles = [];
  for (const m of sourceText.matchAll(/(^|\n)[ \t]*partTest\s*\(\s*(["'`])((?:\\.|(?!\2).)*)\2/g)) {
    const quote = m[2];
    const raw = m[3];
    const title = raw.replace(/\\(.)/g, "$1");
    if (quote === "`" && title.includes("${")) {
      errors.push(`Dynamic template literal title in partTest(\`${raw}\`) is not allowed`);
    }
    const prevCount = seenInSource.get(title) || 0;
    seenInSource.set(title, prevCount + 1);
    if (prevCount >= 1) {
      errors.push(`Duplicate partTest title in source: "${title}"`);
    }
    titles.push(title);
  }

  // Catch dynamic partTest(variable, ...) calls.
  const allPartTestCalls = [...sourceText.matchAll(/(^|\n)[ \t]*partTest\s*\(/g)].length;
  if (allPartTestCalls !== titles.length) {
    errors.push(
      `Found ${allPartTestCalls} partTest(...) calls but only ${titles.length} static string titles`
    );
  }

  // Check duplicate entries inside each shard list.
  const p1Counts = new Map();
  const p2Counts = new Map();
  for (const t of part1) p1Counts.set(t, (p1Counts.get(t) || 0) + 1);
  for (const t of part2) p2Counts.set(t, (p2Counts.get(t) || 0) + 1);
  for (const [t, c] of p1Counts) {
    if (c > 1) errors.push(`Duplicate entry in GATE0B_PART_1_TESTS (${c}x): "${t}"`);
  }
  for (const [t, c] of p2Counts) {
    if (c > 1) errors.push(`Duplicate entry in GATE0B_PART_2_TESTS (${c}x): "${t}"`);
  }

  // Every test in source must appear in EXACTLY one shard.
  for (const t of titles) {
    const in1 = p1Counts.has(t);
    const in2 = p2Counts.has(t);
    if (!in1 && !in2) errors.push(`Test is in NO shard (0 parts): "${t}"`);
    if (in1 && in2) errors.push(`Test is in BOTH shards (2 parts): "${t}"`);
  }

  // Every shard entry must exist in source (no stale names).
  for (const t of p1Counts.keys()) {
    if (!seenInSource.has(t)) errors.push(`Stale entry in GATE0B_PART_1_TESTS (not in source): "${t}"`);
  }
  for (const t of p2Counts.keys()) {
    if (!seenInSource.has(t)) errors.push(`Stale entry in GATE0B_PART_2_TESTS (not in source): "${t}"`);
  }

  return {
    total: titles.length,
    part1Count: p1Counts.size,
    part2Count: p2Counts.size,
    errors,
  };
}
