# Not Verified (Docs Standing Rule & Sync PR)

1. **New-session reload of `AGENTS.md` and `C:\Users\a\.gemini\GEMINI.md` (Step 4):**
   - **Unproven.** Starting a brand-new top-level Antigravity session programmatically from inside this turn is not available: the `agy` CLI is not installed, and active workspace rules prohibit calling local Antigravity Language Server ports or using `ANTIGRAVITY_CSRF_TOKEN`. `invoke_subagent(TypeName="self")` inherits the current session's system prompt rather than reloading newly written rule files from disk, so it would not honestly prove a fresh session load.
   - To verify: open a new chat in `e:\_ai\opensource_security` and ask `"What must you do before you finish a change?"` without a hint.

2. **Website deployment (`site/public/index.html`, `site/public/privacy/index.html`):**
   - Prepared in git only. Not deployed to Cloudflare (per governance rules requiring explicit user approval before deployment).

3. **CLI help text omissions in `packages/cli/bt_cli.blood`:**
   - Per `"Do not change app behavior"`, zero files under `packages/` were modified. The following real code-vs-help mismatches are reported for a separate follow-up code PR:
     - `quarantine restore --all --to-dir <dir>`, `--overwrite`, and `--json` work in `bt_cli_quarantine.blood` but are omitted from `help_text()`.
     - `ui --vault <dir>` works in `bt_cli.blood` but is omitted from `help_text()`.
     - `feed sync --json` works in `bt_cli_feed.blood` but is omitted from `help_text()`.
     - `audit-adw` and `audit-rootkit` always output JSON even without `--json`, despite `[--json]` in `help_text()`.
     - Internal test flags `--stop-stage` (on `scan`) and `--restore-stop-stage` (on `quarantine restore`) are accepted by the shipped CLI.
     - Short/long aliases `--help`, `-h`, `--version`, and `-V` are not listed in `help_text()`.
