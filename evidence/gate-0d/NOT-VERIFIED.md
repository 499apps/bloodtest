# Gate 0d — Not Verified

1. **Multi-core / parallel file scanning:** Explicitly out of scope for Gate 0d (`docs/PLAN.md` and Reliability/Speed brief mark multi-core scanning "Not now").
2. **Linux/macOS host process count:** Windows-specific collectors (`powershell.exe`, `netstat.exe`, `reg.exe`) only run on Windows. Therefore `N10-1b (Windows)` reports `skipped` on Linux and macOS CI.
3. **Real-world 1.7 MB gzipped community feed startup benchmark:** Startup-only feed loading was measured using the synthetic 1,000-pattern signed `.btfeed` (`bench-1000.btfeed`) and in `N10-2`. Loading a full live published `community.btfeed.gz` inside `run_ui_server` was not re-benchmarked in Gate 0d (covered by Gate 0c).
4. **Live fix-handler cache invalidation:** No Phase 1 fix actions exist yet (`R5` is Planned); `invalidate_checkup_cache` is verified via Blood unit tests, `POST /api/refresh`, and `?refresh=1`, ready for Phase 1 fix handlers to call.
5. **Non-English Windows VM:** Live Windows benchmark ran on an English Windows 11 host and `windows-latest` GitHub Actions runner; localized registry behavior relies on the Gate 0b locale-independent `.NET Registry` collectors.
6. **Adobe Classic vs Continuous track separation:** Unchanged from Gate 0c (`docs/FEED-SIGNING.md`).
