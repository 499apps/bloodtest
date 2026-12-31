# Not Verified Before Merge

The following scenarios cannot be live-tested on a pull request branch before merging to `main`:

1. **`push` to `main` forcing a full run:** Verified by unit test (`shouldForceFullRun`) in `tests/ci-incremental.test.mjs`, not live-run on `refs/heads/main`.
2. **`workflow_dispatch` manual run forcing a full run:** Verified by unit test (`shouldForceFullRun`) in `tests/ci-incremental.test.mjs`, not live-triggered because the workflow change is not yet on `main`.
3. **Live `Plan` job failure fallback on GitHub Actions:** Verified by unit tests (`evaluateGate`) and workflow static checks in `tests/ci-incremental.test.mjs` (`if: always() && (needs.plan.result != 'success' || ...)`), not live-simulated by breaking `Plan` on GitHub Actions.
4. **Corrupt/mismatched cache marker returned by `actions/cache/restore@v4`:** Verified by unit tests (`verifyMarkerFile`) in `tests/ci-incremental.test.mjs`, not live-injected into GitHub Actions cache storage.
5. **Real 5-run median wall time:** Full-run timings are reported from 4 live runs (`53045366795` = `174s`, `53046043356` = `189s`, `53047799075` = `166s`, `53048418552` = `161s`). Because GitHub Actions runner scheduling varies by ~15–25s, full-run wall time (`161s–189s`) exceeds the `135s` (`2:15`) target even though the slowest job (`126s–134s`) meets it.
