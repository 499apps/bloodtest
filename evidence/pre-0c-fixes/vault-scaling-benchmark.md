# Vault Dedup Scaling Benchmark (Windows, Local)

Workload: synthetic non-EICAR threat files (`# synthetic-bench vssadmin delete shadows\nindex=<i>\n`), each run against a fresh vault via:

```powershell
bloodtest.exe scan <dir> --quarantine --yes --vault <fresh-vault> --json
```

Total wall time includes process startup and Windows DPAPI vault-key creation.

| Commit | N = 100 | N = 200 | N = 400 | Marginal ms/file (100→200) | Marginal ms/file (200→400) | `vault_reads` |
|---|---:|---:|---:|---:|---:|---:|
| `c4258e2` (pre-dedup baseline) | `2,609.7 ms` (`26.10 ms/file`) | `2,743.5 ms` (`13.72 ms/file`) | `3,668.7 ms` (`9.17 ms/file`) | `1.34 ms` | `4.63 ms` | n/a |
| `3d652d3` (`inspect_vault` per file, $O(N^2)$) | `3,685.0 ms` (`36.85 ms/file`) | `7,688.1 ms` (`38.44 ms/file`) | `21,257.0 ms` (`53.14 ms/file`) | `40.03 ms` | `67.84 ms` | N |
| Fixed (`UnremovedBackupIndex`, once/scan) | `2,280.5 ms` (`22.80 ms/file`) | `3,263.3 ms` (`16.32 ms/file`) | `5,089.7 ms` (`12.72 ms/file`) | `9.83 ms` | `9.13 ms` | `1` |

- At `N = 400`, the fix cuts total time from `21,257.0 ms` (`3d652d3`) to `5,089.7 ms` (**4.18× faster**).
- Per-file time decreases monotonically (`22.80` → `16.32` → `12.72 ms/file`) as fixed startup amortizes; marginal cost per added file is flat (`9.83` → `9.13 ms/file`).
- The constant difference over `c4258e2` is from the honest two-phase durable metadata update (`original_not_removed` → `quarantined`).
- Local `tests/safety-r1.test.mjs` (1,000 random files) dropped from `137.60s` (`3d652d3`) to `27.48s` (5.0× faster).
