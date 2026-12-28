# How the posture score works - Khopesh (khopesh-sec)

The score answers one question: *how much work does this codebase need before you
would ship it?* It is 0–100, where 100 is clean, and it comes with a letter grade.

```
score = 100 - Σ severity weights × size damping - policy deduction
```

| Severity | Weight |
| --- | ---: |
| CRITICAL | 20 |
| HIGH | 8 |
| MEDIUM | 3 |
| LOW | 1 |
| INFO | 0 |

**Size damping.** A 2,000-file repository has more places for a bug to hide than a
20-file script, so the raw penalty is divided by `√(files_scanned ÷ 25)`. Below 25
files there is no discount (a small project with a CRITICAL should not look better
than a large one with the same finding).

**Caps.** A project with any CRITICAL finding never scores above 55 (grade D or F),
and one with any HIGH finding never scores above 80. A single critical bug should
not be averaged away by a large, otherwise-clean codebase.

**Policy findings** (`KHOPESH-SCA-003`, unpinned dependency floors) are hygiene,
not vulnerabilities: an open floor like `requests>=2.0` may resolve to a patched
release. They are listed separately, cost at most 0.5 points each and 8 points in
total, and never trip `--fail-on`.

| Grade | Score |
| --- | --- |
| A | 90–100 |
| B | 75–89 |
| C | 60–74 |
| D | 40–59 |
| F | 0–39 |

## Worked examples

These are real runs of `khopesh scan <repo> --offline` at 1.3.0.

### `psf/requests` — 61 files, 0 vulnerabilities, 2 policy findings → **99/100, A**

Before 1.3.0 the same command returned **0/100, F** with 29 findings: 11 SAST
findings in `tests/test_requests.py` (`pickle.loads(pickle.dumps(...))`
round-trips, `verify=False` in TLS tests) and 18 "unpinned floor" findings from
`pyproject.toml`, all counted as vulnerabilities against a fixed 100-point budget.

Now: test directories are skipped by default (they are not shipped), and the two
remaining `>=` floors in `pyproject.toml` and `requirements-dev.txt` are policy
findings — one per dependency, not one per advisory.

### `pallets/flask` — 46 files, 9 findings → **54/100, D**

Before: **0/100, F** with 73 findings, 68 of them dependency noise (59 from
`uv.lock`, 14 from `examples/celery/requirements.txt`) and two CRITICALs that were
`exec(compile(...))` in `Config.from_pyfile` — code execution by design in a
config loader.

Now: 9 findings — one grouped dependency finding per vulnerable package in
`uv.lock` (certifi, urllib3, cryptography, filelock), one weak-hash finding in
`cookie` signing, and two config-loader `exec` findings reported at MEDIUM / low
confidence. Still a D, because flask's dev lockfile really does pin vulnerable
versions — the score is now measuring that instead of measuring its test suite.

## What the score is not

It is not a risk number you can compare across teams, and it is not a substitute
for reading the findings. Two projects with the same score can need very different
work. Use it to track your own project over time, and to decide whether a change
made things better or worse.

Every input to the score is in the JSON report (`security_score`, `grade`,
`summary.security_findings`, `summary.policy_findings`, and the findings
themselves), so you can recompute it yourself.
