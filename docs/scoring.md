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
20-file script, so the raw penalty is divided by `√(size_units ÷ 25)`. Below 25 units
there is no discount (a small project with a CRITICAL should not look better than a
large one with the same finding).

`size_units` is `files_scanned` for a code scan. A network scan (`netscan`) damps by
the **number of hosts probed** instead, because its `files_scanned` is the probe
count: a `/24` at 55 ports is 13,970 probes, and damping a MEDIUM finding by
`√(25 ÷ 13,970)` divides its 3-point penalty down to 0.13 of a point, which rounds
back to a perfect 100. Damping by hosts keeps the penalty proportional to how much
network is actually exposed, and the score no longer depends on how many ports you
asked for. Setting `size_units` to `0` disables damping entirely.

**Caps.** A project with any CRITICAL finding never scores above 55 (grade D or F),
one with any HIGH finding never scores above 80, and one with any MEDIUM finding
never scores above 89 — so a single MEDIUM finding can never produce grade A,
however large the project is or however much the damping divides the penalty. A
finding that is real enough to report should be visible in the grade.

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

(Measured at the 1.3.0 release. `requests` main has since added two more unpinned
floors, so the same command now prints 98/100 — the two extra policy findings cost
0.5 points each and still leave grade A.)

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

### A home LAN — 254 hosts, 55 ports, 1 MEDIUM → **89/100, B**

```
khopesh netscan 192.168.1.0/24 --html lan.html
```

13,970 probes, one MEDIUM finding (self-signed TLS certificate on `192.168.1.1:443`).
Before this fix that run printed **100/100, A** next to its own MEDIUM finding: the
penalty was damped by the 13,970 probes to 0.13 points. Now the damping uses the 254
hosts (×0.31) and the MEDIUM cap holds the score at 89, so the grade matches the
report. The same run also dropped from 312 s to about 22 s (see the changelog: probe
concurrency and a shorter default per-port timeout).

## What the score is not

It is not a risk number you can compare across teams, and it is not a substitute
for reading the findings. Two projects with the same score can need very different
work. Use it to track your own project over time, and to decide whether a change
made things better or worse.

Every input to the score is in the JSON report (`security_score`, `grade`,
`summary.security_findings`, `summary.policy_findings`, and the findings
themselves), so you can recompute it yourself.
