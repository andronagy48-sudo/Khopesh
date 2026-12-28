# Real-world benchmark

The corpus in `benchmark/sast_corpus/` is written alongside the scanner, so it can only ever
show that Khopesh finds the patterns its rules were built for. This directory points the
scanner at code nobody wrote for it and publishes what comes back, including the findings
that are wrong.

## Repositories

| Repository | Why it is here |
| --- | --- |
| [psf/requests](https://github.com/psf/requests) | Small, widely used library; mostly pinned development tooling, so it shows what the scanner does with open version floors. |
| [pallets/flask](https://github.com/pallets/flask) | Production web framework with a `uv.lock` covering its whole development environment. |
| [pallets/jinja](https://github.com/pallets/jinja) | Same house style as Flask, with a template engine's by-design use of `exec`, `pickle` and `sha1`. |
| [OWASP/NodeGoat](https://github.com/OWASP/NodeGoat) | Deliberately vulnerable Node app with a large, old lockfile: the true-positive side of the picture. |

OWASP Benchmark is not included: it is a Java benchmark and Khopesh has no Java rules, so a
score against it would measure nothing. Say so in a README rather than quoting a number.

## What was run

```bash
python benchmark/run_real_world_benchmark.py \
  --repo psf/requests --repo pallets/flask --repo pallets/jinja --repo OWASP/NodeGoat --repo appsecco/dvna --repo pallets/itsdangerous --repo encode/starlette --repo pallets/werkzeug \
  --markdown benchmark/real_world/results.md \
  --json benchmark/real_world/results.json
```

Each repository is cloned at the commit recorded in the results, scanned with
`khopesh scan <repo> --offline`, and the JSON report is kept for the review step. `--offline`
means the bundled NVD/OSV/KEV/EPSS database is the only input, so the run is deterministic and
does not depend on the network. Test, example and documentation directories are skipped, as
they are by default.

## How the findings were scored

**Dependency advisories (SCA).** One finding groups every advisory that applies to a pinned
version, so a human cannot review them one by one. They are checked by
`benchmark/real_world/verify_sca.py`, which re-parses the manifests itself, looks each advisory
up in the bundled database and compares version ranges with its own comparison code. A
reported advisory counts as a true positive when a range in the database covers the pinned
version, and an advisory the database says applies but the report omits counts as missed.
Run it yourself:

```bash
python benchmark/real_world/verify_sca.py --repo /path/to/checkout --report /path/to/khopesh.json
```

**Everything else (SAST, CI/CD, config).** Each finding was opened in the source and judged by
hand. The verdict and the reason for it are in `review_labels.json`, and the generated
`results.md` prints them one per row. "False positive" here means the rule fired on a
construct that is safe or intentional in that context, not that the rule is useless.
Verdicts for findings that a later version stopped reporting are kept under
`resolved_findings` so the record of what was wrong survives.

## Results

See [`results.md`](results.md) for the tables and the per-finding verdicts. The headline:

- Dependency advisories: 373 advisory/version pairs across the four repositories, all
  confirmed against the bundled database, none invented and none missed.
- Code and CI rules: 14 findings, 14 true positives, 0 false positives.

The previous run of this benchmark published 22 code findings with 8 false positives, all
of them SAST rules firing on a library's own intentional `exec`, `pickle` or `sha1` in
Flask and Jinja. Those eight are the acceptance test for the 1.4.0 taint engine: it reports
a dangerous call only when a data-flow path reaches it, so all eight are gone while every
true positive on `examples/vulnerable-app` and NodeGoat is unchanged.
[docs/taint.md](../../docs/taint.md) lists each of the eight and why it was wrong.

## Caveats

- **Small sample.** Four repositories is enough to catch a rule that fires on every
  framework, not enough to quote a precision figure as a property of the tool. Treat the
  percentages as a description of these runs.
- **Development environments count.** `uv.lock` pins test tooling as well as runtime
  dependencies, so a library can show advisories for packages its users never install. That
  is why Flask and Jinja look worse than the code they ship.
- **Lockfiles, not resolved installs.** Khopesh reads what the manifest says. It does not run
  the resolver, so it cannot tell you which version would be installed today.
- **No tuning.** These numbers were produced before and after the 1.3.0 fixes, and the rules
  were not changed to make this table look better. The three defects the review found
  (collapsed findings for a second version of the same package, a coarse curated range for
  npm `semver`, and a lost pyproject floor) were fixed because they were wrong, and the
  tables here are the state after those fixes.
- **Commits move.** Results are for the commit in the table. Re-running later scans newer
  code; `review_labels.json` is keyed by file and line and will need updating when the
  reviewed findings shift.
