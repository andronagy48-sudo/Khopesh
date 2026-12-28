<h1 align="center">Khopesh (khopesh-sec)</h1>

<p align="center"><b>One command that scans a repo — or a subnet — and tells you what to fix first.</b></p>

<p align="center">
  <a href="https://github.com/andronagy48-sudo/Khopesh/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/andronagy48-sudo/Khopesh/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://pypi.org/project/khopesh-sec/"><img alt="PyPI" src="https://img.shields.io/pypi/v/khopesh-sec.svg"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-blue.svg">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green.svg">
</p>

![Khopesh scanning the deliberately vulnerable demo app](docs/demo.png)

Khopesh is a security scanner for the moment you just want an answer. Point it at
a folder and it reads the code, the dependencies, the Dockerfiles, the CI workflows
and the web config, then prints a short list of findings with a fix for each one.
Point it at an IP, a hostname or a CIDR range and it does the same for open ports,
service versions, CVEs, TLS and HTTP headers.

It has **no runtime dependencies** on Python 3.11+ (one small `tomli` shim on 3.10),
it ships with its own offline CVE / CISA KEV / FIRST EPSS data, and it never sends
your source code anywhere. Everything is one `pip install` and one command.

---

## Install and first scan (30 seconds)

```bash
pip install khopesh-sec
khopesh scan .
```

That is the whole setup. `khopesh` is on your PATH; `python -m khopesh` works too.

On the demo app in this repo (`examples/vulnerable-app`, deliberately insecure) the
output looks like this:

```text
======================================================================
  Khopesh (khopesh-sec) v1.4.0 — Multi-Engine Vulnerability Assessment
======================================================================
  Target        : examples/vulnerable-app
  Engines       : CICD, CONFIG, PCAP, SAST, SCA, SECRETS
  Files Scanned : 4 (0.02s)
  Posture Score : 0/100 (Grade F)
  Policy Issues : 0
----------------------------------------------------------------------
  CRITICAL: 3  |  HIGH: 7  |  MEDIUM: 1  |  LOW: 0  |  INFO: 0  |  TOTAL: 11
======================================================================
  [CRITICAL] [EPSS 6.2%] KHOPESH-SCA-001 [CVE-2020-14343] Vulnerable dependency: pyyaml 5.3.1 (1 advisory(ies): CVE-2020-14343)
             at requirements.txt:2
             | pyyaml (5.3.1)
             How to Close / Fix:
               Upgrade `pyyaml` to version `5.4` or newer.

  [CRITICAL] KHOPESH-SAST-006 [CWE-89] SQL injection via a tainted query string
             at app.py:15
             | return conn.execute(query).fetchall()
             Data flow: parameter `username` of `find_user()` (app.py:12) -> conn.execute() argument (app.py:15)
             How to Close / Fix:
               Use parameterised queries (`cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))`).

  [CRITICAL] KHOPESH-SAST-001 [CWE-95] Dangerous dynamic code execution via eval()
             at app.py:35
             | return eval(expression)
             Data flow: parameter `expression` of `evaluate()` (app.py:33) -> eval() argument (app.py:35)
             How to Close / Fix:
               Replace `eval()` with `ast.literal_eval()` for safe data parsing or explicit dispatch tables.

  ... 8 more findings (HIGH and MEDIUM), each with the same location, evidence and fix
```

Every finding carries the location and a concrete fix, plus a CWE where the rule has one. Findings are
sorted by what to fix first: CISA KEV (actively exploited) first, then EPSS score,
then severity.

---

## Accuracy on real code

The tool is measured two ways, and both publish the misses.

- **Labelled corpus** (`benchmark/sast_corpus/`, 69 files with known expected CWEs): 97.5%
  precision and 92.9% recall on its own rules (100% precision on Python alone), side by side
  with Bandit on the same Python subset. Details in [benchmark/README.md](benchmark/README.md).
- **Four public repositories** (`benchmark/real_world/`, reviewed by hand at a pinned commit):
  373 dependency advisories, all confirmed against the bundled NVD/OSV data, 0 invented and 0
  missed; 14 code and CI findings at MEDIUM and above, all 14 true positives and 0 false positives
  (plus 3 weak-source paths listed separately at LOW confidence, not counted). The eight
  false positives this benchmark used to publish were the reason for the data-flow engine in
  1.4.0: they were dangerous calls with no path to them, and
  [docs/taint.md](docs/taint.md) lists each one and what replaced it.

| Repository | Findings | Dependency advisories | Code/CI true positive | Code/CI false positive |
| --- | ---: | ---: | ---: | ---: |
| psf/requests | 4 | 18 | 0 | 0 |
| pallets/flask | 7 | 54 | 0 | 0 |
| pallets/jinja | 12 | 54 | 3 | 0 |
| OWASP/NodeGoat | 74 | 247 | 11 | 0 |

OWASP Benchmark is a Java benchmark and Khopesh has no Java rules, so it is not scored there.

## Where Khopesh fits

Khopesh is not trying to replace Semgrep, Snyk or a full platform. It is for the
case where those are too heavy: a student laptop, a small team with no security
budget, a first pass before a code review, a lab machine you want to check over
lunch. One command, no account, no cloud upload, no dashboard to learn.

Pick it when you want:

- **One tool for code *and* network.** `khopesh scan .` and `khopesh netscan 192.168.1.0/24` share the same report formats.
- **Offline by default.** CVE, KEV and EPSS data is bundled; `--offline` gives the same results with no network at all.
- **A score you can defend.** The posture score is size-normalised and separates hygiene issues from vulnerabilities — see [docs/scoring.md](docs/scoring.md).
- **Reports you can attach.** HTML dashboard, SARIF for GitHub code scanning, JSON, Markdown, CycloneDX SBOM.

Since 1.4.0 the Python SAST engine is a real taint tracker: it follows request data,
function arguments, return values, class attributes (`self.command` set in `__init__`
and run by another method) and literal dict keys across files, and only reports a
dangerous call when the path reaches it — every such finding carries the source line,
the fields and functions in between and the sink line. It also reads the routes a
framework registers, so a parameter taken from the URL counts as user data
([docs/taint.md](docs/taint.md)).

Do **not** pick it when you need whole-program analysis in several languages at once
(only Python has data-flow here), field-sensitive object tracking, framework route
modelling, a managed policy engine, or continuous monitoring. Khopesh is a fast first
pass with honest limits — [docs/taint.md](docs/taint.md) and
[benchmark/README.md](benchmark/README.md) publish what it misses.

---

## Commands

| Command | What it does |
| --- | --- |
| `khopesh scan [TARGET]` | Scan a directory, a single file, or an IP / hostname / CIDR (auto-detected). Default target: `.` |
| `khopesh netscan TARGET` | Port + service + CVE scan of an IPv4/IPv6 host or subnet (up to /16) |
| `khopesh sbom [TARGET]` | CycloneDX v1.5 JSON SBOM of the project's dependencies |
| `khopesh pcap FILE` | Forensics on a `.pcap`/`.cap`: port scans, cleartext auth, SMBv1 |
| `khopesh audit-host` | Audit this machine's listening ports for risky wildcard exposure |
| `khopesh headers URL` | Passive TLS + HTTP security header audit of one URL |
| `khopesh db-info` | Show the bundled CVE / KEV / EPSS data and its provenance |
| `khopesh update-db` | Refresh the local CVE / KEV / EPSS databases from official APIs |

### `khopesh scan`

| Flag | Default | Meaning |
| --- | --- | --- |
| `TARGET` | `.` | Directory, file, IPv4/IPv6 address, hostname, or CIDR |
| `--engines LIST` | all | `sast,secrets,sca,config,cicd,pcap` (comma-separated) |
| `--include-tests` | off | Also scan `tests/`, `examples/`, `docs/`, `vendor/` (skipped by default) |
| `--no-weak-sources` | on (shown) | Hide the separate list of data-flow paths that start at a local file, an environment variable or a stream (LOW confidence, never scored) |
| `--exclude GLOB` | — | Extra path glob to skip (repeatable; `.khopeshignore` also works) |
| `--offline` | off | No live OSV/NVD/EPSS lookups |
| `--sbom FILE` | — | Also write a CycloneDX SBOM |
| `--ports`, `--timeout`, `--workers`, `--max-hosts` | see `--help` | Port list, per-port timeout, probe threads, CIDR host cap for IP targets |
| `--html FILE` / `--sarif FILE` / `--json FILE` / `--md FILE` | — | Write that report format |
| `--baseline FILE` | — | Only report findings that are new since a previous JSON report |
| `--fail-on LEVEL` | `none` | Exit 1 if a *security* finding at or above `critical/high/medium/low` exists |
| `--no-color` | off | Plain output for logs |

### `khopesh netscan`, `pcap`, `audit-host`, `headers`

All four accept the same report flags (`--html`, `--sarif`, `--json`, `--md`,
`--baseline`, `--fail-on`, `--no-color`). `netscan` adds `--ports`, `--timeout`
(default 0.8 s), `--workers` (default 512, capped at 20 per host), `--max-hosts`,
`--offline`, `--assume-vendor-patched` (skip CVE findings on a distribution-revision banner
such as `Ubuntu-3ubuntu0.15`, and say how many were skipped); `headers` adds `--timeout`.

Exit codes: `0` clean, `1` a `--fail-on` gate tripped, `2` bad usage or target.

---

## What each engine checks

| Engine | Checks |
| --- | --- |
| SAST | Data-flow taint analysis for Python (sources → functions → sinks, with the path on every finding): SQL injection, command injection, `eval`/`exec`, `pickle`/YAML deserialisation, path traversal, template injection, framework route parameters (Flask, Django, FastAPI); plus TLS verification off, `debug=True`, `mktemp`, weak hashes and JS/TS patterns (or JS/TS data flow with the `[js]` extra) |
| Secrets | AWS/GitHub/Stripe/Slack tokens, private key blocks, frontend-exposed server secrets, high-entropy assignments |
| SCA | `requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` against the bundled CVE database and OSV.dev |
| Config | Dockerfile / Compose hardening, web server config, permissive CORS, CSP `unsafe-eval` |
| CI/CD | GitHub Actions: `pull_request_target` + checkout, script injection, unpinned actions, broad `permissions`, self-hosted runners |
| PCAP | SYN scans, cleartext Basic auth, SMBv1 negotiation |
| Network | Open ports, service/version fingerprint, CVE matching scoped to the product *and* its operating system (a RHEL-only advisory is not reported on Ubuntu), TLS certificate and protocol issues |
| Web | TLS version, HSTS, CSP, `X-Frame-Options`, `nosniff`, cookie flags, banner disclosure |

The full rule list, with severity and CWE for every rule id, is in
[docs/rules.md](docs/rules.md).

---

## What gets scanned

Khopesh skips what is not shipped: `.git`, virtualenvs, `node_modules`, build
output — and, since 1.3.0, **`tests/`, `examples/`, `docs/`, `vendor/` and
fixtures**. Test suites are full of deliberately broken code (`verify=False`,
`pickle` round-trips, `debug=True`); scanning them made clean libraries look
broken. Pass `--include-tests` to include them anyway, and the report tells you
when directories were skipped.

Files over 2 MB are skipped (25 MB for `.pcap`). Use `.khopeshignore` for
anything project-specific.

## The score

`100 - weighted findings`, damped by project size, with a cap for
critical/high findings and hygiene issues scored separately:

| | |
| --- | --- |
| Weights | CRITICAL 20 · HIGH 8 · MEDIUM 3 · LOW 1 · INFO 0 |
| Size damping | penalty ÷ √(files scanned ÷ 25) |
| Caps | any CRITICAL ≤ 55, any HIGH ≤ 80 |
| Policy findings | reported but excluded from the score (max 8 points of deduction) |
| Grades | A ≥ 90 · B ≥ 75 · C ≥ 60 · D ≥ 40 · F < 40 |

Worked examples, including two real open-source projects, are in
[docs/scoring.md](docs/scoring.md).

**Policy findings** are hygiene, not vulnerabilities: an unpinned floor like
`requests>=2.0` may resolve to a patched release, so it is reported once per
dependency as `KHOPESH-SCA-003` and kept out of the score and out of `--fail-on`.

## CI gate

```yaml
- run: pip install khopesh-sec
- run: khopesh scan . --fail-on high --sarif khopesh.sarif --baseline .khopesh-baseline.json
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: khopesh.sarif
```

`--baseline` compares against an earlier JSON report and reports only new
findings, so you can adopt the gate on a codebase that already has findings.

## Network scanning

```bash
khopesh netscan 192.168.1.10 --ports 22,80,443,3306
khopesh scan 192.168.1.0/24 --ports 1-1024 --json lan.json
khopesh audit-host
khopesh pcap capture.pcap
khopesh headers https://example.com
```

Only scan hosts you own or have written permission to test. Unauthorised scanning
is illegal in most places; `netscan` deliberately caps CIDR scans at /16.

## Keeping the data fresh

```bash
khopesh db-info                 # what is bundled, and where it came from
khopesh update-db               # refresh CVE + KEV + EPSS from official APIs
NVD_API_KEY=... khopesh update-db --sources nvd,kev,epss
```

`update-db` writes to your user data directory, so the packaged data stays
untouched and upgrades are safe.

## Troubleshooting

**`pip install khopesh-sec` fails on Python 3.10.** Fixed in 1.3.0 — 3.10 is
supported again (3.10–3.13 are tested in CI). If you are pinned to an older
release, upgrade.

**The score is F but I only have test code flagged.** You are on an older version
that scanned `tests/`. On 1.3.0+ those directories are skipped by default; check
the warning line in the report, and use `--include-tests` only when you mean it.

**My project has dozens of "unpinned floor" findings.** Those are policy findings
(`KHOPESH-SCA-003`), one per dependency, not scored, and they never trip
`--fail-on`. Pin your floors or add a lockfile and they disappear.

**A finding is a false positive.** Suppress it inline — `# khopesh: ignore[KHOPESH-SAST-006]`
on the same line, or `# khopesh: ignore-next-line[KHOPESH-SAST-006]` above it — or
permanently with `--baseline`. Please also open an issue: precision reports are the
most useful kind.

**`--fail-on high` exits 1 in CI but I expected it to pass.** The gate only counts
security findings, so a real HIGH/CRITICAL is present. Run without `--fail-on` to
see the list, and use `--baseline` to gate only on new findings.

**Live lookups fail behind a proxy or on an air-gapped machine.** Add `--offline`;
results then come from the bundled database. Warnings in the report say when a live
lookup was skipped.

**`khopesh: command not found`.** Use `python -m khopesh`, or check that your
`pip` and your `python` are the same interpreter (`python -m pip install khopesh-sec`).

**The HTML report is blank.** It is a single self-contained file with inline
JavaScript; open it in a normal browser tab rather than a text preview.

## Development

```bash
git clone https://github.com/andronagy48-sudo/Khopesh.git
cd Khopesh
pip install -e ".[dev]"
pytest -q --cov=khopesh          # coverage gate: 80%
ruff check khopesh tests
mypy khopesh                     # strict
python benchmark/run_sast_benchmark.py   # precision / recall on the labelled corpus
```

CI runs all of that on Python 3.10, 3.11, 3.12 and 3.13. Contributions are
welcome; please keep the tests green and add a `CHANGELOG.md` entry for behaviour
changes.

## License and security policy

MIT — see [LICENSE](LICENSE). To report a vulnerability in Khopesh itself, read
[SECURITY.md](SECURITY.md) first: please do not open a public issue for a
security bug.
