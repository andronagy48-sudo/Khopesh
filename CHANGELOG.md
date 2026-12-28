# Changelog

All notable changes to Khopesh are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.6.0] - 2026-12-28

### Added

- **`getattr`/`setattr` and `**kwargs` in the Python taint engine.** `getattr(obj, "cmd")`
  with a literal name reads the field the way `obj.cmd` does, `setattr` writes it, and a
  keyword argument (`f(cmd=tainted)`, `f(**{"cmd": tainted})`) taints the matching
  parameter and the callee's `**kwargs`, so a sink reached through a keyword-only helper
  is reported with its path instead of being missed.
- **JavaScript/TypeScript data-flow taint (optional extra).** `pip install khopesh-sec[js]`
  installs `tree-sitter` and `tree-sitter-javascript`; `eval`, `new Function`,
  `child_process.exec`/`execSync`, `innerHTML`/`outerHTML` and `document.write` are then
  reported from a real path (source line, calls, sink line) instead of a line match.
  Sources `req.query`/`req.body`/`req.params`/`req.cookies`, `process.argv`, `process.env`;
  sanitisers `parseInt`, `Number`, `escapeHtml`, `DOMPurify.sanitize` and similar;
  intra-procedural flow plus local functions in both directions. The default install stays
  zero-dependency and keeps the pattern rules, and a scan that contains JavaScript says
  once that the extra is missing.

### Changed

- **JavaScript pattern rules and the flow engine no longer double-report.** With the
  `[js]` extra installed a pattern rule is skipped on the lines the flow engine explained,
  `eval("1 + 1")` (one literal argument) and `el.innerHTML = "<p>"` are no longer findings,
  an `innerHTML` assignment that goes through a sanitiser is left to the flow engine, and
  minified bundles (`*.min.js`, `*.bundle.js`) are skipped: on `appsecco/dvna` that removed
  five false positives from vendored jQuery and Showdown.
- **Benchmark: eight public repositories.** `appsecco/dvna`, `pallets/itsdangerous`,
  `encode/starlette` and `pallets/werkzeug` join the four existing ones: 47 findings at
  MEDIUM+, 46 reviewed true positives, one false positive (97.9% precision), four
  weak-source findings in their own column. The in-house corpus goes from 97.5% to 100%
  precision at 92.9% recall.
- **Weak-source findings are reported by default.** A path that starts at a local file, an
  environment variable or a stream is now reported at LOW confidence, marked weak, in its
  own section of the terminal, Markdown, HTML and SARIF output. The headline count, the
  posture score and `--fail-on` keep counting only MEDIUM+ findings, so a weak-source
  finding never fails a build by surprise. `--no-weak-sources` hides the section;
  `--taint-weak-sources` is gone (it is the default now).

## [1.5.0] - 2026-12-28

### Added

- **Framework route modelling.** The taint engine reads the routes a web framework
  registers and treats the parameters the framework fills from the request as `STRONG`
  sources, so `@app.route("/hosts/<host>/ping")` with `os.system("ping " + host)` is a
  finding with the URL as its source line. Flask (`route`, `get`/`post`/..., any decorator
  whose first argument is a path), Django (`path`/`re_path` in a urlconf, resolved through
  the import that names the view) and FastAPI/Starlette (`{item_id}` paths, `async def`
  handlers, `Query`/`Body`/`Path`/`Header`/`Form`/`File`/`Cookie` parameters).
- `tests/test_routes.py`: a handler per framework that reaches a sink, one that does not,
  and one whose parameter flows through a helper.
- **`getattr` / `setattr` and `**kwargs`.** `getattr(obj, "cmd")` with a literal name is read
  like `obj.cmd`, `setattr` writes the field, and a call that passes `cmd=tainted` or
  `**{"cmd": tainted}` taints the matching parameter (and the callee's `**kwargs`), so a
  sink reached through a keyword-only helper is reported.

### Fixed

- **CVE matching is scoped to the vendor and the operating system.** A live NVD CPE
  query for `cpe:2.3:a:openbsd:openssh:8.9p1` returned CVE-2008-3844, which only applies to
  the OpenSSH shipped in RHEL 4/5, and a real Ubuntu 22.04 scan reported it as CRITICAL. Each
  advisory's `configurations` are now read: an advisory whose application CPE names another
  product, or whose operating-system CPE names another distribution than the banner
  advertises, is dropped. Advisories with no CPE data (the bundled database) are unaffected,
  and an unknown platform keeps the old, permissive behaviour.
- **A distribution-patched banner no longer reads as an unpatched upstream version.**
  `OpenSSH_8.9p1 Ubuntu-3ubuntu0.15` keeps its upstream version, so every advisory fixed
  after 8.9p1 fired even though Ubuntu ships the fixes as backports. Those findings now carry
  `confidence: MEDIUM` and a description that names the distribution revision and says to
  confirm against the vendor advisory. New `--assume-vendor-patched` (netscan and IP scans)
  skips them and reports how many it skipped; it is off by default, so nothing is hidden
  without asking.

### Changed

- **Weak-source findings are reported by default**, in their own section: a path that starts
  at a local file, an environment variable or a stream is marked `weak`, reported at
  `confidence: LOW`, excluded from the posture score and from `--fail-on`, and counted in a
  separate line of every report and of the benchmark. `--no-weak-sources` hides them.
  `--taint-weak-sources` is gone (it was the opposite default). The headline numbers are
  unchanged: 0 false positives at MEDIUM and above on the four benchmark repositories, with
  3 weak-source paths listed separately.
- The route parameter reaches the rest of the engine unchanged, so it follows helpers,
  attributes and return values like any other source. `docs/taint.md` lists what is not
  covered (Django class-based views, `include()` prefixes, `Depends(...)`, `**kwargs`).


## [1.4.0] - 2026-12-28

### Added

- **Data-flow taint analysis for Python SAST.** The SAST engine no longer reports a
  dangerous call just because it exists: it follows request data, function arguments and
  return values across files, and reports a sink only when a source reaches it. Every
  finding carries the path — source line, the functions in between, sink line — in the
  JSON (`dataflow`), the terminal and Markdown reports, the HTML dashboard, and as a SARIF
  `codeFlow` for GitHub code scanning. Coverage and exact boundaries: `docs/taint.md`.
- **Field-sensitive tracking**: class attributes (`self.cmd` set in `__init__`, read by
  `run()`) and literal dict keys (`{"safe": ..., "user": ...}`) keep their own taint, so a
  command stored on an instance and executed later keeps the path from the constructor, and
  a clean key stays clean.
- **Inter-procedural tracking**: one call graph per scan resolves a callee by module, class
  or parameter type, so a query built in a helper and executed in a view is one finding with
  both lines. Sources include Flask `request.*`, Django `request.GET/POST/body/META`, Starlette
  `request.query_params`, `input()`, `sys.stdin`, `sys.argv`, HTTP client responses and socket
  reads; sanitizers include `int()`, `shlex.quote()`, `html.escape()`, `os.path.basename()`,
  `secure_filename()`, allow-list guards and parameterised queries.
- **New rules** `KHOPESH-SAST-011` (path traversal: request-level path reaching `open()`,
  `os.remove()`, `shutil.rmtree()`) and `KHOPESH-SAST-012` (template injection:
  `render_template_string()`, `Template()`, `Environment.from_string()`).
- **`--taint-weak-sources`**: also report paths that start at a local file, an environment
  variable or a stream object. Off by default, because those are configuration in every
  repository we measured; when on, they are graded `confidence: LOW` against `HIGH` for a
  request source.

### Changed

- **`KHOPESH-SAST-001`–`006` now require a taint path.** A call that no external data
  reaches is not a finding. For `exec(compile(src, ...))` the engine traces `src`: request
  data compiled and executed is reported, a config file (a weak source) is not, so Flask's
  and Jinja's config/template loading stays silent without being special-cased.
- **`KHOPESH-SAST-007` (weak hashes) is context-based in the positive direction**: MD5/SHA-1
  is reported when the surrounding names say the hash protects a secret (password, token,
  signature), not merely when they fail to say "cache".
- The benchmark's own numbers moved as a result: on the four public repositories the 8 SAST
  false positives on Flask and Jinja are gone with every true positive intact, and on the
  labelled corpus precision went 91.2% → 97.2% and recall 81.6% → 92.1%.

### Removed

- The pattern-based copies of the `eval`/`exec`, `os.system`, `subprocess`, `pickle`,
  `yaml.load` and SQL rules in `sast_engine.py`. They were the source of the false
  positives above; the taint engine owns those sinks now, so a finding is never reported
  twice.


## [1.3.2] - 2026-12-28

### Fixed

- **"Not in ARP (off-LAN or offline)" no longer shows up where there is no ARP table.**
  Android/Termux (and any host without `/proc/net/arp`, `arp` or `ip`) hides the
  neighbour cache from the process, so every host, including the ones that were
  answering on open ports, reported itself as off-LAN. The scan now reads the cache
  once per run and remembers whether it was readable at all: a host missing from a
  table that *was* read still says "Not in ARP (off-LAN or offline)", while a platform
  with no table says "Not available on this platform (Android/Termux blocks ARP)"
  (or "Unavailable: could not read the ARP table" elsewhere). The per-host
  `arp` / `ip neigh` lookup is skipped in that case too, so an Android scan no longer
  spawns one doomed subprocess per host.

## [1.3.1] - 2026-12-28

### Added

- **`netscan --workers`** (default 512, per-host capped at 20) and a shorter default
  per-port timeout (0.8 s) instead of 1.5 s. On a /24 at 55 ports (13,716 probes) that
  is 22 s instead of the 5+ minutes the same sweep used to take; `--timeout` and
  `--workers` still control both.
- **LAN hosts get their MAC and vendor.** The ARP/neighbour cache is read once per scan
  (`/proc/net/arp` on Linux, `arp -a` on Windows, `arp -an` on BSD/macOS) instead of
  asking the OS per host, so devices that are on the network stop printing
  "MAC / Vendor: Not in ARP (off-LAN or offline)". OUI lookups are cached too.
- **The GitHub Action has a test.** `.github/workflows/action-selftest.yml` runs the composite
  action against `examples/vulnerable-app`, a clean directory and a baselined re-scan, and
  asserts the exit status, SARIF, JSON report, CycloneDX SBOM, `findings-count` output and the
  `engines` / `exclude` / `baseline` inputs. `action.yml` gained a `json-file` input (so a run
  can produce the baseline the next run consumes) plus `json-file` and `findings-count`
  outputs, and passes `--no-color`.
- **Real-world benchmark** (`benchmark/real_world/`): four public repositories scanned at a
  pinned commit, dependency advisories verified against the bundled database by
  `verify_sca.py`, every other finding reviewed by hand with the verdict and the reason
  recorded in `review_labels.json`.

### Fixed

- **A network scan scored 100/100 next to its own MEDIUM finding.** The posture score
  damped the penalty by `files_scanned`, which for `netscan` is the probe count: a /24
  at 55 ports is 13,970 probes, so a 3-point MEDIUM became 0.13 points and rounded back
  to 100. Network scans now damp by host count, and any MEDIUM-or-worse finding caps the
  score at 89 (grade B), so a reported finding always shows in the grade. Code scans are
  unchanged: `psf/requests` is still 98/100 A (4 policy findings, which never count) and
  `pallets/flask` still 54/100 D.
- **The SYN-retry pass was the slowest phase of a LAN scan.** It ran at 10 workers with a
  1.4x timeout while the first pass ran at 64; it now runs at 256 workers with a 1.25x
  timeout, and the first pass runs at 512.
- **A second vulnerable version of a package disappeared.** Findings were deduplicated on
  (manifest, package, CVE), so a lockfile holding lodash 4.17.11 and 4.13.1 reported only one
  of them. Deduplication now includes the version, and `package-lock.json` and
  `pyproject.toml` entries carry their real line numbers instead of line 1, which is also what
  made the report fingerprints collide.
- **A fixed npm `semver` was reported as vulnerable.** The curated fallback range for
  CVE-2023-26115 was `everything below 7.5.2`, which flagged 6.4.0-7.5.1 even though the 6.x
  fix shipped in 6.3.1. The curated entry now has one range per major line.
- **Unpinned floors in one `pyproject.toml` collapsed into one finding**, because they all
  pointed at line 1 and a multi-advisory floor carries no single CVE for the fingerprint.

### Changed

- The displayed name is **Khopesh (khopesh-sec)** in the README, the CLI banner, the docs, the
  action name and the PyPI summary, so search results stop mixing it up with the other
  repositories called Khopesh. The package name stays `khopesh-sec`.

## [1.3.0] — 2026-12-28

This release is mostly about **trust in the output**: fewer findings that are not
real problems, a score that means something on a real repository, and a README
that explains the tool in the order you actually use it.

### Changed — behaviour

- **Test, example, documentation and vendored directories are no longer scanned
  by default** (`tests/`, `test/`, `examples/`, `docs/`, `vendor/`, `fixtures/`,
  `benchmarks/`, and their common variants). Test suites are full of deliberately
  broken code — `verify=False`, `pickle.loads(pickle.dumps(...))`, `debug=True` —
  and scanning them made clean libraries look broken. Use the new
  `--include-tests` flag to scan them anyway. The report prints a warning naming
  the directories that were skipped.
- **The posture score is now normalised and separated from hygiene.** The raw
  severity penalty is damped by project size (`÷ √(files ÷ 25)`), a CRITICAL caps
  the score at 55 and a HIGH at 80, and policy findings are scored separately.
  A fixed 100-point budget was saturating at 0/100 for any repository of a
  realistic size. See `docs/scoring.md`.
- **`KHOPESH-SCA-003` (unpinned dependency floor) is a policy finding.** It is
  reported once per dependency instead of once per advisory, it no longer counts
  towards the score, and it never trips `--fail-on`.
- **Dependency findings are grouped per package.** A pinned release with 60
  advisories used to produce 60 findings with the same fix; it now produces one
  finding that lists the advisories, the worst severity, and the highest fixed
  version (`KHOPESH-SCA-001`, `KHOPESH-SCA-002`).
- **`exec(compile(...))` is reported at MEDIUM / low confidence** instead of
  CRITICAL: it is the documented way to load a Python config file, and it is only
  exploitable when the path or contents are attacker controlled.
- **Lockfile findings point at the package block** instead of `uv.lock:1`.

### Added

- `--include-tests` for `scan` and `sbom`.
- `Finding.policy` and `summary.policy_findings` in JSON, `[POLICY]` in the
  terminal and Markdown reports, a "Policy (not scored)" tile and filter in the
  HTML dashboard, and `properties.policy` plus a `note` level in SARIF.
- `docs/rules.md`: every rule id with its severity and CWE.
- `docs/scoring.md`: the score model with worked examples on `psf/requests` and
  `pallets/flask`.
- `examples/vulnerable-app`: a small deliberately vulnerable app for a one-command
  demo, plus a demo screenshot and a social preview image.
- `SECURITY.md` and this changelog.

### Fixed

- **Python 3.10 support restored** (`requires-python = ">=3.10"`): `enum.StrEnum`
  and `datetime.UTC` are shimmed in `khopesh/_compat.py`, and `tomllib` falls back
  to `tomli` on 3.10 (declared as a conditional dependency). CI now tests 3.10
  through 3.13.
- `benchmark/README.md` no longer claims network benchmark results that are not in
  the repository.

## [1.2.2] — 2026-11-28

- Intelligence database refresh (NVD, OSV, CISA KEV, FIRST EPSS).
- Packaging metadata fixes.

## [1.2.1] — 2026-11-28

- Renamed the project from AegisScan to Khopesh.
- Test suite and CI hardening; self-scan clean.

## [1.1.0] — 2026-11-28

- Reporters, SCA, CI/CD and config engines hardened after an external review.

## [1.0.0] — 2026-11-27

- First public release: SAST, secrets, SCA, config, CI/CD, PCAP and network
  scanning with HTML, SARIF, JSON and Markdown reports.
