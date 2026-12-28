# Changelog

All notable changes to Khopesh are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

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
