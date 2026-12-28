# Khopesh Accuracy Benchmark

This directory contains a reproducible benchmark suite for measuring Khopesh's accuracy in three settings:

1. **SAST & Secrets (`benchmark/sast_corpus/` + `benchmark/run_sast_benchmark.py`)**: A 61-file labeled corpus (48 Python, 13 JavaScript/TypeScript) measuring precision, recall, and F1 per CWE and overall, with optional side-by-side comparison against [Bandit](https://bandit.readthedocs.io/) on the Python subset.
2. **Network Fingerprinting & CVE Recall (`benchmark/docker-compose.yml` + `benchmark/ground_truth.json` + `benchmark/run_network_benchmark.py`)**: Six version-pinned official Docker images bound exclusively to `127.0.0.1`, measuring service detection rate, exact version accuracy, and must-detect CVE recall, with optional side-by-side comparison against `nmap -sV`. The harness writes `benchmark/results/network_results.md` and `.json` when you run it; those files are **not committed** (they depend on the Docker images, host timing and `nmap` version you have), so run it yourself or read the artifact from the Benchmark workflow run.

3. **Real-world repositories (`benchmark/real_world/`)**: four public repositories - `psf/requests`, `pallets/flask`, `pallets/jinja` and `OWASP/NodeGoat` - scanned at a pinned commit, with every dependency advisory verified against the bundled database and every other finding reviewed by hand. See [`real_world/README.md`](real_world/README.md) and the generated [`real_world/results.md`](real_world/results.md).

The goal is honest measurement, not tuning the scanner to pass a test suite. Deliberately hard cases (interprocedural taint, container/dict taint, aliased imports, sanitizer functions, and unimplemented CWE classes such as `CWE-330`) are included so misses and false positives are visible.

## How to Run

### 1. SAST & Secrets Benchmark (Runs Locally Without Docker)

```bash
python benchmark/run_sast_benchmark.py \
  --markdown benchmark/results/sast_results.md \
  --json benchmark/results/sast_results.json
```

If `bandit` is installed on `PATH`, the script automatically runs `bandit -f json` on the Python files in `benchmark/sast_corpus/` and reports both tools side-by-side on the identical 48-file Python subset. Pass `--no-bandit` to skip Bandit.

### 2. Network Fingerprint & CVE Benchmark (Requires Docker)

```bash
docker compose -f benchmark/docker-compose.yml up -d --wait
python benchmark/run_network_benchmark.py \
  --markdown benchmark/results/network_results.md \
  --json benchmark/results/network_results.json
docker compose -f benchmark/docker-compose.yml down -v
```

Options:
- `--online`: Runs a second Khopesh pass with `offline=False` (live NIST NVD v2.0 CPE API lookup) in addition to the default offline pass.
- `--timeout SECONDS`: Per-port TCP probe timeout (default `2.5`).
- `--no-nmap`: Skip side-by-side `nmap -sV -Pn` comparison even when `nmap` is installed.

The GitHub Actions workflow in `.github/workflows/benchmark.yml` runs both benchmarks automatically on manual dispatch (`workflow_dispatch`) and on a weekly schedule, publishing the results to `$GITHUB_STEP_SUMMARY` and uploading `benchmark/results/` as an artifact. Only the SAST results (`benchmark/results/sast_results.md` / `.json`) are committed, because they are deterministic; the network numbers live in the workflow artifact.

The SAST numbers below were re-measured at 1.3.0 (2026-12-28) and are unchanged from the previous release: the scoring and scope changes in 1.3.0 do not touch detection.

## Methodology

### SAST Scoring

- Every corpus file declares ground truth in header comments: `# EXPECT: <CWE-ID>` (or `# EXPECT: NONE`) in Python, and `// EXPECT: <CWE-ID>` (or `// EXPECT: NONE`) in JS/TS.
- Findings are matched to expectations per file by normalized CWE count (`tp = min(expected, actual)`, `fp = max(0, actual - expected)`, `fn = max(0, expected - actual)`).
- Equivalent CWEs are canonicalized for fair cross-tool scoring: `CWE-328 -> CWE-327`, `CWE-94 -> CWE-95`, `CWE-259 -> CWE-798`, `CWE-321 -> CWE-798`.
- For Bandit, three test IDs that use broader CWEs in Bandit's taxonomy are mapped to the corpus CWEs (`B102`/`B307 -> CWE-95`, `B506 -> CWE-502`) so Bandit is not penalized for CWE numbering differences.

### Network Scoring

- **Service Detection Rate**: Fraction of target ports where the scanner reports the port open and identifies the expected product.
- **Exact Version Accuracy**: Evaluated only on targets where `expected_version` is non-null (services that advertise their version over the wire without authentication: `httpd:2.4.49`, `nginx:1.20.0`, `mysql:5.7.30`). Services that do not advertise versions in pre-auth banners (`redis:6.2.6`, `postgres:13.4`, `tomcat:9.0.50` default `HEAD /`) have `expected_version: null` and are excluded from the version accuracy denominator.
- **Must-Detect CVE Recall**: Fraction of curated `must_detect_cves` in `ground_truth.json` emitted by Khopesh for each target port. Standard `nmap -sV` does not perform CVE lookup and is reported as `N/A` for CVE recall.

## Known Biases and Caveats

- **Small synthetic corpus**: 61 single-file fixtures cannot represent full multi-file production repositories. The `real_world/` benchmark exists to show what happens on real code; it found that the SAST rules are weakest on framework internals, where `exec` and `pickle` are the design rather than the bug.
- **In-house corpus design**: Although hard cases and missing rule categories (`CWE-330`) were deliberately added, a corpus written alongside the project will inevitably align more closely with the scanner's supported CWEs than an external benchmark such as OWASP Benchmark.
- **Bandit import-level warnings**: Bandit emits separate low-severity warnings for imports (`B404` for `import subprocess`, `B403` for `import pickle`) as well as `B603`/`B607` on safe `subprocess.run([...])` calls and constant shell commands. Under strict count-based scoring, those extra warnings count as false positives; teams using Bandit in practice typically filter by severity/confidence (`-ll -ii`) or skip `B404`/`B603`.
- **Single-pass local network setup**: Docker containers bound to `127.0.0.1` have sub-millisecond RTT and no firewall/IDS interference, representing a best-case network transport environment.

## Real-World Results (summary)

Measured with `python benchmark/run_real_world_benchmark.py --repo psf/requests --repo pallets/flask --repo pallets/jinja --repo OWASP/NodeGoat`, offline, at the commits in `real_world/results.json`:

| Repository | Findings | Dependency advisories (verified) | Code/CI true positive | Code/CI false positive |
| --- | ---: | ---: | ---: | ---: |
| psf/requests | 4 | 18 | 0 | 0 |
| pallets/flask | 10 | 54 | 0 | 3 |
| pallets/jinja | 17 | 54 | 3 | 5 |
| OWASP/NodeGoat | 74 | 247 | 11 | 0 |

All 373 dependency advisories matched an affected version range in the bundled NVD/OSV data; none was invented and none was missed. The eight false positives are SAST rules firing on Flask's and Jinja's own intentional use of `exec`, `pickle` and `sha1` - a framework's `exec` looks exactly like an injection to a rule that reads one line at a time. Per-finding verdicts and reasoning are in `real_world/results.md`.

## Latest SAST Results

Measured with `python benchmark/run_sast_benchmark.py` against `benchmark/sast_corpus/` (61 files: 48 Python, 13 JS/TS). Regenerate with that command; the committed tables below come from `benchmark/results/sast_results.md`:

### Overall Accuracy

| Tool | Scope | Files | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Khopesh | All (Python + JS/TS) | 61 | 31 | 3 | 7 | 91.2% | 81.6% | 86.1% |
| Khopesh | Python only | 48 | 24 | 2 | 7 | 92.3% | 77.4% | 84.2% |
| Bandit (1.9.4) | Python only | 48 | 26 | 17 | 5 | 60.5% | 83.9% | 70.3% |

### Khopesh Per-CWE Breakdown (All Files)

| CWE | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CWE-295 | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-327 | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-330 | 0 | 0 | 2 | 0.0% | 0.0% | 0.0% |
| CWE-377 | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-489 | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-502 | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-78 | 6 | 1 | 1 | 85.7% | 85.7% | 85.7% |
| CWE-79 | 3 | 1 | 0 | 75.0% | 100.0% | 85.7% |
| CWE-798 | 3 | 0 | 1 | 100.0% | 75.0% | 85.7% |
| CWE-89 | 5 | 1 | 2 | 83.3% | 71.4% | 76.9% |
| CWE-95 | 4 | 0 | 1 | 100.0% | 80.0% | 88.9% |

### Khopesh Misses (7 False Negatives)

- `py_random_token_insecure.py`, `py_random_reset_code_insecure.py` (`CWE-330`): Khopesh does not yet have an insecure-PRNG rule for Python's `random` module.
- `py_sqli_hard_interprocedural.py` (`CWE-89`): Intraprocedural AST tracking does not follow taint across helper function returns.
- `py_sqli_hard_dict_taint.py` (`CWE-89`): Container/subscript taint (`queries["by_id"]`) is not tracked.
- `py_cmdi_hard_aliased_import.py` (`CWE-78`): Aliased imports (`from os import system as run_shell`) are not resolved back to `os.system`.
- `py_eval_hard_builtin_alias.py` (`CWE-95`): Indirect builtin assignment (`evaluator = eval; evaluator(payload)`) is not resolved.
- `py_secret_hard_split_concat.py` (`CWE-798`): Line-based regex secret scanning misses credentials assembled across multiple variables.

### Khopesh False Positives (3 False Positives)

- `py_sqli_hard_sanitizer_safe.py` (`CWE-89`): Allowlist validation (`if sort_col not in ALLOWED_COLS`) is not recognized as sanitizing dynamic SQL.
- `py_cmdi_hard_shlex_quote_safe.py` (`CWE-78`): `shlex.quote(...)` inside `subprocess.run(..., shell=True)` is not recognized as a shell sanitizer.
- `js_xss_hard_dompurify_safe.js` (`CWE-79`): `DOMPurify.sanitize(...)` assigned to `el.innerHTML` is not excluded by the JS/TS regex rule.
