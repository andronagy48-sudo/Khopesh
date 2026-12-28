# Khopesh Accuracy Benchmark

This directory contains a reproducible benchmark suite for measuring Khopesh's accuracy in three settings:

1. **SAST & Secrets (`benchmark/sast_corpus/` + `benchmark/run_sast_benchmark.py`)**: A 69-file labeled corpus (56 Python, 13 JavaScript/TypeScript) measuring precision, recall, and F1 per CWE and overall, with optional side-by-side comparison against [Bandit](https://bandit.readthedocs.io/) on the Python subset.
2. **Network Fingerprinting & CVE Recall (`benchmark/docker-compose.yml` + `benchmark/ground_truth.json` + `benchmark/run_network_benchmark.py`)**: Six version-pinned official Docker images bound exclusively to `127.0.0.1`, measuring service detection rate, exact version accuracy, and must-detect CVE recall, with optional side-by-side comparison against `nmap -sV`. The harness writes `benchmark/results/network_results.md` and `.json` when you run it; those files are **not committed** (they depend on the Docker images, host timing and `nmap` version you have), so run it yourself or read the artifact from the Benchmark workflow run.

3. **Real-world repositories (`benchmark/real_world/`)**: eight public repositories - `psf/requests`, `pallets/flask`, `pallets/jinja`, `pallets/itsdangerous`, `pallets/werkzeug`, `encode/starlette`, `OWASP/NodeGoat` and `appsecco/dvna` - scanned at a pinned commit, with every dependency advisory verified against the bundled database and every other finding reviewed by hand. See [`real_world/README.md`](real_world/README.md) and the generated [`real_world/results.md`](real_world/results.md).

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

- **Small synthetic corpus**: 69 single-file fixtures cannot represent full multi-file production repositories. The `real_world/` benchmark exists to show what happens on real code; it is what exposed the framework-internals false positives (where `exec` and `pickle` are the design rather than the bug) that the 1.4.0 data-flow engine was built to remove.
- **In-house corpus design**: Although hard cases and missing rule categories (`CWE-330`) were deliberately added, a corpus written alongside the project will inevitably align more closely with the scanner's supported CWEs than an external benchmark such as OWASP Benchmark.
- **Bandit import-level warnings**: Bandit emits separate low-severity warnings for imports (`B404` for `import subprocess`, `B403` for `import pickle`) as well as `B603`/`B607` on safe `subprocess.run([...])` calls and constant shell commands. Under strict count-based scoring, those extra warnings count as false positives; teams using Bandit in practice typically filter by severity/confidence (`-ll -ii`) or skip `B404`/`B603`.
- **Single-pass local network setup**: Docker containers bound to `127.0.0.1` have sub-millisecond RTT and no firewall/IDS interference, representing a best-case network transport environment.

## Real-World Results (summary)

Measured with `python benchmark/run_real_world_benchmark.py` over eight public repositories, offline, at the commits in `real_world/results.json`:

| Repository | Findings (all engines) | Dependency advisories (verified) | Code/CI at MEDIUM+ | True positive | False positive | Weak-source LOW |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [psf/requests](https://github.com/psf/requests) | 4 | 18 | 0 | 0 | 0 | 0 |
| [pallets/flask](https://github.com/pallets/flask) | 8 | 54 | 0 | 0 | 0 | 1 |
| [pallets/jinja](https://github.com/pallets/jinja) | 14 | 54 | 3 | 3 | 0 | 2 |
| [OWASP/NodeGoat](https://github.com/OWASP/NodeGoat) | 74 | 247 | 11 | 11 | 0 | 0 |
| [appsecco/dvna](https://github.com/appsecco/dvna) | 7 | 13 | 3 | 3 | 0 | 0 |
| [pallets/itsdangerous](https://github.com/pallets/itsdangerous) | 12 | 54 | 3 | 3 | 0 | 0 |
| [encode/starlette](https://github.com/encode/starlette) | 27 | 2 | 26 | 26 | 0 | 0 |
| [pallets/werkzeug](https://github.com/pallets/werkzeug) | 3 | 30 | 1 | 0 | 1 | 1 |

47 code and CI findings at MEDIUM+ across the eight repositories, 46 reviewed true positives and 1 false positive (97.9% precision), plus 4 weak-source findings in their own column - never added to the headline count. Every dependency advisory that has an affected range in the bundled NVD/OSV data matched one; none was invented.

The eight false positives this benchmark used to publish (Flask's and Jinja's own `exec`, `pickle` and `sha1` calls) disappeared with the 1.4.0 data-flow engine, which reports a dangerous call only when a taint path reaches it. The one remaining false positive is Werkzeug's debugger console (`tmp.innerHTML = data`), where the JavaScript engine has no `fetch()` model to build a path with and the pattern rule reports the line; `docs/taint.md` explains that limit. Per-finding verdicts are in `real_world/results.md`.

## Latest SAST Results

Measured with `python benchmark/run_sast_benchmark.py` against `benchmark/sast_corpus/` (69 files: 56 Python, 13 JS/TS), side by side with Bandit on the Python subset. Regenerate with that command; the committed tables are `benchmark/results/sast_results.md`.

- **Generated:** 2026-12-28T18:17:42Z
- **Corpus:** 69 files (56 Python, 13 JavaScript/TypeScript)

## Overall Accuracy

| Tool | Scope | Files | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Khopesh | All (Python + JS/TS) | 69 | 39 | 0 | 3 | 100.0% | 92.9% | 96.3% |
| Khopesh | Python only | 56 | 32 | 0 | 3 | 100.0% | 91.4% | 95.5% |
| Bandit (1.9.4) | Python only | 56 | 30 | 22 | 5 | 57.7% | 85.7% | 69.0% |

## Khopesh Per-CWE Breakdown (All Files)

| CWE | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CWE-295 | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-327 | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-330 | 0 | 0 | 2 | 0.0% | 0.0% | 0.0% |
| CWE-377 | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-489 | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-502 | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-78 | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-79 | 3 | 1 | 0 | 75.0% | 100.0% | 85.7% |
| CWE-798 | 3 | 0 | 1 | 100.0% | 75.0% | 85.7% |
| CWE-89 | 8 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-95 | 6 | 0 | 0 | 100.0% | 100.0% | 100.0% |

## Khopesh Misses (False Negatives)

| File | Expected CWE | Missed |
| --- | --- | ---: |
| `py_random_reset_code_insecure.py` | CWE-330 | 1 |
| `py_random_token_insecure.py` | CWE-330 | 1 |
| `py_secret_hard_split_concat.py` | CWE-798 | 1 |

## Khopesh False Positives

| File | Reported CWE | Rule | Line | Snippet |
| --- | --- | --- | ---: | --- |
| `js_xss_hard_dompurify_safe.js` | CWE-79 | KHOPESH-SAST-101 | 3 | `el.innerHTML = DOMPurify.sanitize(userHtml);` |

## Overall Accuracy

| Tool | Scope | Files | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Khopesh | All (Python + JS/TS) | 67 | 38 | 1 | 3 | 97.4% | 92.7% | 95.0% |
| Khopesh | Python only | 54 | 31 | 0 | 3 | 100.0% | 91.2% | 95.4% |
| Bandit (1.9.4) | Python only | 54 | 29 | 20 | 5 | 59.2% | 85.3% | 69.9% |

## Khopesh Per-CWE Breakdown (All Files)

| CWE | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CWE-295 | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-327 | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-330 | 0 | 0 | 2 | 0.0% | 0.0% | 0.0% |
| CWE-377 | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-489 | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-502 | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-78 | 8 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-79 | 3 | 1 | 0 | 75.0% | 100.0% | 85.7% |
| CWE-798 | 3 | 0 | 1 | 100.0% | 75.0% | 85.7% |
| CWE-89 | 8 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-95 | 6 | 0 | 0 | 100.0% | 100.0% | 100.0% |

## Khopesh Misses (False Negatives)

| File | Expected CWE | Missed |
| --- | --- | ---: |
| `py_random_reset_code_insecure.py` | CWE-330 | 1 |
| `py_random_token_insecure.py` | CWE-330 | 1 |
| `py_secret_hard_split_concat.py` | CWE-798 | 1 |

## Khopesh False Positives

| File | Reported CWE | Rule | Line | Snippet |
| --- | --- | --- | ---: | --- |
| `js_xss_hard_dompurify_safe.js` | CWE-79 | KHOPESH-SAST-101 | 3 | `el.innerHTML = DOMPurify.sanitize(userHtml);` |

## Overall Accuracy

| Tool | Scope | Files | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Khopesh | All (Python + JS/TS) | 61 | 35 | 1 | 3 | 97.2% | 92.1% | 94.6% |
| Khopesh | Python only | 48 | 28 | 0 | 3 | 100.0% | 90.3% | 94.9% |
| Bandit (1.9.4) | Python only | 48 | 26 | 17 | 5 | 60.5% | 83.9% | 70.3% |

## Khopesh Per-CWE Breakdown (All Files)

| CWE | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CWE-295 | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-327 | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-330 | 0 | 0 | 2 | 0.0% | 0.0% | 0.0% |
| CWE-377 | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-489 | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-502 | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-78 | 7 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-79 | 3 | 1 | 0 | 75.0% | 100.0% | 85.7% |
| CWE-798 | 3 | 0 | 1 | 100.0% | 75.0% | 85.7% |
| CWE-89 | 7 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| CWE-95 | 5 | 0 | 0 | 100.0% | 100.0% | 100.0% |

## Khopesh Misses (False Negatives)

| File | Expected CWE | Missed |
| --- | --- | ---: |
| `py_random_reset_code_insecure.py` | CWE-330 | 1 |
| `py_random_token_insecure.py` | CWE-330 | 1 |
| `py_secret_hard_split_concat.py` | CWE-798 | 1 |

## Khopesh False Positives

| File | Reported CWE | Rule | Line | Snippet |
| --- | --- | --- | ---: | --- |
| `js_xss_hard_dompurify_safe.js` | CWE-79 | KHOPESH-SAST-101 | 3 | `el.innerHTML = DOMPurify.sanitize(userHtml);` |
