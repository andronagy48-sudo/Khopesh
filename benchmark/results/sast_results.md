# Khopesh SAST & Secrets Benchmark Results

- **Generated:** 2026-12-28T17:50:55Z
- **Corpus:** 61 files (48 Python, 13 JavaScript/TypeScript)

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
