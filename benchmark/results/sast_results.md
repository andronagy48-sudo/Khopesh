# Khopesh SAST & Secrets Benchmark Results

- **Generated:** 2026-12-28T18:17:42Z
- **Corpus:** 69 files (56 Python, 13 JavaScript/TypeScript)

## Overall Accuracy

| Tool | Scope | Files | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Khopesh | All (Python + JS/TS) | 69 | 39 | 1 | 3 | 97.5% | 92.9% | 95.1% |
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
